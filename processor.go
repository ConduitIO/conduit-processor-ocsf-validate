// Copyright © 2026 Meroxa, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:generate paramgen -output=paramgen_proc.go ProcessorConfig

// Package ocsfvalidate is the ocsf-validate processor: it checks each record
// against an embedded OCSF schema of a configured version (1.3.0 or 1.10.0)
// and sends a record that breaks a rule to the DLQ through the processor's
// error path, with a coded ocsf.validate.* error that names the attribute
// path and the rule. A valid record passes unchanged. The processor never
// modifies or drops a record.
package ocsfvalidate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/conduitio/conduit-commons/config"
	"github.com/conduitio/conduit-commons/opencdc"
	"github.com/conduitio/conduit-processor-ocsf-validate/ocsf"
	sdk "github.com/conduitio/conduit-processor-sdk"
)

// CodePayloadInvalid marks a record whose payload is not one JSON object.
const CodePayloadInvalid = "ocsf.validate.payload_invalid"

// version is set at release by goreleaser (ldflags).
var version = "devel"

// maxReported is how many violations one error lists.
const maxReported = 10

// Processor is the ocsf-validate processor.
type Processor struct {
	sdk.UnimplementedProcessor

	config ProcessorConfig
	schema *ocsf.Schema
}

// ProcessorConfig is the configuration of the processor.
type ProcessorConfig struct {
	// Version is the OCSF version records are validated against: 1.3.0 (the
	// version Amazon Security Lake accepts) or 1.10.0. A record whose
	// metadata.version differs fails with ocsf.validate.version_mismatch.
	Version string `json:"version" validate:"required,inclusion=1.3.0|1.10.0"`
}

// NewProcessor returns the processor. The SDK adds its default middleware
// when it runs the processor.
func NewProcessor() sdk.Processor {
	return &Processor{}
}

// Specification implements sdk.Processor.
func (p *Processor) Specification() (sdk.Specification, error) {
	return sdk.Specification{
		Name:    "ocsf-validate",
		Summary: "Validates records against an OCSF schema (1.3.0 or 1.10.0) and sends invalid ones to the DLQ.",
		Description: `Checks each record's payload, an OCSF event, against the embedded OCSF schema of the configured version:
class_uid is a class of that version and category_uid and type_uid agree with it; metadata.version equals the
configured version; required attributes are present (a profile's only when metadata.profiles names it); every
attribute is known; values have their attribute's type, array-ness, constraints and enum values; unmapped is an
object. A record that breaks a rule fails through the processor error path (the DLQ, or a stop when no DLQ is
configured) with an ocsf.validate.* code, the attribute path and the rule. Valid records pass unchanged; the
processor never modifies or drops a record.`,
		Version:    version,
		Author:     "Meroxa, Inc.",
		Parameters: p.config.Parameters(),
	}, nil
}

// Configure implements sdk.Processor.
func (p *Processor) Configure(ctx context.Context, cfg config.Config) error {
	if err := sdk.ParseConfig(ctx, cfg, &p.config, ProcessorConfig{}.Parameters()); err != nil {
		return fmt.Errorf("failed to parse configuration: %w", err)
	}
	s, err := ocsf.Load(p.config.Version)
	if err != nil {
		return fmt.Errorf("version: %w", err)
	}
	p.schema = s
	return nil
}

// ValidationError is the error of a record that failed validation. Code is
// the code of the first violation; the message lists up to ten.
type ValidationError struct {
	Code       string
	Violations []ocsf.Violation
}

func (e *ValidationError) Error() string {
	var b strings.Builder
	b.WriteString(e.Code)
	b.WriteString(": record is not a valid OCSF event: ")
	for i, v := range e.Violations {
		if i == maxReported {
			fmt.Fprintf(&b, "; and %d more", len(e.Violations)-maxReported)
			break
		}
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(v.String())
	}
	return b.String()
}

// Process implements sdk.Processor. It returns one result per record, in
// order: the record itself, unchanged, or an sdk.ErrorRecord.
func (p *Processor) Process(_ context.Context, recs []opencdc.Record) []sdk.ProcessedRecord {
	out := make([]sdk.ProcessedRecord, 0, len(recs))
	for _, r := range recs {
		if err := p.validate(r); err != nil {
			out = append(out, sdk.ErrorRecord{Error: err})
			continue
		}
		// Invariant 6: the record passes exactly as it came in.
		out = append(out, sdk.SingleRecord(r))
	}
	return out
}

func (p *Processor) validate(r opencdc.Record) error {
	event, err := Decode(r.Payload.After)
	if err != nil {
		return &ValidationError{Code: CodePayloadInvalid, Violations: []ocsf.Violation{{Code: CodePayloadInvalid, Rule: err.Error()}}}
	}
	if vs := p.schema.Validate(event, ocsf.Options{}); len(vs) > 0 {
		return &ValidationError{Code: vs[0].Code, Violations: vs}
	}
	return nil
}

var (
	errNotObject    = errors.New("payload must be one JSON object")
	errEmpty        = errors.New("payload.after is empty")
	errUnsupported  = errors.New("unsupported payload type")
	errDuplicateKey = errors.New("payload repeats a key in one object")
)

// Decode turns a record payload into the event Validate takes: a JSON object,
// numbers as json.Number. Raw data must be exactly one JSON object with no key
// repeated in any object; structured data is round-tripped through JSON so
// that nested values have JSON types. It never modifies the payload.
func Decode(d opencdc.Data) (map[string]any, error) {
	var b []byte
	switch v := d.(type) {
	case opencdc.RawData:
		// encoding/json keeps the last value of a repeated key, while other
		// parsers keep the first: a duplicate would let a value through that
		// was never validated (invariant 6). Refuse it before decoding.
		// guard: decode-duplicate-key tests=^TestProcess_DuplicateKeys$
		if err := checkDuplicateKeys(v); err != nil {
			return nil, err
		}
		b = v
	case opencdc.StructuredData:
		enc, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("structured payload is not JSON-encodable: %w", err)
		}
		b = enc
	case nil:
		return nil, errEmpty
	default:
		return nil, fmt.Errorf("%w %T", errUnsupported, d)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", errNotObject, err) //nolint:errorlint // the cause is detail, the sentinel is the contract
	}
	if m == nil {
		return nil, errNotObject
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the object", errNotObject)
	}
	return m, nil
}

// keyFrame is one open object or array while checkDuplicateKeys walks.
type keyFrame struct {
	keys   map[string]struct{} // nil for an array
	expect bool                // the next string token in this object is a key
}

// checkDuplicateKeys walks the JSON tokens of b and fails on the first object
// that names a key twice, at any depth. It is iterative, so deep nesting does
// not grow the Go stack. Syntax errors are left to the decoder.
func checkDuplicateKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var stack []keyFrame
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil //nolint:nilerr // syntax errors and EOF are reported by the decoder in Decode
		}
		if d, ok := tok.(json.Delim); ok {
			stack = openClose(stack, d)
			if len(stack) == 0 && (d == '}' || d == ']') {
				return nil
			}
			continue
		}
		if err := sawScalar(stack, tok); err != nil {
			return err
		}
	}
}

// openClose pushes or pops a frame. Opening a value inside an object means the
// next string in that object is a key again.
func openClose(stack []keyFrame, d json.Delim) []keyFrame {
	if d == '}' || d == ']' {
		return stack[:len(stack)-1]
	}
	if top := len(stack) - 1; top >= 0 && stack[top].keys != nil {
		stack[top].expect = true
	}
	if d == '{' {
		return append(stack, keyFrame{keys: map[string]struct{}{}, expect: true})
	}
	return append(stack, keyFrame{})
}

// sawScalar records a key, or marks the end of a scalar value, in the
// innermost object.
func sawScalar(stack []keyFrame, tok json.Token) error {
	top := len(stack) - 1
	if top < 0 || stack[top].keys == nil {
		return nil
	}
	f := &stack[top]
	if !f.expect {
		f.expect = true
		return nil
	}
	k, _ := tok.(string)
	if _, dup := f.keys[k]; dup {
		return fmt.Errorf("%w: %q", errDuplicateKey, truncateKey(k))
	}
	f.keys[k] = struct{}{}
	f.expect = false
	return nil
}

func truncateKey(k string) string {
	if len(k) > 64 {
		return k[:64] + "..."
	}
	return k
}
