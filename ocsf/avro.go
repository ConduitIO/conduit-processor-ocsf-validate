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

package ocsf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Namespace is the Avro namespace of a version's record schemas, for example
// "ocsf.v1_10_0".
func Namespace(version string) string {
	return "ocsf.v" + strings.ReplaceAll(version, ".", "_")
}

// SchemaSubject is the schema registry subject of a class's record schema,
// for example "ocsf.v1_10_0.api_activity". A pack sets it, with the version
// it registered, in the record's opencdc.payload.schema.* metadata.
func (s *Schema) SchemaSubject(classUID int) (string, error) {
	c, ok := s.Class(classUID)
	if !ok {
		return "", fmt.Errorf("%w: %d in OCSF %s", ErrUnknownClass, classUID, s.Version)
	}
	return Namespace(s.Version) + "." + c.Name, nil
}

// AvroSchema returns the Avro record schema of a class, for Conduit's record
// schema support (design section 2b). The mapping is:
//
//   - boolean_t: boolean; integer_t (and port_t): int; long_t (and
//     timestamp_t): long; float_t: double; string_t and its derived types:
//     string;
//   - json_t: string holding the JSON encoding of the value;
//   - "object" (any object, unmapped included): map of string holding the
//     JSON encoding of each value. For unmapped, section 2b's lossless form:
//     original field path to JSON-encoded value;
//   - an OCSF object: a named record, defined once and referenced by name
//     after that, which is how recursive objects (process.parent_process)
//     are expressed;
//   - is_array: array of the above.
//
// A core required attribute of a primitive type is a plain field. Every other
// attribute is a union with null and default null, including required object
// attributes, so that recursive objects stay finite. Enum attributes are
// their integer or string type; the values are checked by Validate, not by
// Avro. The result is deterministic and cached.
func (s *Schema) AvroSchema(classUID int) (string, error) {
	if v, ok := s.avro.Load(classUID); ok {
		return v.(string), nil //nolint:forcetypeassert // only strings are stored
	}
	out, err := s.avroSchema(classUID, AvroObjectDepth)
	if err != nil {
		return "", err
	}
	s.avro.Store(classUID, out)
	return out, nil
}

func (s *Schema) avroSchema(classUID, depth int) (string, error) {
	c, ok := s.Class(classUID)
	if !ok {
		return "", fmt.Errorf("%w: %d in OCSF %s", ErrUnknownClass, classUID, s.Version)
	}
	g := &avroGen{s: s, ns: Namespace(s.Version), defined: map[string]bool{}}
	rec := g.record("class_"+c.Name, c.Attributes, depth)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return "", fmt.Errorf("ocsf: avro schema of %d: %w", classUID, err)
	}
	return strings.TrimSpace(buf.String()), nil
}

// AvroObjectDepth is how many levels of OCSF objects a record schema types.
// An object attribute nested deeper is a string holding the object's JSON
// encoding, which keeps the value lossless. Fully typed, the OCSF object graph
// (recursive, and shared by many paths) expands past the 100000-schema bound
// of Conduit's Avro support: at depth 6, 10 classes are refused; at 5, none.
// 4 leaves one level of margin (TestAvroSchema_DepthMargin).
const AvroObjectDepth = 4

const (
	avroType   = "type"
	avroString = "string"
)

type avroGen struct {
	s       *Schema
	ns      string
	defined map[string]bool
}

type avroField struct {
	Name    string `json:"name"`
	Type    any    `json:"type"`
	Default any    `json:"default,omitempty"`
	null    bool
}

// MarshalJSON writes "default": null for nullable fields, which omitempty
// alone cannot express.
func (f avroField) MarshalJSON() ([]byte, error) {
	var b []byte
	var err error
	if f.null {
		b, err = json.Marshal(struct {
			Name    string `json:"name"`
			Type    any    `json:"type"`
			Default any    `json:"default"`
		}{f.Name, f.Type, nil})
	} else {
		b, err = json.Marshal(struct {
			Name string `json:"name"`
			Type any    `json:"type"`
		}{f.Name, f.Type})
	}
	if err != nil {
		return nil, fmt.Errorf("avro field %s: %w", f.Name, err)
	}
	return b, nil
}

func (g *avroGen) record(name string, attrs map[string]*Attribute, depth int) map[string]any {
	g.defined[name] = true
	fields := make([]avroField, 0, len(attrs))
	for _, an := range sortedKeys(attrs) {
		a := attrs[an]
		t := g.typeOf(a, depth)
		if a.IsArray {
			t = map[string]any{avroType: "array", "items": t}
		}
		plain := a.Requirement == Required && a.Profile == "" && (a.IsPrimitive() || a.IsArray)
		if plain {
			fields = append(fields, avroField{Name: an, Type: t})
		} else {
			fields = append(fields, avroField{Name: an, Type: []any{"null", t}, null: true})
		}
	}
	return map[string]any{avroType: "record", "name": name, "namespace": g.ns, "fields": fields}
}

func (g *avroGen) typeOf(a *Attribute, depth int) any {
	switch {
	case a.Type == TypeObject:
		return map[string]any{avroType: "map", "values": avroString}
	case a.IsPrimitive():
		switch g.s.BaseType(a.Type) {
		case TypeBoolean:
			return "boolean"
		case TypeInteger:
			return "int"
		case TypeLong:
			return "long"
		case TypeFloat:
			return "double"
		default: // string_t, json_t
			return avroString
		}
	case depth <= 0:
		// Below AvroObjectDepth an object is its JSON encoding.
		return avroString
	default:
		name := fmt.Sprintf("%s_d%d", a.Type, depth)
		if g.defined[name] {
			return g.ns + "." + name
		}
		o := g.s.Objects[a.Type]
		return g.record(name, o.Attributes, depth-1)
	}
}
