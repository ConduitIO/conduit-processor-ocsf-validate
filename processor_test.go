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

package ocsfvalidate

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/conduitio/conduit-commons/config"
	"github.com/conduitio/conduit-commons/opencdc"
	"github.com/conduitio/conduit-processor-ocsf-validate/ocsf"
	sdk "github.com/conduitio/conduit-processor-sdk"
)

var update = flag.Bool("update", false, "rewrite testdata/golden/expect.json")

func newProc(t *testing.T, version string) *Processor {
	t.Helper()
	p := &Processor{}
	if err := p.Configure(context.Background(), config.Config{"version": version}); err != nil {
		t.Fatal(err)
	}
	return p
}

func rec(payload opencdc.Data) opencdc.Record {
	return opencdc.Record{
		Position: opencdc.Position("p"), Operation: opencdc.OperationCreate,
		Metadata: opencdc.Metadata{"k": "v"}, Key: opencdc.RawData("key"),
		Payload: opencdc.Change{After: payload},
	}
}

func TestConfigure(t *testing.T) {
	for _, v := range []string{"1.3.0", "1.10.0"} {
		newProc(t, v)
	}
	for _, cfg := range []config.Config{{}, {"version": "1.4.0"}, {"version": "1.10"}} {
		if err := (&Processor{}).Configure(context.Background(), cfg); err == nil {
			t.Errorf("%v: configured", cfg)
		}
	}
}

func TestSpecification(t *testing.T) {
	spec, err := NewProcessor().Specification()
	if err != nil || spec.Name != "ocsf-validate" || spec.Parameters["version"].Description == "" {
		t.Fatalf("%+v %v", spec, err)
	}
}

// TestGolden runs every sample in testdata/golden through the processor. A
// valid sample must come out unchanged; an invalid one must fail with exactly
// the violations recorded in expect.json (go test -update rewrites it).
func TestGolden(t *testing.T) {
	expectFile := filepath.Join("testdata", "golden", "expect.json")
	want := map[string][]string{}
	if b, err := os.ReadFile(expectFile); err == nil {
		if err := json.Unmarshal(b, &want); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string][]string{}
	files, _ := filepath.Glob(filepath.Join("testdata", "golden", "*", "*.json"))
	if len(files) != 14 {
		t.Fatalf("want 14 golden samples, found %d", len(files))
	}
	for _, f := range files {
		version := filepath.Base(filepath.Dir(f))
		name := version + "/" + filepath.Base(f)
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		r := rec(opencdc.RawData(b))
		out := newProc(t, version).Process(context.Background(), []opencdc.Record{r})
		if len(out) != 1 {
			t.Fatalf("%s: %d results", name, len(out))
		}
		var vs []string
		switch o := out[0].(type) {
		case sdk.SingleRecord:
			if !reflect.DeepEqual(opencdc.Record(o), r) {
				t.Errorf("%s: record changed", name)
			}
		case sdk.ErrorRecord:
			var ve *ValidationError
			if !errors.As(o.Error, &ve) {
				t.Fatalf("%s: %v", name, o.Error)
			}
			for _, v := range ve.Violations {
				vs = append(vs, v.String())
			}
		default:
			t.Fatalf("%s: %T", name, o)
		}
		got[name] = vs
		if strings.HasSuffix(name, "_valid.json") && len(vs) > 0 {
			t.Errorf("%s: valid sample failed: %v", name, vs)
		}
		if strings.HasSuffix(name, "_invalid.json") && len(vs) == 0 {
			t.Errorf("%s: invalid sample passed", name)
		}
	}
	if *update {
		b, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(expectFile, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !reflect.DeepEqual(got, want) {
		keys := make([]string, 0, len(got))
		for k := range got {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !reflect.DeepEqual(got[k], want[k]) {
				t.Errorf("%s:\n got  %q\n want %q", k, got[k], want[k])
			}
		}
	}
}

func TestProcess_ErrorCarriesCodeAndPath(t *testing.T) {
	b, err := os.ReadFile("testdata/golden/1.10.0/6003_valid.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	delete(m["api"].(map[string]any), "operation")
	bad, _ := json.Marshal(m)
	p := newProc(t, "1.10.0")
	good := rec(opencdc.RawData(b))
	out := p.Process(context.Background(), []opencdc.Record{good, rec(opencdc.RawData(bad)), good})
	if len(out) != 3 {
		t.Fatalf("%d results", len(out))
	}
	if _, ok := out[0].(sdk.SingleRecord); !ok {
		t.Fatalf("first: %T", out[0])
	}
	er, ok := out[1].(sdk.ErrorRecord)
	if !ok {
		t.Fatalf("second: %T", out[1])
	}
	if msg := er.Error.Error(); !strings.HasPrefix(msg, ocsf.CodeRequired+":") || !strings.Contains(msg, "at api.operation") {
		t.Fatalf("error %q", msg)
	}
	if _, ok := out[2].(sdk.SingleRecord); !ok {
		t.Fatalf("third: %T", out[2])
	}
}

func TestProcess_StructuredPayload(t *testing.T) {
	b, _ := os.ReadFile("testdata/golden/1.3.0/3002_valid.json")
	var sd opencdc.StructuredData
	if err := json.Unmarshal(b, &sd); err != nil {
		t.Fatal(err)
	}
	r := rec(sd)
	out := newProc(t, "1.3.0").Process(context.Background(), []opencdc.Record{r})
	if o, ok := out[0].(sdk.SingleRecord); !ok || !reflect.DeepEqual(opencdc.Record(o), r) {
		t.Fatalf("%T %v", out[0], out[0])
	}
}

func TestProcess_PayloadInvalid(t *testing.T) {
	p := newProc(t, "1.10.0")
	for _, d := range []opencdc.Data{
		nil, opencdc.RawData(""), opencdc.RawData("[]"), opencdc.RawData("null"),
		opencdc.RawData(`{"a":1} {"b":2}`), opencdc.RawData("{"), opencdc.RawData(`"x"`),
	} {
		out := p.Process(context.Background(), []opencdc.Record{rec(d)})
		er, ok := out[0].(sdk.ErrorRecord)
		if !ok || !strings.HasPrefix(er.Error.Error(), CodePayloadInvalid) {
			t.Errorf("%q: %v", d, out[0])
		}
	}
}

// TestProcess_DuplicateKeys: a key repeated in one object, at any depth, is
// refused; encoding/json would keep the last value and another parser the
// first, which the validator never saw.
func TestProcess_DuplicateKeys(t *testing.T) {
	p := newProc(t, "1.10.0")
	valid, err := os.ReadFile("testdata/golden/1.10.0/6003_valid.json")
	if err != nil {
		t.Fatal(err)
	}
	inject := func(old, repl string) string {
		s := string(valid)
		if !strings.Contains(s, old) {
			t.Fatalf("sample lacks %s", old)
		}
		return strings.Replace(s, old, repl, 1)
	}
	for _, in := range []string{
		inject(`"class_uid": 6003`, `"class_uid": "bogus", "class_uid": 6003`),
		inject(`"operation": "GetObject"`, `"operation": "GetObject", "operation": "DeleteBucket"`),
		`{"a":[{"k":1,"k":2}]}`,
		`{"a":{"b":{"c":{}}},"a":1}`,
	} {
		out := p.Process(context.Background(), []opencdc.Record{rec(opencdc.RawData(in))})
		er, ok := out[0].(sdk.ErrorRecord)
		if !ok || !strings.HasPrefix(er.Error.Error(), CodePayloadInvalid) || !strings.Contains(er.Error.Error(), "repeats a key") {
			t.Errorf("%.60q: %v", in, out[0])
		}
	}
	// the same key in different objects, and in sibling array elements, is fine
	ok := `{"a":{"k":1},"b":{"k":1},"c":[{"k":1},{"k":2}]}`
	if err := checkDuplicateKeys([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	if out := p.Process(context.Background(), []opencdc.Record{rec(opencdc.RawData(valid))}); out[0] == nil {
		t.Fatal("no result")
	} else if _, isRec := out[0].(sdk.SingleRecord); !isRec {
		t.Fatalf("valid sample: %v", out[0])
	}
}

func FuzzDecode(f *testing.F) {
	for _, p := range []string{"testdata/golden/1.10.0/6003_valid.json", "testdata/golden/1.3.0/3001_invalid.json"} {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"a":1} x`))
	f.Add([]byte(`{"class_uid":"bogus","class_uid":6003}`))
	f.Add([]byte(`{"a":[{"k":1},{"k":2,"k":3}]}`))
	f.Add([]byte(`[{"class_uid":6003}]`))
	p := &Processor{}
	if err := p.Configure(context.Background(), config.Config{"version": "1.10.0"}); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		in := append([]byte(nil), b...)
		m, err := Decode(opencdc.RawData(b))
		if err == nil && m == nil {
			t.Fatal("nil event without an error")
		}
		out := p.Process(context.Background(), []opencdc.Record{rec(opencdc.RawData(b))})
		if len(out) != 1 {
			t.Fatalf("%d results", len(out))
		}
		switch o := out[0].(type) {
		case sdk.SingleRecord:
			if err != nil || string(o.Payload.After.Bytes()) != string(in) {
				t.Fatal("a record that does not decode passed, or the payload changed")
			}
		case sdk.ErrorRecord:
			if !strings.HasPrefix(o.Error.Error(), "ocsf.validate.") {
				t.Fatalf("uncoded error %q", o.Error)
			}
		default:
			t.Fatalf("%T", o)
		}
	})
}

// TestSpecification_VersionStamp is run by scripts/build-sign-processors.sh
// with EXPECT_VERSION set and the release's -ldflags -X flag: it fails if the
// flag does not reach the version the specification reports, so a release can
// never publish a "devel" artifact. Without EXPECT_VERSION it checks the
// development default.
func TestSpecification_VersionStamp(t *testing.T) {
	want := os.Getenv("EXPECT_VERSION")
	if want == "" {
		want = "devel"
	}
	spec, err := NewProcessor().Specification()
	if err != nil {
		t.Fatal(err)
	}
	if spec.Version != want {
		t.Fatalf("specification version %q, want %q", spec.Version, want)
	}
}
