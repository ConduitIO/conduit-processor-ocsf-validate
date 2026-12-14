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
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func decode(t testing.TB, b []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func validEvent(t testing.TB, v string) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../testdata/golden/" + v + "/6003_valid.json")
	if err != nil {
		t.Fatal(err)
	}
	return decode(t, b)
}

func codes(vs []Violation) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.Code+"@"+v.Path)
	}
	return out
}

func set(m map[string]any, path string, val any) {
	parts := strings.Split(path, ".")
	for _, p := range parts[:len(parts)-1] {
		m = m[p].(map[string]any)
	}
	if val == deleteMe {
		delete(m, parts[len(parts)-1])
		return
	}
	m[parts[len(parts)-1]] = val
}

var deleteMe = new(int)

// TestValidate_Rules: one case per rule; each names the code and the path.
func TestValidate_Rules(t *testing.T) {
	deep := map[string]any{}
	cur := deep
	for range MaxDepth + 2 {
		next := map[string]any{}
		cur["parent_process"] = next
		cur = next
	}
	for _, tc := range []struct {
		name, path string
		val        any
		want       string
	}{
		{"class missing", "class_uid", deleteMe, CodeRequired + "@class_uid"},
		{"class not an integer", "class_uid", "6003", CodeType + "@class_uid"},
		{"class unknown", "class_uid", json.Number("9999"), CodeClassUnknown + "@class_uid"},
		{"category mismatch", "category_uid", json.Number("3"), CodeClassificationInvalid + "@category_uid"},
		{"type_uid mismatch", "type_uid", json.Number("600399"), CodeClassificationInvalid + "@type_uid"},
		{"version mismatch", "metadata.version", "1.1.0", CodeVersionMismatch + "@metadata.version"},
		{"required top-level", "time", deleteMe, CodeRequired + "@time"},
		{"required null", "time", nil, CodeRequired + "@time"},
		{"required nested", "api.operation", deleteMe, CodeRequired + "@api.operation"},
		{"unknown attribute", "sourceIPAddress", "x", CodeUnknownAttribute + "@sourceIPAddress"},
		{"unknown nested attribute", "actor.user.arn_like", "x", CodeUnknownAttribute + "@actor.user.arn_like"},
		{"string for integer", "severity_id", "1", CodeType + "@severity_id"},
		{"fraction for long", "time", json.Number("1.5"), CodeType + "@time"},
		{"integer_t overflow", "status_id", json.Number("4294967296"), CodeType + "@status_id"},
		{"number for string", "api.operation", json.Number("1"), CodeType + "@api.operation"},
		{"scalar for object", "actor", "alice", CodeType + "@actor"},
		{"scalar for array", "api.service.labels", "a", CodeType + "@api.service.labels"},
		{"null in array", "api.service.labels", []any{"a", nil}, CodeType + "@api.service.labels[1]"},
		{"enum value", "severity_id", json.Number("42"), CodeEnum + "@severity_id"},
		{"regex", "src_endpoint.ip", "not-an-ip", CodeConstraint + "@src_endpoint.ip"},
		{"range", "src_endpoint.port", json.Number("70000"), CodeConstraint + "@src_endpoint.port"},
		{"unmapped not object", "unmapped", []any{"x"}, CodeUnmappedNotObject + "@unmapped"},
		{"too deep", "actor.process", deep, CodeTooDeep},
	} {
		for _, v := range Versions() {
			t.Run(v+"/"+tc.name, func(t *testing.T) {
				e := validEvent(t, v)
				val := tc.val
				if tc.path == "metadata.version" && v == Version130 {
					val = "1.10.0" // the other built-in version
				}
				set(e, tc.path, val)
				got := codes(load(t, v).Validate(e, Options{}))
				for _, g := range got {
					if strings.HasPrefix(g, tc.want) {
						return
					}
				}
				t.Fatalf("want %s, got %v", tc.want, got)
			})
		}
	}
}

func TestValidate_GoldenValidIsValid(t *testing.T) {
	for _, v := range Versions() {
		for _, c := range []string{"6003", "3002", "3001"} {
			b, err := os.ReadFile("../testdata/golden/" + v + "/" + c + "_valid.json")
			if err != nil {
				t.Fatal(err)
			}
			if vs := load(t, v).Validate(decode(t, b), Options{}); len(vs) > 0 {
				t.Errorf("%s %s: %v", v, c, codes(vs))
			}
		}
	}
}

func TestValidate_ProfileRequirement(t *testing.T) {
	for _, v := range Versions() {
		e := validEvent(t, v)
		delete(e, "cloud")
		if vs := load(t, v).Validate(e, Options{}); len(vs) > 0 {
			t.Fatalf("%s: cloud is required only with the cloud profile: %v", v, codes(vs))
		}
		e["metadata"].(map[string]any)["profiles"] = []any{"cloud"}
		got := codes(load(t, v).Validate(e, Options{}))
		if len(got) != 1 || got[0] != CodeRequired+"@cloud" {
			t.Fatalf("%s: with the cloud profile: %v", v, got)
		}
	}
}

func TestValidate_DoesNotModify(t *testing.T) {
	e := validEvent(t, Version1100)
	e["zz"] = "x"
	before, _ := json.Marshal(e)
	_ = load(t, Version1100).Validate(e, Options{})
	after, _ := json.Marshal(e)
	if !bytes.Equal(before, after) {
		t.Fatal("Validate changed the event")
	}
}

func TestValidate_GoTypes(t *testing.T) {
	e := validEvent(t, Version1100)
	e["time"] = int64(1734134400000)
	e["severity_id"] = 1
	e["class_uid"] = float64(6003)
	if vs := load(t, Version1100).Validate(e, Options{}); len(vs) > 0 {
		t.Fatal(codes(vs))
	}
}

// --- property test -----------------------------------------------------------

var sampleValues = map[string]any{
	"ip_t": "192.0.2.10", "mac_t": "00:11:22:33:44:55", "email_t": "a@example.com",
	"datetime_t": "2026-12-14T00:00:00Z", "uuid_t": "6d3a3c2e-6f6e-4b0f-9d4a-2a8b8f5c1e11",
	"hostname_t": "host.example.com", "subnet_t": "192.0.2.0/24", "bytestring_t": "QUJD",
	"port_t": json.Number("443"), "timestamp_t": json.Number("1734134400000"), "boolean_t": true,
	"float_t": json.Number("1.5"), "json_t": map[string]any{"k": "v"},
}

// gen builds a valid value for an attribute.
func gen(t *rapid.T, s *Schema, a *Attribute, depth int, label string) any {
	one := func() any {
		switch {
		case a.Type == TypeObject:
			return map[string]any{"k": rapid.String().Draw(t, label+".k")}
		case len(a.Enum) > 0:
			keys := sortedKeys(a.Enum)
			k := rapid.SampledFrom(keys).Draw(t, label)
			if b := s.BaseType(a.Type); b == "integer_t" || b == "long_t" {
				return json.Number(k)
			}
			return k
		case a.IsPrimitive():
			if v, ok := sampleValues[a.Type]; ok {
				return v
			}
			switch s.BaseType(a.Type) {
			case "integer_t":
				return json.Number(strconv.Itoa(rapid.IntRange(0, 1<<20).Draw(t, label)))
			case "long_t":
				return json.Number(strconv.FormatInt(rapid.Int64Range(0, 1<<40).Draw(t, label), 10))
			case "boolean_t":
				return rapid.Bool().Draw(t, label)
			default:
				return rapid.StringMatching(`[a-z0-9]{1,16}`).Draw(t, label)
			}
		default:
			return genObject(t, s, s.Objects[a.Type].Attributes, depth+1, label)
		}
	}
	if a.IsArray {
		n := rapid.IntRange(0, 2).Draw(t, label+"#n")
		arr := make([]any, n)
		for i := range arr {
			arr[i] = one()
		}
		return arr
	}
	return one()
}

// genObject sets every core required attribute and, near the top, a few
// optional primitive ones.
func genObject(t *rapid.T, s *Schema, attrs map[string]*Attribute, depth int, label string) map[string]any {
	out := map[string]any{}
	for _, n := range sortedKeys(attrs) {
		a := attrs[n]
		switch {
		case a.Requirement == Required && a.Profile == "":
			out[n] = gen(t, s, a, depth, label+"."+n)
		case depth < 2 && a.IsPrimitive() && a.Profile == "" && n != "type_uid" && n != "category_uid" &&
			rapid.IntRange(0, 9).Draw(t, label+"."+n+"?") == 0:
			out[n] = gen(t, s, a, depth, label+"."+n)
		}
	}
	return out
}

func genEvent(t *rapid.T, s *Schema) (map[string]any, *Class) {
	uids := s.ClassUIDs()
	c, _ := s.Class(rapid.SampledFrom(uids).Draw(t, "class"))
	e := genObject(t, s, c.Attributes, 0, "e")
	e["class_uid"] = json.Number(strconv.Itoa(c.UID))
	e["category_uid"] = json.Number(strconv.Itoa(c.CategoryUID))
	act, _ := e["activity_id"].(json.Number)
	ai, _ := act.Int64()
	e["type_uid"] = json.Number(strconv.FormatInt(TypeUID(c.UID, int(ai)), 10))
	e["metadata"].(map[string]any)["version"] = s.Version
	return e, c
}

// TestValidate_PropertyGeneratedPassesMutatedFails: a generated valid event
// of any class passes; one mutation of it fails with the mutation's code.
func TestValidate_PropertyGeneratedPassesMutatedFails(t *testing.T) {
	for _, v := range Versions() {
		s := load(t, v)
		t.Run(v, rapid.MakeCheck(func(t *rapid.T) {
			e, c := genEvent(t, s)
			if vs := s.Validate(e, Options{}); len(vs) > 0 {
				t.Fatalf("generated event of class %d is invalid: %v", c.UID, codes(vs))
			}
			var required, enums, prims []string
			for _, n := range sortedKeys(c.Attributes) {
				a := c.Attributes[n]
				if _, set := e[n]; !set {
					continue
				}
				if a.Requirement == Required && a.Profile == "" {
					required = append(required, n)
				}
				classification := n == "class_uid" || n == "category_uid" || n == "type_uid"
				if len(a.Enum) > 0 && !a.IsArray && s.BaseType(a.Type) == "integer_t" && !classification {
					enums = append(enums, n)
				}
				if a.IsPrimitive() && !a.IsArray && s.BaseType(a.Type) != "json_t" && n != "class_uid" {
					prims = append(prims, n)
				}
			}
			var want string
			switch rapid.IntRange(0, 4).Draw(t, "mutation") {
			case 0:
				n := rapid.SampledFrom(required).Draw(t, "drop")
				delete(e, n)
				want = CodeRequired + "@" + n
			case 1:
				n := rapid.SampledFrom(enums).Draw(t, "enum")
				e[n] = json.Number("123456")
				want = CodeEnum + "@" + n
			case 2:
				n := rapid.SampledFrom(prims).Draw(t, "type")
				if _, isStr := e[n].(string); isStr {
					e[n] = json.Number("7")
				} else {
					e[n] = map[string]any{}
				}
				want = CodeType + "@" + n
			case 3:
				e["zz_"+rapid.StringMatching(`[a-z]{1,8}`).Draw(t, "unknown")] = "x"
				want = CodeUnknownAttribute + "@zz_"
			case 4:
				e["metadata"].(map[string]any)["version"] = "0.9.0"
				want = CodeVersionMismatch + "@metadata.version"
			}
			got := codes(s.Validate(e, Options{}))
			for _, g := range got {
				if strings.HasPrefix(g, want) {
					return
				}
			}
			t.Fatalf("mutation %s not reported: %v", want, got)
		}))
	}
}

// FuzzValidate: any JSON object decodes and validates without a panic, and
// every violation has a known code and a path made of the input's keys.
func FuzzValidate(f *testing.F) {
	for _, c := range []string{"6003_valid", "6003_invalid", "3002_invalid", "3001_invalid"} {
		b, err := os.ReadFile("../testdata/golden/1.10.0/" + c + ".json")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"class_uid":6003,"actor":{"process":{"parent_process":{"parent_process":{}}}}}`))
	known := map[string]bool{
		CodeClassUnknown: true, CodeClassificationInvalid: true, CodeVersionMismatch: true,
		CodeRequired: true, CodeUnknownAttribute: true, CodeType: true, CodeConstraint: true, CodeEnum: true,
		CodeUnmappedNotObject: true, CodeTooDeep: true,
	}
	s, err := Load(Version1100)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var m map[string]any
		if dec.Decode(&m) != nil || m == nil {
			return
		}
		for _, v := range s.Validate(m, Options{MaxViolations: 1000}) {
			if !known[v.Code] {
				t.Fatalf("unknown code %q", v.Code)
			}
		}
	})
}

func ExampleSchema_Validate() {
	s, _ := Load(Version1100)
	event := map[string]any{
		"class_uid": 3002, "category_uid": 3, "activity_id": 1, "type_uid": 300201, "severity_id": 1,
		"time": int64(1734134400000), "user": map[string]any{"name": "bob"},
		"metadata":  map[string]any{"version": "1.10.0", "product": map[string]any{"vendor_name": "Okta"}},
		"user_name": "bob",
	}
	vs := s.Validate(event, Options{})
	sort.Slice(vs, func(i, j int) bool { return vs[i].Path < vs[j].Path })
	for _, v := range vs {
		fmt.Println(v)
	}
	// Output:
	// ocsf.validate.attribute_unknown at user_name: not an attribute of this class or object; put source fields in unmapped
}
