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
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/conduitio/conduit-commons/schema"
)

func load(t testing.TB, v string) *Schema {
	t.Helper()
	s, err := Load(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLoad_PinnedSources(t *testing.T) {
	for v, want := range map[string]Source{
		Version130:  {Repository: "https://github.com/ocsf/ocsf-schema", Tag: "1.3.0", Commit: "c8bde8c4cc7e93bb4a36e873623bbe099da22fb5"},
		Version1100: {Repository: "https://github.com/ocsf/ocsf-schema", Tag: "1.10", Commit: "2d209039d9c476ab76e83fb58b6f99374d40a994"},
	} {
		s := load(t, v)
		if s.Version != v || s.Source != want {
			t.Errorf("%s: version %s source %+v", v, s.Version, s.Source)
		}
	}
	if _, err := Load("1.4.0"); err == nil {
		t.Fatal("an unknown version loaded")
	}
}

func TestSchema_Classes(t *testing.T) {
	for _, tc := range []struct {
		v          string
		uid        int
		name       string
		deprecated bool
		present    bool
	}{
		{Version130, 0, "base_event", false, true},
		{Version130, 6003, "api_activity", false, true},
		{Version130, 3002, "authentication", false, true},
		{Version130, 3001, "account_change", false, true},
		{Version130, 3007, "", false, false}, // P6: 1.3.0 has no User Management
		{Version1100, 3001, "account_change", true, true},
		{Version1100, 3007, "user_management", false, true},
	} {
		c, ok := load(t, tc.v).Class(tc.uid)
		if ok != tc.present || (ok && (c.Name != tc.name || c.Deprecated != tc.deprecated)) {
			t.Errorf("%s %d: %v %+v", tc.v, tc.uid, ok, c)
		}
	}
}

// TestSchema_Resolution pins the inheritance, include and profile rules the
// generator applies, on attributes whose answer is known from the OCSF docs.
func TestSchema_Resolution(t *testing.T) {
	s := load(t, Version1100)
	c, _ := s.Class(6003)
	a := c.Attributes
	// class entry with "profile": null makes a profile attribute core
	if a["actor"].Profile != "" || a["actor"].Requirement != Required || a["api"].Requirement != Required {
		t.Fatalf("actor %+v api %+v", a["actor"], a["api"])
	}
	// profile attribute from base_event's $include
	if a["cloud"].Profile != "cloud" || a["cloud"].Requirement != Required {
		t.Fatalf("cloud %+v", a["cloud"])
	}
	// datetime profile sibling
	if a["time_dt"] == nil || a["time_dt"].Type != "datetime_t" || a["time_dt"].Profile != "datetime" {
		t.Fatalf("time_dt %+v", a["time_dt"])
	}
	// enum union of base_event (0, 99) and the class (1..5)
	for _, k := range []string{"0", "1", "5", "99"} {
		if _, ok := a["activity_id"].Enum[k]; !ok {
			t.Fatalf("activity_id enum lacks %s: %v", k, a["activity_id"].Enum)
		}
	}
	if c.CategoryUID != 6 || c.Category != "application" {
		t.Fatalf("category %d %s", c.CategoryUID, c.Category)
	}
	if s.BaseType("timestamp_t") != "long_t" || s.BaseType("port_t") != "integer_t" || s.BaseType("string_t") != "string_t" {
		t.Fatal("base types")
	}
}

// TestSchema_References: every attribute type exists and every type regex is
// valid RE2, so no constraint is silently skipped.
func TestSchema_References(t *testing.T) {
	for _, v := range Versions() {
		s := load(t, v)
		check := func(where string, attrs map[string]*Attribute) {
			for n, a := range attrs {
				switch {
				case a.Type == TypeObject:
				case a.IsPrimitive():
					if _, ok := s.Types[a.Type]; !ok {
						t.Errorf("%s %s.%s: unknown type %s", v, where, n, a.Type)
					}
				default:
					if _, ok := s.Objects[a.Type]; !ok {
						t.Errorf("%s %s.%s: unknown object %s", v, where, n, a.Type)
					}
				}
			}
		}
		for _, uid := range s.ClassUIDs() {
			c, _ := s.Class(uid)
			check(c.Name, c.Attributes)
		}
		for n, o := range s.Objects {
			check(n, o.Attributes)
		}
		for n, ty := range s.Types {
			if ty.Regex != "" {
				if _, err := regexp.Compile(ty.Regex); err != nil {
					t.Errorf("%s type %s: regex is not RE2: %v", v, n, err)
				}
			}
		}
	}
}

// TestAvroSchema_EveryClassParses builds the record schema of every class of
// both versions and parses it with Conduit's Avro support.
func TestAvroSchema_EveryClassParses(t *testing.T) {
	name := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	for _, v := range Versions() {
		s := load(t, v)
		for _, uid := range s.ClassUIDs() {
			txt, err := s.AvroSchema(uid)
			if err != nil {
				t.Fatal(err)
			}
			again, _ := s.AvroSchema(uid)
			if again != txt {
				t.Fatalf("%s %d: not deterministic", v, uid)
			}
			sc := schema.Schema{Subject: "x", Version: 1, Type: schema.TypeAvro, Bytes: []byte(txt)}
			if _, err := sc.Serde(); err != nil {
				t.Fatalf("%s class %d: %v", v, uid, err)
			}
			var root struct {
				Fields []struct {
					Name string `json:"name"`
				} `json:"fields"`
			}
			_ = json.Unmarshal([]byte(txt), &root)
			for _, f := range root.Fields {
				if !name.MatchString(f.Name) {
					t.Fatalf("%s %d: field %q is not an Avro name", v, uid, f.Name)
				}
			}
		}
	}
}

// TestAvroSchema_DepthMargin: one level deeper than AvroObjectDepth still
// passes Conduit's Avro complexity bound for every class of both versions.
func TestAvroSchema_DepthMargin(t *testing.T) {
	for _, v := range Versions() {
		s := load(t, v)
		for _, uid := range s.ClassUIDs() {
			txt, err := s.avroSchema(uid, AvroObjectDepth+1)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := (schema.Schema{Type: schema.TypeAvro, Bytes: []byte(txt)}).Serde(); err != nil {
				t.Fatalf("%s class %d at depth %d: %v", v, uid, AvroObjectDepth+1, err)
			}
		}
	}
}

func TestAvroSchema_Shape(t *testing.T) {
	s := load(t, Version130)
	txt, err := s.AvroSchema(6003)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"name":"class_api_activity","namespace":"ocsf.v1_3_0"`,
		`{"name":"class_uid","type":"int"}`,
		`{"name":"time","type":"long"}`,
		`{"name":"unmapped","type":["null",{"type":"map","values":"string"}],"default":null}`,
		`"name":"actor_d4"`, `"name":"user_d3"`,
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("schema lacks %s", want)
		}
	}
	subj, _ := s.SchemaSubject(6003)
	if subj != "ocsf.v1_3_0.api_activity" {
		t.Fatalf("subject %s", subj)
	}
	sc := schema.Schema{Subject: subj, Version: 1, Type: schema.TypeAvro, Bytes: []byte(txt)}
	serde, err := sc.Serde()
	if err != nil {
		t.Fatal(err)
	}
	_ = serde
	_ = context.Background()
}
