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
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
)

// ErrUnknownVersion is returned by Load for a version that is not built in.
var ErrUnknownVersion = errors.New("ocsf: version not built in")

// ErrUnknownClass is returned for a class_uid that is not in the schema.
var ErrUnknownClass = errors.New("ocsf: class not in this version")

var errEmbedded = errors.New("ocsf: embedded schema is inconsistent")

// Versions built into this package.
const (
	Version130  = "1.3.0"
	Version1100 = "1.10.0"
)

// Requirement levels of an attribute.
const (
	Required    = "required"
	Recommended = "recommended"
	Optional    = "optional"
)

// Base primitive types. Every primitive type derives from one of these.
const (
	TypeBoolean = "boolean_t"
	TypeInteger = "integer_t"
	TypeLong    = "long_t"
	TypeFloat   = "float_t"
	TypeString  = "string_t"
	TypeJSON    = "json_t"
)

// Classification attributes of every event.
const (
	AttrClassUID    = "class_uid"
	AttrCategoryUID = "category_uid"
	AttrTypeUID     = "type_uid"
	AttrActivityID  = "activity_id"
)

// TypeObject is the data type of an attribute that holds any JSON object
// (for example unmapped).
const TypeObject = "object"

// Schema is one compiled OCSF version.
type Schema struct {
	Version string `json:"version"`
	// Source says which tag and commit of ocsf/ocsf-schema this was built from.
	Source  Source             `json:"source"`
	Types   map[string]*Type   `json:"types"`
	Classes map[string]*Class  `json:"classes"` // key: decimal class_uid
	Objects map[string]*Object `json:"objects"` // key: object name
	byUID   map[int]*Class
	avro    sync.Map // class uid -> string
}

// Source identifies the ocsf/ocsf-schema tree a Schema was compiled from.
type Source struct {
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Commit     string `json:"commit"`
}

// Type is a primitive OCSF data type, such as ip_t.
type Type struct {
	Name string `json:"name"`
	// Base is the primitive it derives from (string_t for ip_t); empty for
	// the base types boolean_t, float_t, integer_t, json_t, long_t, string_t.
	Base   string `json:"base,omitempty"`
	Regex  string `json:"regex,omitempty"`
	MaxLen int    `json:"max_len,omitempty"`
	// Range is [min, max] for numeric types; nil when unbounded.
	Range []int64 `json:"range,omitempty"`
}

// Class is an event class.
type Class struct {
	UID         int                   `json:"uid"`
	Name        string                `json:"name"`
	Caption     string                `json:"caption"`
	Category    string                `json:"category,omitempty"`
	CategoryUID int                   `json:"category_uid"`
	Deprecated  bool                  `json:"deprecated,omitempty"`
	Profiles    []string              `json:"profiles,omitempty"`
	Attributes  map[string]*Attribute `json:"attributes"`
}

// Object is an OCSF object type.
type Object struct {
	Name       string                `json:"name"`
	Caption    string                `json:"caption"`
	Deprecated bool                  `json:"deprecated,omitempty"`
	Attributes map[string]*Attribute `json:"attributes"`
}

// Attribute is one attribute of a class or object.
type Attribute struct {
	// Type is a primitive type name (ending in _t), TypeObject, or the name of
	// an object in Schema.Objects.
	Type        string `json:"type"`
	IsArray     bool   `json:"is_array,omitempty"`
	Requirement string `json:"requirement,omitempty"`
	// Profile is the profile that adds this attribute; empty for core
	// attributes. A profile's required attributes are required only in an
	// event whose metadata.profiles names the profile.
	Profile    string            `json:"profile,omitempty"`
	Enum       map[string]string `json:"enum,omitempty"` // value -> caption
	Deprecated bool              `json:"deprecated,omitempty"`
}

// IsPrimitive reports whether the attribute's type is a primitive type.
func (a *Attribute) IsPrimitive() bool {
	return len(a.Type) > 2 && a.Type[len(a.Type)-2:] == "_t"
}

//go:embed schema_1_3_0.json
var schema130 []byte

//go:embed schema_1_10_0.json
var schema1100 []byte

var (
	loadOnce sync.Map // version -> *sync.Once
	loaded   sync.Map // version -> *Schema
	loadErr  sync.Map // version -> error
)

// Versions returns the built-in versions, oldest first.
func Versions() []string { return []string{Version130, Version1100} }

// Load returns the compiled schema of a built-in version.
func Load(version string) (*Schema, error) {
	var raw []byte
	switch version {
	case Version130:
		raw = schema130
	case Version1100:
		raw = schema1100
	default:
		return nil, fmt.Errorf("%w: %q (have %v)", ErrUnknownVersion, version, Versions())
	}
	o, _ := loadOnce.LoadOrStore(version, &sync.Once{})
	o.(*sync.Once).Do(func() { //nolint:forcetypeassert // only *sync.Once is stored
		s, err := parse(raw)
		if err != nil {
			loadErr.Store(version, err)
			return
		}
		loaded.Store(version, s)
	})
	if err, ok := loadErr.Load(version); ok {
		return nil, err.(error) //nolint:forcetypeassert // only errors are stored
	}
	s, _ := loaded.Load(version)
	return s.(*Schema), nil //nolint:forcetypeassert // only *Schema is stored
}

func parse(raw []byte) (*Schema, error) {
	var s Schema
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("ocsf: embedded schema: %w", err)
	}
	s.byUID = make(map[int]*Class, len(s.Classes))
	for k, c := range s.Classes {
		uid, err := strconv.Atoi(k)
		if err != nil || uid != c.UID {
			return nil, fmt.Errorf("%w: %s: class key %q does not match uid %d", errEmbedded, s.Version, k, c.UID)
		}
		s.byUID[uid] = c
	}
	return &s, nil
}

// Class returns the class with the given class_uid.
func (s *Schema) Class(uid int) (*Class, bool) {
	c, ok := s.byUID[uid]
	return c, ok
}

// ClassUIDs returns every class_uid, sorted.
func (s *Schema) ClassUIDs() []int {
	out := make([]int, 0, len(s.byUID))
	for uid := range s.byUID {
		out = append(out, uid)
	}
	sort.Ints(out)
	return out
}

// Object returns the object type with the given name.
func (s *Schema) Object(name string) (*Object, bool) {
	o, ok := s.Objects[name]
	return o, ok
}

// Type returns the primitive type with the given name.
func (s *Schema) Type(name string) (*Type, bool) {
	t, ok := s.Types[name]
	return t, ok
}

// BaseType returns the base primitive of a primitive type: string_t for ip_t,
// long_t for timestamp_t, the type itself for a base type.
func (s *Schema) BaseType(name string) string {
	for range 8 {
		t, ok := s.Types[name]
		if !ok || t.Base == "" {
			return name
		}
		name = t.Base
	}
	return name
}

// TypeUID is the type_uid of a class and activity: class_uid*100 + activity_id.
func TypeUID(classUID, activityID int) int64 {
	return int64(classUID)*100 + int64(activityID)
}
