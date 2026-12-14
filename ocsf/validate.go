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
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Stable rule codes of a Violation. Codes are API: never renamed or reused.
const (
	CodeClassUnknown          = "ocsf.validate.class_unknown"
	CodeClassificationInvalid = "ocsf.validate.classification_mismatch"
	CodeVersionMismatch       = "ocsf.validate.version_mismatch"
	CodeRequired              = "ocsf.validate.attribute_required"
	CodeUnknownAttribute      = "ocsf.validate.attribute_unknown"
	CodeType                  = "ocsf.validate.type_mismatch"
	CodeConstraint            = "ocsf.validate.constraint_violated"
	CodeEnum                  = "ocsf.validate.enum_value_unknown"
	CodeUnmappedNotObject     = "ocsf.validate.unmapped_not_object"
	CodeTooDeep               = "ocsf.validate.too_deep"
)

const typeInteger = "integer_t"

// MaxDepth is how deep objects and arrays may nest in an event. Deeper input
// is refused rather than walked (a crafted event must not exhaust the stack).
const MaxDepth = 64

// Violation is one rule an event breaks. It never contains attribute values,
// so it is safe to log.
type Violation struct {
	Code string
	// Path is the attribute path, for example "actor.user.uid" or
	// "resources[2].type"; empty for the event as a whole.
	Path string
	Rule string
}

func (v Violation) String() string {
	p := v.Path
	if p == "" {
		p = "(event)"
	}
	return v.Code + " at " + p + ": " + v.Rule
}

// Options change what Validate checks.
type Options struct {
	// MaxViolations stops collecting after this many; 0 means 50.
	MaxViolations int
}

// Validate checks event, a decoded JSON object (map[string]any whose numbers
// are json.Number, float64 or Go integer types), against this schema:
//
//   - class_uid names a class of this version; category_uid and type_uid
//     agree with it and with activity_id;
//   - metadata.version equals Schema.Version;
//   - every required attribute is present (a profile's required attributes
//     only when metadata.profiles names the profile), at every level;
//   - every attribute is known to its class or object;
//   - every value has its attribute's type, array-ness and type constraints
//     (regex, max_len, range), and enum attributes hold a listed value;
//   - unmapped, at any level, is an object; its content is not checked.
//
// Validate never modifies event. It returns nil when the event is valid.
func (s *Schema) Validate(event map[string]any, opts Options) []Violation {
	v := &validator{s: s, max: opts.MaxViolations}
	if v.max <= 0 {
		v.max = 50
	}
	v.event(event)
	return v.out
}

type validator struct {
	s        *Schema
	max      int
	out      []Violation
	profiles map[string]bool
}

func (v *validator) addf(code, path, format string, args ...any) {
	if len(v.out) < v.max {
		v.out = append(v.out, Violation{Code: code, Path: path, Rule: fmt.Sprintf(format, args...)})
	}
}

func (v *validator) full() bool { return len(v.out) >= v.max }

func (v *validator) event(e map[string]any) {
	uid, ok := intValue(e["class_uid"])
	if !ok {
		if _, present := e["class_uid"]; present {
			v.addf(CodeType, "class_uid", "must be an integer")
		} else {
			v.addf(CodeRequired, "class_uid", "required attribute missing")
		}
		return
	}
	c, ok := v.s.Class(int(uid))
	if !ok {
		v.addf(CodeClassUnknown, "class_uid", "%d is not a class of OCSF %s", uid, v.s.Version)
		return
	}
	v.profiles = map[string]bool{}
	if md, ok := e["metadata"].(map[string]any); ok {
		if ver, ok := md["version"].(string); ok && ver != v.s.Version {
			v.addf(CodeVersionMismatch, "metadata.version", "is %q, the processor validates OCSF %s", truncate(ver, 32), v.s.Version)
		}
		if ps, ok := md["profiles"].([]any); ok {
			for _, p := range ps {
				if ps, ok := p.(string); ok {
					v.profiles[ps] = true
				}
			}
		}
	}
	if cat, ok := intValue(e["category_uid"]); ok && cat != int64(c.CategoryUID) {
		v.addf(CodeClassificationInvalid, "category_uid", "is %d, class %d (%s) is in category %d", cat, c.UID, c.Name, c.CategoryUID)
	}
	act, okA := intValue(e["activity_id"])
	if tu, ok := intValue(e["type_uid"]); ok && okA && tu != TypeUID(c.UID, int(act)) {
		v.addf(CodeClassificationInvalid, "type_uid", "is %d, class_uid*100+activity_id is %d", tu, TypeUID(c.UID, int(act)))
	}
	v.attrs(c.Attributes, e, "", 0)
}

// attrs checks an object's attributes: required first, then each value.
func (v *validator) attrs(defs map[string]*Attribute, obj map[string]any, path string, depth int) {
	if depth > MaxDepth {
		v.addf(CodeTooDeep, path, "nested deeper than %d levels", MaxDepth)
		return
	}
	for _, name := range sortedKeys(defs) {
		a := defs[name]
		if a.Requirement != Required || (a.Profile != "" && !v.profiles[a.Profile]) {
			continue
		}
		if val, ok := obj[name]; !ok || val == nil {
			v.addf(CodeRequired, join(path, name), "required attribute missing")
		}
	}
	for _, name := range sortedKeys(obj) {
		if v.full() {
			return
		}
		val := obj[name]
		p := join(path, name)
		a, ok := defs[name]
		if !ok {
			v.addf(CodeUnknownAttribute, p, "not an attribute of this class or object; put source fields in unmapped")
			continue
		}
		if val == nil {
			continue // null is "not set"
		}
		if name == "unmapped" {
			if _, ok := val.(map[string]any); !ok {
				v.addf(CodeUnmappedNotObject, p, "must be an object")
			}
			continue
		}
		v.value(a, val, p, depth+1)
	}
}

func (v *validator) value(a *Attribute, val any, path string, depth int) {
	if a.IsArray {
		arr, ok := val.([]any)
		if !ok {
			v.addf(CodeType, path, "must be an array of %s", a.Type)
			return
		}
		if depth > MaxDepth {
			v.addf(CodeTooDeep, path, "nested deeper than %d levels", MaxDepth)
			return
		}
		for i, el := range arr {
			if v.full() {
				return
			}
			if el == nil {
				v.addf(CodeType, path+"["+strconv.Itoa(i)+"]", "array element is null")
				continue
			}
			v.one(a, el, path+"["+strconv.Itoa(i)+"]", depth+1)
		}
		return
	}
	v.one(a, val, path, depth)
}

func (v *validator) one(a *Attribute, val any, path string, depth int) {
	switch {
	case a.Type == TypeObject:
		if _, ok := val.(map[string]any); !ok {
			v.addf(CodeType, path, "must be an object")
		}
		if depth > MaxDepth {
			v.addf(CodeTooDeep, path, "nested deeper than %d levels", MaxDepth)
		}
	case a.IsPrimitive():
		v.primitive(a, val, path)
	default:
		obj, ok := val.(map[string]any)
		if !ok {
			v.addf(CodeType, path, "must be a %s object", a.Type)
			return
		}
		o, ok := v.s.Objects[a.Type]
		if !ok {
			v.addf(CodeType, path, "object type %s is not in the schema", a.Type)
			return
		}
		v.attrs(o.Attributes, obj, path, depth+1)
	}
}

func (v *validator) primitive(a *Attribute, val any, path string) {
	base := v.s.BaseType(a.Type)
	t := v.s.Types[a.Type]
	switch base {
	case "boolean_t":
		if _, ok := val.(bool); !ok {
			v.addf(CodeType, path, "must be a boolean (%s)", a.Type)
		}
	case typeInteger, "long_t":
		n, ok := intValue(val)
		if !ok {
			v.addf(CodeType, path, "must be an integer (%s)", a.Type)
			return
		}
		if base == typeInteger && (n < math.MinInt32 || n > math.MaxInt32) {
			v.addf(CodeType, path, "%d does not fit integer_t (32 bit)", n)
			return
		}
		if t != nil && len(t.Range) == 2 && (n < t.Range[0] || n > t.Range[1]) {
			v.addf(CodeConstraint, path, "%d is outside %s range [%d, %d]", n, a.Type, t.Range[0], t.Range[1])
		}
		// class_uid and category_uid are checked once, in event, with
		// class_unknown and classification_mismatch.
		if len(a.Enum) > 0 && path != "class_uid" && path != "category_uid" {
			if _, ok := a.Enum[strconv.FormatInt(n, 10)]; !ok {
				v.addf(CodeEnum, path, "%d is not a value of this enum (%s)", n, enumKeys(a.Enum))
			}
		}
	case "float_t":
		if _, ok := floatValue(val); !ok {
			v.addf(CodeType, path, "must be a number (%s)", a.Type)
		}
	case "string_t":
		str, ok := val.(string)
		if !ok {
			v.addf(CodeType, path, "must be a string (%s)", a.Type)
			return
		}
		v.stringConstraints(a, str, path)
	case "json_t":
		// any JSON value
	default:
		v.addf(CodeType, path, "unknown primitive type %s", a.Type)
	}
}

func (v *validator) stringConstraints(a *Attribute, str, path string) {
	for name := a.Type; name != ""; {
		t, ok := v.s.Types[name]
		if !ok {
			break
		}
		if t.MaxLen > 0 && utf8.RuneCountInString(str) > t.MaxLen {
			v.addf(CodeConstraint, path, "longer than %s max_len %d", name, t.MaxLen)
		}
		if t.Regex != "" {
			if re := compiled(t.Regex); re != nil && !re.MatchString(str) {
				v.addf(CodeConstraint, path, "does not match the %s pattern", name)
			}
		}
		name = t.Base
	}
	if len(a.Enum) > 0 {
		if _, ok := a.Enum[str]; !ok {
			v.addf(CodeEnum, path, "is not a value of this enum (%s)", enumKeys(a.Enum))
		}
	}
}

var regexCache sync.Map

// compiled returns the compiled pattern, or nil when OCSF's pattern is not
// valid RE2 (it is then not enforced; the schema tests list such patterns).
func compiled(pattern string) *regexp.Regexp {
	if re, ok := regexCache.Load(pattern); ok {
		r, _ := re.(*regexp.Regexp)
		return r
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = nil
	}
	regexCache.Store(pattern, re)
	return re
}

// intValue accepts any JSON or Go number that is an exact integer.
func intValue(x any) (int64, bool) {
	switch n := x.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		f, err := n.Float64()
		if err != nil || f != math.Trunc(f) || f < math.MinInt64 || f >= math.MaxInt64 {
			return 0, false
		}
		return int64(f), true
	case float64:
		if n != math.Trunc(n) || n < math.MinInt64 || n >= math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case float32:
		return intValue(float64(n))
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		if n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case uint:
		if uint64(n) > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	}
	return 0, false
}

func floatValue(x any) (float64, bool) {
	switch n := x.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	case float32:
		return float64(n), true
	}
	if i, ok := intValue(x); ok {
		return float64(i), true
	}
	return 0, false
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func enumKeys(e map[string]string) string {
	keys := sortedKeys(e)
	if len(keys) > 12 {
		keys = append(keys[:12], "...")
	}
	return strings.Join(keys, ", ")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
