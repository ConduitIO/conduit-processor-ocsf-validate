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

// Command ocsfgen compiles an ocsf/ocsf-schema source tree into the JSON
// embedded by package ocsf.
//
// It clones the repository at a pinned tag, refuses to continue unless the tag
// points at the pinned commit and version.json names the expected version,
// and resolves the schema the way the OCSF server does:
//
//   - a class or object starts from its parent ("extends"), recursively;
//   - "$include" files (includes/*.json, profiles/*.json) are merged into the
//     file's own attributes first, the file's own entries winning; attributes
//     that come from a profile carry that profile's name unless the file sets
//     "profile": null;
//   - every attribute takes caption, type, is_array and enum from
//     dictionary.json, then the class or object entry deep-merges over it;
//     enums are merged as a union (a class adds activities to base_event's 0
//     and 99);
//   - the datetime profile adds a <name>_dt sibling of type datetime_t for
//     every timestamp_t attribute;
//   - class_uid is the category uid * 1000 + the class uid; base_event is 0.
//
// Usage: go run ./internal/ocsfgen -tag 1.10 -commit <sha> -version 1.10.0 -out ocsf/schema_1_10_0.json
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/conduitio/conduit-processor-ocsf-validate/ocsf"
)

const repository = "https://github.com/ocsf/ocsf-schema"

func main() {
	tag := flag.String("tag", "", "tag of ocsf/ocsf-schema")
	commit := flag.String("commit", "", "commit the tag must point at")
	version := flag.String("version", "", "version version.json must name")
	src := flag.String("src", "", "use this checkout instead of cloning (its HEAD must still be -commit)")
	out := flag.String("out", "", "output file")
	flag.Parse()
	if err := run(*tag, *commit, *version, *src, *out); err != nil {
		fmt.Fprintln(os.Stderr, "ocsfgen:", err)
		os.Exit(1)
	}
}

func run(tag, commit, version, src, out string) error {
	if tag == "" || commit == "" || version == "" || out == "" {
		return errors.New("-tag, -commit, -version and -out are required")
	}
	if src == "" {
		dir, err := os.MkdirTemp("", "ocsf-schema-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		cmd := exec.Command("git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--depth", "1", "--branch", tag, repository, dir)
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("clone %s@%s: %w", repository, tag, err)
		}
		src = dir
	}
	head, err := exec.Command("git", "-C", src, "rev-parse", "HEAD").Output()
	if err != nil {
		return fmt.Errorf("rev-parse: %w", err)
	}
	if got := strings.TrimSpace(string(head)); got != commit {
		return fmt.Errorf("tag %s is at %s, not the pinned %s: the tag moved; review the change before re-pinning", tag, got, commit)
	}
	var vj struct{ Version string }
	if err := readJSON(filepath.Join(src, "version.json"), &vj); err != nil {
		return err
	}
	if vj.Version != version {
		return fmt.Errorf("version.json says %q, want %q", vj.Version, version)
	}
	s, err := compile(src)
	if err != nil {
		return err
	}
	s.Version = version
	s.Source = ocsf.Source{Repository: repository, Tag: tag, Commit: commit}
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(b, '\n'), 0o600)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// raw is a class, object, profile or include file.
type raw struct {
	Name       string                     `json:"name"`
	Caption    string                     `json:"caption"`
	Extends    string                     `json:"extends"`
	UID        *int                       `json:"uid"`
	Category   string                     `json:"category"`
	Profiles   []string                   `json:"profiles"`
	Deprecated json.RawMessage            `json:"@deprecated"`
	Meta       string                     `json:"meta"`
	Attributes map[string]json.RawMessage `json:"attributes"`
}

// attr is an attribute while it is being merged. Fields are pointers so that
// "not set here" differs from "set to the zero value".
type attr struct {
	Caption     *string                    `json:"caption"`
	Type        *string                    `json:"type"`
	IsArray     *bool                      `json:"is_array"`
	Requirement *string                    `json:"requirement"`
	Profile     *json.RawMessage           `json:"profile"`
	Enum        map[string]json.RawMessage `json:"enum"`
	Deprecated  json.RawMessage            `json:"@deprecated"`
}

// decodeAttr decodes an attribute entry. "profile": null is kept as a set
// field (it detaches the attribute from an included profile), which plain
// json.Unmarshal would turn into "not set".
func decodeAttr(b json.RawMessage) (*attr, error) {
	var a attr
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, &keys); err != nil {
		return nil, err
	}
	if p, ok := keys["profile"]; ok {
		a.Profile = &p
	}
	return &a, nil
}

func (a *attr) merge(o *attr) {
	if o.Caption != nil {
		a.Caption = o.Caption
	}
	if o.Type != nil {
		a.Type = o.Type
	}
	if o.IsArray != nil {
		a.IsArray = o.IsArray
	}
	if o.Requirement != nil {
		a.Requirement = o.Requirement
	}
	if o.Profile != nil {
		a.Profile = o.Profile
	}
	if len(o.Deprecated) > 0 {
		a.Deprecated = o.Deprecated
	}
	for k, v := range o.Enum {
		if a.Enum == nil {
			a.Enum = map[string]json.RawMessage{}
		}
		a.Enum[k] = v
	}
}

func (a *attr) clone() *attr {
	c := *a
	if a.Enum != nil {
		c.Enum = make(map[string]json.RawMessage, len(a.Enum))
		for k, v := range a.Enum {
			c.Enum[k] = v
		}
	}
	return &c
}

type compiler struct {
	root        string
	dict        map[string]*attr
	types       map[string]*ocsf.Type
	cats        map[string]int
	catCaptions map[string]string
	events      map[string]*raw
	objects     map[string]*raw
	resolved    map[string]map[string]*attr // "event:name" / "object:name"
	stack       map[string]bool
}

func compile(root string) (*ocsf.Schema, error) {
	c := &compiler{
		root: root, events: map[string]*raw{}, objects: map[string]*raw{},
		resolved: map[string]map[string]*attr{}, stack: map[string]bool{},
	}
	if err := c.loadDictionary(); err != nil {
		return nil, err
	}
	var cats struct {
		Attributes map[string]struct {
			UID     int    `json:"uid"`
			Caption string `json:"caption"`
		} `json:"attributes"`
	}
	if err := readJSON(filepath.Join(root, "categories.json"), &cats); err != nil {
		return nil, err
	}
	c.cats = map[string]int{}
	c.catCaptions = map[string]string{}
	for k, v := range cats.Attributes {
		c.cats[k] = v.UID
		c.catCaptions[k] = v.Caption
	}
	if err := c.loadDir("events", c.events); err != nil {
		return nil, err
	}
	if err := c.loadDir("objects", c.objects); err != nil {
		return nil, err
	}

	s := &ocsf.Schema{Types: c.types, Classes: map[string]*ocsf.Class{}, Objects: map[string]*ocsf.Object{}}
	for name, r := range c.objects {
		attrs, err := c.resolve("object", name)
		if err != nil {
			return nil, err
		}
		out, err := c.finish(attrs, fmt.Sprintf("object %s", name))
		if err != nil {
			return nil, err
		}
		s.Objects[name] = &ocsf.Object{Name: name, Caption: r.Caption, Deprecated: len(r.Deprecated) > 0, Attributes: out}
	}
	for name, r := range c.events {
		if r.UID == nil && name != "base_event" {
			continue // a category-level class such as iam
		}
		cat, err := c.category(name)
		if err != nil {
			return nil, err
		}
		uid, catUID := 0, 0 // base_event is class 0 in category 0
		if name != "base_event" {
			uid = *r.UID
			var ok bool
			if catUID, ok = c.cats[cat]; !ok {
				return nil, fmt.Errorf("class %s: unknown category %q", name, cat)
			}
			uid += catUID * 1000
		}
		attrs, err := c.resolve("event", name)
		if err != nil {
			return nil, err
		}
		out, err := c.finish(attrs, fmt.Sprintf("class %s", name))
		if err != nil {
			return nil, err
		}
		classify(out, uid, r.Caption, catUID, c.catCaptions[cat])
		key := strconv.Itoa(uid)
		if prev, dup := s.Classes[key]; dup {
			return nil, fmt.Errorf("class uid %d used by %s and %s", uid, prev.Name, name)
		}
		s.Classes[key] = &ocsf.Class{
			UID: uid, Name: name, Caption: r.Caption, Category: cat, CategoryUID: catUID,
			Deprecated: len(r.Deprecated) > 0, Profiles: c.profiles(name), Attributes: out,
		}
	}
	if _, ok := s.Classes["0"]; !ok {
		return nil, errors.New("no base_event (class 0)")
	}
	return s, nil
}

// classify narrows the classification enums the way the OCSF server does:
// class_uid and category_uid to this class's values (base_event's enums say
// 0), and type_uid to class_uid*100 + each activity_id.
func classify(attrs map[string]*ocsf.Attribute, uid int, caption string, catUID int, catCaption string) {
	if a := attrs["class_uid"]; a != nil {
		a.Enum = map[string]string{strconv.Itoa(uid): caption}
	}
	if a := attrs["category_uid"]; a != nil {
		if uid == 0 {
			catCaption = "Uncategorized"
		}
		a.Enum = map[string]string{strconv.Itoa(catUID): catCaption}
	}
	act, tu := attrs["activity_id"], attrs["type_uid"]
	if act == nil || tu == nil {
		return
	}
	tu.Enum = make(map[string]string, len(act.Enum))
	for k, v := range act.Enum {
		id, err := strconv.Atoi(k)
		if err != nil {
			continue
		}
		tu.Enum[strconv.FormatInt(ocsf.TypeUID(uid, id), 10)] = caption + ": " + v
	}
}

func (c *compiler) loadDictionary() error {
	var d struct {
		Attributes map[string]*attr `json:"attributes"`
		Types      struct {
			Attributes map[string]struct {
				Type   string  `json:"type"`
				Regex  string  `json:"regex"`
				MaxLen int     `json:"max_len"`
				Range  []int64 `json:"range"`
			} `json:"attributes"`
		} `json:"types"`
	}
	if err := readJSON(filepath.Join(c.root, "dictionary.json"), &d); err != nil {
		return err
	}
	c.dict = d.Attributes
	c.types = map[string]*ocsf.Type{}
	for name, t := range d.Types.Attributes {
		c.types[name] = &ocsf.Type{Name: name, Base: t.Type, Regex: t.Regex, MaxLen: t.MaxLen, Range: t.Range}
	}
	return nil
}

func (c *compiler) loadDir(dir string, into map[string]*raw) error {
	return filepath.WalkDir(filepath.Join(c.root, dir), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		var r raw
		if err := readJSON(p, &r); err != nil {
			return err
		}
		if r.Name == "" {
			return fmt.Errorf("%s: no name", p)
		}
		if _, dup := into[r.Name]; dup {
			return fmt.Errorf("%s: duplicate %s name %q", p, dir, r.Name)
		}
		into[r.Name] = &r
		return nil
	})
}

func (c *compiler) category(name string) (string, error) {
	for i := 0; name != ""; i++ {
		r, ok := c.events[name]
		if !ok || i > 32 {
			return "", fmt.Errorf("class %q: broken extends chain", name)
		}
		if r.Category != "" {
			return r.Category, nil
		}
		name = r.Extends
	}
	return "", nil
}

func (c *compiler) profiles(name string) []string {
	set := map[string]bool{}
	for i := 0; name != "" && i < 32; i++ {
		r := c.events[name]
		if r == nil {
			break
		}
		for _, p := range r.Profiles {
			set[p] = true
		}
		name = r.Extends
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// resolve returns the merged attributes of an event class or object.
func (c *compiler) resolve(kind, name string) (map[string]*attr, error) {
	key := kind + ":" + name
	if a, ok := c.resolved[key]; ok {
		return a, nil
	}
	if c.stack[key] {
		return nil, fmt.Errorf("%s %s: extends cycle", kind, name)
	}
	c.stack[key] = true
	defer delete(c.stack, key)
	files := c.events
	if kind == "object" {
		files = c.objects
	}
	r, ok := files[name]
	if !ok {
		return nil, fmt.Errorf("%s %q not found", kind, name)
	}
	out := map[string]*attr{}
	if r.Extends != "" {
		parent, err := c.resolve(kind, r.Extends)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", kind, name, err)
		}
		for k, v := range parent {
			out[k] = v.clone()
		}
	}
	local, err := c.local(r, fmt.Sprintf("%s %s", kind, name))
	if err != nil {
		return nil, err
	}
	for k, v := range local {
		if cur, ok := out[k]; ok {
			cur.merge(v)
		} else {
			out[k] = v
		}
	}
	c.resolved[key] = out
	return out, nil
}

// local merges a file's includes and its own attributes; its own win.
func (c *compiler) local(r *raw, where string) (map[string]*attr, error) {
	out := map[string]*attr{}
	if inc, ok := r.Attributes["$include"]; ok {
		var paths []string
		if err := json.Unmarshal(inc, &paths); err != nil {
			var one string
			if err := json.Unmarshal(inc, &one); err != nil {
				return nil, fmt.Errorf("%s: $include: %w", where, err)
			}
			paths = []string{one}
		}
		for _, p := range paths {
			var ir raw
			if err := readJSON(filepath.Join(c.root, p), &ir); err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			isProfile := ir.Meta == "profile" || strings.HasPrefix(p, "profiles/")
			for k, v := range ir.Attributes {
				a, err := decodeAttr(v)
				if err != nil {
					return nil, fmt.Errorf("%s: %s %s: %w", where, p, k, err)
				}
				if isProfile && a.Profile == nil {
					pn := json.RawMessage(strconv.Quote(ir.Name))
					a.Profile = &pn
				}
				if cur, ok := out[k]; ok {
					cur.merge(a)
				} else {
					out[k] = a
				}
			}
		}
	}
	for k, v := range r.Attributes {
		if k == "$include" {
			continue
		}
		a, err := decodeAttr(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", where, k, err)
		}
		if cur, ok := out[k]; ok {
			cur.merge(a)
		} else {
			out[k] = a
		}
	}
	return out, nil
}

// finish lays the dictionary under each attribute and converts it.
func (c *compiler) finish(attrs map[string]*attr, where string) (map[string]*ocsf.Attribute, error) {
	out := make(map[string]*ocsf.Attribute, len(attrs))
	for name, a := range attrs {
		d, ok := c.dict[name]
		if !ok {
			return nil, fmt.Errorf("%s: attribute %q is not in dictionary.json", where, name)
		}
		m := d.clone()
		m.Profile = nil
		m.merge(a)
		oa, err := c.convert(m, where, name)
		if err != nil {
			return nil, err
		}
		out[name] = oa
	}
	// The datetime profile: a <name>_dt sibling for every timestamp_t.
	for name, a := range out {
		if a.Type == "timestamp_t" {
			dt := name + "_dt"
			if _, exists := out[dt]; !exists {
				out[dt] = &ocsf.Attribute{Type: "datetime_t", IsArray: a.IsArray, Requirement: ocsf.Optional, Profile: "datetime"}
			}
		}
	}
	return out, nil
}

func (c *compiler) convert(m *attr, where, name string) (*ocsf.Attribute, error) {
	if m.Type == nil || *m.Type == "" {
		return nil, fmt.Errorf("%s: attribute %q has no type", where, name)
	}
	t := *m.Type
	switch {
	case strings.HasSuffix(t, "_t"):
		if _, ok := c.types[t]; !ok {
			return nil, fmt.Errorf("%s: attribute %q: unknown type %q", where, name, t)
		}
	case t == ocsf.TypeObject:
	default:
		if _, ok := c.objects[t]; !ok {
			return nil, fmt.Errorf("%s: attribute %q: unknown object %q", where, name, t)
		}
	}
	oa := &ocsf.Attribute{Type: t, Requirement: ocsf.Optional, Deprecated: len(m.Deprecated) > 0}
	if m.IsArray != nil {
		oa.IsArray = *m.IsArray
	}
	if m.Requirement != nil {
		oa.Requirement = *m.Requirement
	}
	switch oa.Requirement {
	case ocsf.Required, ocsf.Recommended, ocsf.Optional:
	default:
		return nil, fmt.Errorf("%s: attribute %q: unknown requirement %q", where, name, oa.Requirement)
	}
	if m.Profile != nil {
		var p *string
		if err := json.Unmarshal(*m.Profile, &p); err != nil {
			return nil, fmt.Errorf("%s: attribute %q: profile: %w", where, name, err)
		}
		if p != nil {
			oa.Profile = *p
		}
	}
	if len(m.Enum) > 0 {
		oa.Enum = make(map[string]string, len(m.Enum))
		for k, v := range m.Enum {
			var e struct {
				Caption string `json:"caption"`
			}
			if err := json.Unmarshal(v, &e); err != nil {
				return nil, fmt.Errorf("%s: attribute %q: enum %q: %w", where, name, k, err)
			}
			oa.Enum[k] = e.Caption
		}
	}
	return oa, nil
}
