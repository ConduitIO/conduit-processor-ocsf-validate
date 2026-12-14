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

// Package ocsf is the Open Cybersecurity Schema Framework (OCSF) for Conduit
// processors, compiled from the official ocsf/ocsf-schema release tags.
//
// Two versions are built in (design decision D4 of ConduitIO/conduit#3799):
// [Version130], the last version Amazon Security Lake accepts, and [Version1100], the
// current release. Each is compiled by internal/ocsfgen from a pinned tag and
// commit (see [Source]) and embedded as JSON; nothing is fetched at run time.
//
// What the compiled schema holds, per version:
//
//   - every event class, with its uid (category_uid*1000 + class uid), its
//     category and its attributes after inheritance ("extends"), includes
//     ("$include") and profiles are resolved;
//   - every object, resolved the same way;
//   - for each attribute: its data type (a primitive type such as string_t or
//     timestamp_t, "object" for any object, or the name of an OCSF object),
//     whether it is an array, its requirement, the profile it belongs to (empty
//     for core attributes), its enum values and whether it is deprecated;
//   - the primitive types with their base type and constraints (regex,
//     max_len, range).
//
// Descriptions are not kept. Extensions are not included.
//
// [Schema.Validate] checks an event against a class; [Schema.AvroSchema]
// builds the record schema of a class for Conduit's schema support.
//
// The package is safe for concurrent use. Schemas are parsed on first use.
package ocsf
