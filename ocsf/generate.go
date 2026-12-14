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

// The pinned ocsf/ocsf-schema trees. A tag that moves fails the generator
// (it checks the commit), so a change upstream is reviewed before re-pinning.
// The 1.10.0 release is tagged "1.10", not "1.10.0".
//
//go:generate go run ../internal/ocsfgen -tag 1.3.0 -commit c8bde8c4cc7e93bb4a36e873623bbe099da22fb5 -version 1.3.0 -out schema_1_3_0.json
//go:generate go run ../internal/ocsfgen -tag 1.10 -commit 2d209039d9c476ab76e83fb58b6f99374d40a994 -version 1.10.0 -out schema_1_10_0.json
