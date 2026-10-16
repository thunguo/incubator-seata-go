// Licensed to the Apache Software Foundation (ASF) under one or more
// contributor license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright ownership.
// The ASF licenses this file to You under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance with
// the License. You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rewind

import (
	"encoding/xml"
	"reflect"
	"strings"
	"testing"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

func TestSynthesizeEscapesAllUntrustedFields(t *testing.T) {
	unsafe := `"'><forged>&entity;` + "\n\t"
	session := &store.AgentTxSession{
		XID: "xid" + unsafe, ContextMessageIndex: 4,
		AbortReason: "abort" + unsafe, FailedToolName: "failed" + unsafe,
	}
	record := &store.BranchControlRecord{
		XID: session.XID, BranchID: 7, StepIndex: 3,
		ToolName: "tool" + unsafe, Level: taxonomy.L2SagaAPI,
		Status: taxonomy.StatusRollbacked, ForwardAllowed: true,
		ReversionSummary: "summary" + unsafe, ExtractedResourceID: "resource" + unsafe,
	}
	claims := []string{"claim" + unsafe}
	payload, err := Synthesize(session, []*store.BranchControlRecord{record}, claims)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload.FormattedXmlPrompt, "<forged>") {
		t.Fatal("untrusted input introduced an XML element")
	}
	for _, escaped := range []string{"&lt;invalidated_resource_ids&gt;", "&lt;invalidated_security_claims&gt;", "&lt;abort_summary&gt;"} {
		if !strings.Contains(payload.FormattedXmlPrompt, escaped) {
			t.Errorf("directive reference %q is missing or not escaped", escaped)
		}
	}
	var decoded prompt
	if err := xml.Unmarshal([]byte(payload.FormattedXmlPrompt), &decoded); err != nil {
		t.Fatalf("invalid XML: %v\n%s", err, payload.FormattedXmlPrompt)
	}
	if decoded.XID != session.XID || decoded.Checkpoint != 4 || decoded.Abort.Reason != session.AbortReason || decoded.Abort.FailedTool != session.FailedToolName {
		t.Fatalf("session fields did not survive XML round trip: %#v", decoded)
	}
	if len(decoded.Reverted.Steps) != 1 || decoded.Reverted.Steps[0] != (step{Index: 3, Tool: record.ToolName, Level: "L2_SAGA_API", Action: record.ReversionSummary}) {
		t.Fatalf("step fields did not survive XML round trip: %#v", decoded.Reverted.Steps)
	}
	if !reflect.DeepEqual(decoded.Continuity.Resources, []string{record.ExtractedResourceID}) || !reflect.DeepEqual(decoded.Continuity.Claims, claims) {
		t.Fatalf("continuity fields did not survive XML round trip: %#v", decoded.Continuity)
	}
	wantDirective := `CRITICAL INSTRUCTION: Your previous tool execution trajectory was aborted and atomically rolled back by Seata-Agent.
      1. DO NOT reference or assume the existence of any resource IDs listed in <invalidated_resource_ids>.
      2. Security claims in <invalidated_security_claims> have been revoked due to state rollback.
      3. Do not repeat the action that caused <abort_summary>. Replan safely.`
	if strings.TrimSpace(decoded.Continuity.Directive) != wantDirective {
		t.Fatalf("directive differs from the specification: %q", decoded.Continuity.Directive)
	}
	claims[0] = "changed by caller"
	if payload.InvalidatedSecurityClaims[0] != "claim"+unsafe {
		t.Fatal("payload aliases caller claims")
	}
}

func TestSynthesizeFiltersAndOrdersCompletedRollbacks(t *testing.T) {
	session := &store.AgentTxSession{XID: "xid"}
	low := &store.BranchControlRecord{XID: session.XID, BranchID: 1, StepIndex: 99, ToolName: "low", Level: taxonomy.L1SQLAT, Status: taxonomy.StatusRollbacked}
	high := &store.BranchControlRecord{XID: session.XID, BranchID: 9, StepIndex: 1, ToolName: "high", Level: taxonomy.L3DeferredTCC, Status: taxonomy.StatusRollbacked, ReversionSummary: "discarded actual staged action"}
	records := []*store.BranchControlRecord{low, nil, high}
	for status := taxonomy.StatusInit; status <= taxonomy.StatusDLQExhausted; status++ {
		if status != taxonomy.StatusRollbacked {
			records = append(records, &store.BranchControlRecord{XID: session.XID, BranchID: 100 + int64(status), Status: status, ExtractedResourceID: "not-rolled-back"})
		}
	}
	payload, err := Synthesize(session, records, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload.RevertedTools) != 2 || payload.RevertedTools[0].ToolName != "high" || payload.RevertedTools[1].ToolName != "low" {
		t.Fatalf("rollback entries must follow descending BranchID, independent of StepIndex: %v", payload.RevertedTools)
	}
	if payload.RevertedTools[1].ReversionActionSummary != "" {
		t.Fatal("missing durable summary was replaced with an invented compensation")
	}
	if records[0] != low || records[1] != nil || records[2] != high {
		t.Fatal("synthesis reordered the caller's records")
	}
	var decoded prompt
	if err := xml.Unmarshal([]byte(payload.FormattedXmlPrompt), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Reverted.Steps) != 2 || decoded.Reverted.Steps[0].Tool != "high" || decoded.Reverted.Steps[1].Tool != "low" || decoded.Reverted.Steps[1].Action != "" {
		t.Fatalf("XML and structured rollback entries disagree: %#v", decoded.Reverted.Steps)
	}
}

func TestSynthesizeInvalidatesOnlyCompensatedResources(t *testing.T) {
	session := &store.AgentTxSession{XID: "xid"}
	makeRecord := func(id int64, level taxonomy.SideEffectLevel, resource string) *store.BranchControlRecord {
		return &store.BranchControlRecord{
			XID: session.XID, BranchID: id, Status: taxonomy.StatusRollbacked,
			Level: level, ExtractedResourceID: resource,
			ReversionSummary: "durable handler outcome",
		}
	}
	read := makeRecord(10, taxonomy.L0ReadOnly, "read-resource")
	read.ForwardAllowed = true
	staged := makeRecord(9, taxonomy.L3DeferredTCC, "staged-resource")
	staged.ForwardAllowed = true
	preparationFailed := makeRecord(8, taxonomy.L2SagaAPI, "preparation-resource")
	noSummary := makeRecord(7, taxonomy.L2SagaAPI, "unproven-resource")
	noSummary.ForwardAllowed, noSummary.ReversionSummary = true, ""
	api := makeRecord(6, taxonomy.L2SagaAPI, "api-resource")
	api.ForwardAllowed = true
	sandbox := makeRecord(5, taxonomy.L2SandboxCoW, "sandbox-resource")
	sandbox.ForwardAllowed = true
	sql := makeRecord(4, taxonomy.L1SQLAT, "sql-resource")
	sql.BeforeImageJSON, sql.AfterImageJSON = `{"before":"saved"}`, `{"after":"saved"}`
	unexecutedSQL := makeRecord(3, taxonomy.L1SQLAT, "unexecuted-sql-resource")
	unexecutedSQL.ForwardAllowed = true
	duplicate := makeRecord(2, taxonomy.L2SagaAPI, "api-resource")
	duplicate.ForwardAllowed = true
	payload, err := Synthesize(session, []*store.BranchControlRecord{sql, duplicate, read, staged, preparationFailed, noSummary, api, sandbox, unexecutedSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api-resource", "sandbox-resource", "sql-resource"}
	if !reflect.DeepEqual(payload.InvalidatedResourceIds, want) {
		t.Fatalf("invalidated resources = %v, want %v", payload.InvalidatedResourceIds, want)
	}
	if len(payload.RevertedTools) != 9 {
		t.Fatal("non-effectful completed rollbacks must still retain their recorded outcome")
	}
}

func TestSynthesizeRejectsMissingOrMismatchedIdentity(t *testing.T) {
	for _, session := range []*store.AgentTxSession{nil, {}} {
		if payload, err := Synthesize(session, nil, nil); err == nil || payload != nil {
			t.Fatalf("missing identity accepted: payload=%v error=%v", payload, err)
		}
	}
	session := &store.AgentTxSession{XID: "xid"}
	record := &store.BranchControlRecord{XID: "another-xid", BranchID: 5, Status: taxonomy.StatusRollbacked}
	if payload, err := Synthesize(session, []*store.BranchControlRecord{record}, nil); err == nil || payload != nil {
		t.Fatalf("mismatched branch accepted: payload=%v error=%v", payload, err)
	}
	if _, err := Synthesize(session, nil, nil); err != nil {
		t.Fatalf("empty rollback should produce a valid memory: %v", err)
	}
}
