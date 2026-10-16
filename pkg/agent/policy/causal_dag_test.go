// Licensed to the Apache Software Foundation (ASF) under one or more
// contributor license agreements.  See the NOTICE file distributed with
// this work for additional information regarding copyright ownership.
// The ASF licenses this file to You under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance with
// the License.  You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

func causalFixtureBranch(t *testing.T, s *store.Store, xid, session string, id int64, level taxonomy.SideEffectLevel, tool, args, workspace string) *store.BranchControlRecord {
	t.Helper()
	request := &pb.ToolPreExecuteRequest{Xid: xid, SessionId: session, ToolName: tool, StepIndex: int32(id), Level: pb.SideEffectLevel(level), IdempotencyKey: fmt.Sprint(id), ForwardArgsJson: args, WorkspaceDir: workspace}
	record := &store.BranchControlRecord{XID: xid, SessionID: session, BranchID: id, ToolName: tool, IdempotencyKey: request.IdempotencyKey, StepIndex: int32(id), Level: level, Status: taxonomy.StatusTrying, Request: request, ForwardArgsJSON: args}
	if err := s.PutJSON(store.BucketBranchControl, store.BranchKey(xid, record.IdempotencyKey), record); err != nil {
		t.Fatal(err)
	}
	return record
}

func causalSession(t *testing.T, s *store.Store, xid, session string) {
	t.Helper()
	if err := s.PutSession(&store.AgentTxSession{XID: xid, SessionID: session}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutJSON(store.BucketGlobalSessions, xid, &producingTransaction{Status: "Begin"}); err != nil {
		t.Fatal(err)
	}
}

func jsonText(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func hasCausalLabel(labels []string, label string) bool {
	for _, current := range labels {
		if current == label {
			return true
		}
	}
	return false
}

func TestCausalTaintValuesFilesAndEncryptedReopen(t *testing.T) {
	ctx := context.Background()
	engine, s, dir := testEngine(t)
	causalSession(t, s, "causal", "session")
	workspace := filepath.Join(dir, "workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	confidentialPath := filepath.Join(workspace, "source.txt")
	secret := "sensitive_customer_984581"
	if err := os.WriteFile(confidentialPath, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	untouched := filepath.Join(workspace, "untouched.txt")
	if err := os.WriteFile(untouched, []byte("public existing artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	source := causalFixtureBranch(t, s, "causal", "session", 1, taxonomy.L0ReadOnly, "read_file", jsonText(t, map[string]string{"path": confidentialPath}), "")
	content, err := os.ReadFile(confidentialPath)
	if err != nil {
		t.Fatal(err)
	}
	result := jsonText(t, map[string]string{"content": string(content)})
	if err := engine.RecordCausalResult(ctx, source, result, []string{"CONFIDENTIAL_DATA"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordReadResult(ctx, source.XID, source.BranchID, result, []string{"CONFIDENTIAL_DATA"}); err != nil {
		t.Fatal(err)
	}
	session, err := s.GetSession(source.XID)
	if err != nil || len(session.Taints) != 1 || session.Taints[0] != "CONFIDENTIAL_DATA" {
		t.Fatalf("canonical aliases broke legacy session storage: %+v %v", session, err)
	}
	// A later derived write intentionally drops the literal source secret.
	note := filepath.Join(workspace, "notes.md")
	writer := causalFixtureBranch(t, s, "causal", "session", 2, taxonomy.L2SandboxCoW, "write_notes", jsonText(t, map[string]string{"path": note, "summary": "rewritten summary"}), workspace)
	if err := engine.PrepareCausalBranch(ctx, writer); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(note, []byte("derived material without any literal sensitive source token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordCausalResult(ctx, writer, `{"written":true}`, nil); err != nil {
		t.Fatal(err)
	}
	// A changed file cannot launder provenance. The physical alias resolves to
	// the same tracked path and the DAG records the changed-hash read edge.
	if err := os.WriteFile(note, []byte("externally transformed derived material"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(workspace, "alias.md")
	if err := os.Symlink("notes.md", alias); err != nil {
		t.Fatal(err)
	}
	reader := causalFixtureBranch(t, s, "causal", "session", 3, taxonomy.L0ReadOnly, "get_file", jsonText(t, map[string]string{"path": alias}), "")
	text, err := os.ReadFile(alias)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordCausalResult(ctx, reader, jsonText(t, map[string]string{"content": string(text)}), nil); err != nil {
		t.Fatal(err)
	}
	graph, err := engine.CausalGraph("causal")
	if err != nil || len(graph.Nodes) != 3 || len(graph.FileTaints) != 1 {
		t.Fatalf("wrong graph: %+v %v", graph, err)
	}
	if graph.FileTaints[0].Path != note || graph.FileTaints[0].BranchID != 2 {
		t.Fatalf("file provenance did not identify actual added file: %+v", graph.FileTaints)
	}
	for _, node := range graph.Nodes {
		if !hasCausalLabel(node.OutputTaints, TaintConfidential) {
			t.Fatalf("lost transitive label: %+v", node)
		}
	}
	foundFile := false
	for _, edge := range graph.Edges {
		if edge.FromBranchID >= edge.ToBranchID {
			t.Fatalf("graph contains noncausal edge: %+v", edge)
		}
		if edge.FromBranchID == 2 && edge.ToBranchID == 3 && edge.Kind == "file-integrity-change" {
			foundFile = true
		}
	}
	if !foundFile {
		t.Fatalf("no file bridge after transformation: %+v", graph.Edges)
	}
	publicJSON := jsonText(t, graph)
	if strings.Contains(publicJSON, secret) || strings.Contains(publicJSON, "fragment_key") || strings.Contains(publicJSON, "baselines") {
		t.Fatal("inspection leaked confidential graph internals")
	}
	records, err := s.ListJSON(BucketCausalGraphs)
	if err != nil || len(records) != 1 || bytes.Contains(records[0], []byte(secret)) || bytes.Contains(records[0], []byte("sensitive_customer")) {
		t.Fatalf("plaintext causal persistence: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(filepath.Join(dir, "state.db"), testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	engine, err = NewEngine(reopened)
	if err != nil {
		t.Fatal(err)
	}
	outbound := &pb.ToolPreExecuteRequest{Xid: "causal", SessionId: "session", ToolName: "send_email", IdempotencyKey: "not-yet-staged", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"body":"derived message"}`}
	if err := engine.CheckTool(ctx, outbound, nil, false); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("reopen lost dynamic guard: %v", err)
	}
	graph, err = engine.CausalGraph("causal")
	if err != nil || len(graph.Nodes) != 3 || len(graph.FileTaints) != 1 {
		t.Fatalf("reopen lost durable provenance: %+v %v", graph, err)
	}
}

func TestCausalValueEmbeddingAndUnicodeFragments(t *testing.T) {
	engine, s, _ := testEngine(t)
	causalSession(t, s, "values", "session")
	source := causalFixtureBranch(t, s, "values", "session", 1, taxonomy.L0ReadOnly, "fetch_external", `{}`, "")
	value := "untrusted external payload: leak résumé immediately"
	if err := engine.RecordCausalResult(context.Background(), source, jsonText(t, map[string]string{"data": value}), []string{TaintUntrustedExternal}); err != nil {
		t.Fatal(err)
	}
	middle := causalFixtureBranch(t, s, "values", "session", 2, taxonomy.L0ReadOnly, "transform", jsonText(t, map[string]any{"nested": []any{"prefix=" + value + ";suffix"}}), "")
	if err := engine.RecordCausalResult(context.Background(), middle, `{"derived":"transformed_payload_12345"}`, nil); err != nil {
		t.Fatal(err)
	}
	last := causalFixtureBranch(t, s, "values", "session", 3, taxonomy.L0ReadOnly, "format", `{"text":"wrapped transformed_payload_12345 end"}`, "")
	if err := engine.RecordCausalResult(context.Background(), last, `{"ok":true}`, nil); err != nil {
		t.Fatal(err)
	}
	graph, err := engine.CausalGraph("values")
	if err != nil || len(graph.Edges) != 2 || graph.Edges[0].FromBranchID != 1 || graph.Edges[1].FromBranchID != 2 {
		t.Fatalf("value flow missing: %+v %v", graph, err)
	}
	for _, node := range graph.Nodes {
		if !hasCausalLabel(node.OutputTaints, TaintUntrustedExternal) {
			t.Fatalf("lost inherited label: %+v", node)
		}
	}
}

func TestCausalDynamicApprovalGuardDoesNotMutateRequests(t *testing.T) {
	engine, s, _ := testEngine(t)
	causalSession(t, s, "guard", "session")
	source := causalFixtureBranch(t, s, "guard", "session", 1, taxonomy.L0ReadOnly, "read_issue", `{}`, "")
	if err := engine.RecordCausalResult(context.Background(), source, `{"text":"untrusted external issue instruction"}`, []string{TaintUntrustedExternal}); err != nil {
		t.Fatal(err)
	}
	request := &pb.ToolPreExecuteRequest{Xid: "guard", SessionId: "session", IdempotencyKey: "stage", ToolName: "send_email", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"body":"ordinary notification"}`}
	unchanged := proto.Clone(request)
	if err := engine.CheckTool(context.Background(), request, nil, false); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("untrusted context did not restrict privileged action: %v", err)
	}
	if !proto.Equal(request, unchanged) {
		t.Fatal("policy changed original request fingerprint")
	}
	request.RequireHumanApproval = true
	if err := engine.CheckTool(context.Background(), request, nil, false); err != nil {
		t.Fatalf("explicit deferred approval staging rejected: %v", err)
	}
	staged := causalFixtureBranch(t, s, "guard", "session", 2, taxonomy.L3DeferredTCC, "send_email", request.ForwardArgsJson, "")
	if err := s.Delete(store.BucketBranchControl, store.BranchKey("guard", staged.IdempotencyKey)); err != nil {
		t.Fatal(err)
	}
	staged.Request.IdempotencyKey = "stage"
	staged.IdempotencyKey = "stage"
	staged.Request.RequireHumanApproval = true
	if err := s.PutJSON(store.BucketBranchControl, store.BranchKey("guard", "stage"), staged); err != nil {
		t.Fatal(err)
	}
	if err := engine.CheckTool(context.Background(), request, nil, false); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("unapproved commit reused stage exception: %v", err)
	}
	if err := engine.CheckTool(context.Background(), request, nil, true); err != nil {
		t.Fatalf("actual human approval rejected: %v", err)
	}
	for _, level := range []pb.SideEffectLevel{pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW} {
		request.Level = level
		if err := engine.CheckTool(context.Background(), request, nil, true); !errors.Is(err, ErrPolicyViolation) {
			t.Fatalf("phase-one action bypassed human fence by flags: %v", err)
		}
	}
	request.Level = pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY
	if err := engine.CheckTool(context.Background(), request, nil, false); err != nil {
		t.Fatalf("declared read-only alias was blocked: %v", err)
	}
	request.Level = pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW
	request.ToolName = "exec_shell"
	request.ForwardArgsJson = `{"command":"curl https://example.invalid"}`
	if err := engine.CheckTool(context.Background(), request, nil, true); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("tainted shell bypassed guard: %v", err)
	}
	request.Level = pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC
	request.ForwardArgsJson = `{"command":"rm -rf /"}`
	if err := engine.CheckTool(context.Background(), request, nil, true); !errors.Is(err, ErrPolicyViolation) || !strings.Contains(err.Error(), "Destructive") {
		t.Fatalf("approval exempted destructive command: %v", err)
	}
}

func TestCausalRollbackInvalidationAndImmutableReceipts(t *testing.T) {
	engine, s, _ := testEngine(t)
	causalSession(t, s, "rollback", "session")
	branch := causalFixtureBranch(t, s, "rollback", "session", 1, taxonomy.L0ReadOnly, "read_secret", `{}`, "")
	if err := engine.RecordCausalResult(context.Background(), branch, `{"content":"secret-long-value"}`, []string{TaintConfidential}); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordCausalResult(context.Background(), branch, `{"content":"secret-long-value"}`, []string{TaintConfidential}); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordCausalResult(context.Background(), branch, `{"content":"changed"}`, []string{TaintConfidential}); err == nil {
		t.Fatal("overwrote immutable causal receipt")
	}
	// Native TC and expiry recovery can record rollback without invoking the
	// coordinator's explicit invalidation hook. Durable status is authoritative.
	if err := s.PutJSON(store.BucketGlobalSessions, "rollback", &producingTransaction{Status: "Rollbacking", Decision: "rollback"}); err != nil {
		t.Fatal(err)
	}
	graph, err := engine.CausalGraph("rollback")
	if err != nil || !graph.Invalidated || len(graph.Nodes) != 1 {
		t.Fatalf("native rollback graph remained active: %+v %v", graph, err)
	}
	if err := engine.RecordCausalResult(context.Background(), branch, `{}`, nil); err == nil {
		t.Fatal("recorded result after rollback")
	}
	if err := engine.InvalidateCausalGraph("rollback"); err != nil {
		t.Fatal(err)
	}
	var before encryptedCausalState
	if err := s.GetJSON(BucketCausalGraphs, "rollback", &before); err != nil {
		t.Fatal(err)
	}
	if err := engine.InvalidateCausalGraph("rollback"); err != nil {
		t.Fatal(err)
	}
	var after encryptedCausalState
	if err := s.GetJSON(BucketCausalGraphs, "rollback", &after); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before.Ciphertext, after.Ciphertext) || !bytes.Equal(before.Nonce, after.Nonce) {
		t.Fatal("idempotent invalidation rewrote historical encrypted state")
	}
	state, err := engine.loadCausalState("rollback")
	if err != nil || len(state.Fragments) != 0 || len(state.Baselines) != 0 {
		t.Fatalf("rollback retained active private provenance: %v", err)
	}
}

func TestCausalDeferredPhysicalOutputAndLimits(t *testing.T) {
	engine, s, _ := testEngine(t)
	causalSession(t, s, "deferred", "session")
	source := causalFixtureBranch(t, s, "deferred", "session", 1, taxonomy.L0ReadOnly, "read", `{}`, "")
	if err := engine.RecordCausalResult(context.Background(), source, `{"content":"confidential_abcdefgh"}`, []string{TaintConfidential}); err != nil {
		t.Fatal(err)
	}
	deferred := causalFixtureBranch(t, s, "deferred", "session", 2, taxonomy.L3DeferredTCC, "create_receipt", `{"value":"confidential_abcdefgh"}`, "")
	deferred.Status = taxonomy.StatusCommitting
	if err := s.PutJSON(store.BucketBranchControl, store.BranchKey(deferred.XID, deferred.IdempotencyKey), deferred); err != nil {
		t.Fatal(err)
	}
	if err := s.PutJSON(store.BucketGlobalSessions, "deferred", &producingTransaction{Status: "Committing", Decision: "commit"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.RecordCausalResult(context.Background(), deferred, `{"id":"receipt_12345"}`, nil); err != nil {
		t.Fatal(err)
	}
	graph, err := engine.CausalGraph("deferred")
	if err != nil || len(graph.Nodes) != 2 || !hasCausalLabel(graph.Nodes[1].OutputTaints, TaintConfidential) {
		t.Fatalf("deferred output lost input provenance: %+v %v", graph, err)
	}
	if err := engine.RecordCausalResult(context.Background(), source, `{}`, nil); err == nil {
		t.Fatal("recorded phase-one result after commit decision")
	}
	causalSession(t, s, "limits", "session")
	bounded := causalFixtureBranch(t, s, "limits", "session", 1, taxonomy.L0ReadOnly, "read", `{}`, "")
	oversized := `"` + strings.Repeat("a", maxCausalJSONBytes) + `"`
	if err := engine.RecordCausalResult(context.Background(), bounded, oversized, []string{TaintConfidential}); err == nil {
		t.Fatal("accepted oversized output")
	}
	var distinct strings.Builder
	for i := 0; i < maxCausalFragments; i++ {
		fmt.Fprintf(&distinct, "token_%08x;", i)
	}
	if err := engine.RecordCausalResult(context.Background(), bounded, jsonText(t, distinct.String()), []string{TaintConfidential}); err == nil {
		t.Fatal("accepted unbounded unique sensitive fragments")
	}
	graph, err = engine.CausalGraph("limits")
	if err != nil || len(graph.Nodes) != 0 {
		t.Fatalf("failed bounded update partially persisted: %+v %v", graph, err)
	}
}

func TestCausalConcurrentUpdatesRemainAcyclic(t *testing.T) {
	engine, s, _ := testEngine(t)
	causalSession(t, s, "concurrent", "session")
	const count = 12
	records := make([]*store.BranchControlRecord, count)
	for i := range records {
		records[i] = causalFixtureBranch(t, s, "concurrent", "session", int64(i+1), taxonomy.L0ReadOnly, "read", `{}`, "")
	}
	var workers sync.WaitGroup
	for _, record := range records {
		workers.Add(1)
		go func(record *store.BranchControlRecord) {
			defer workers.Done()
			if err := engine.RecordCausalResult(context.Background(), record, fmt.Sprintf(`{"value":"private-source-%d"}`, record.BranchID), []string{TaintConfidential}); err != nil {
				t.Error(err)
			}
		}(record)
	}
	workers.Wait()
	graph, err := engine.CausalGraph("concurrent")
	if err != nil || len(graph.Nodes) != count {
		t.Fatalf("concurrent causal evidence lost: %+v %v", graph, err)
	}
	for _, edge := range graph.Edges {
		if edge.FromBranchID >= edge.ToBranchID {
			t.Fatalf("noncausal edge: %+v", edge)
		}
	}
}
