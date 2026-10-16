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

package coordinator_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

func TestPhase11DiffEvidenceReachesActualRollbackMemory(t *testing.T) {
	f := newCoordinatorFixture(t)
	workspace := filepath.Join(f.dir, "diff-workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(workspace, "deploy.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho reviewed\n"), 0755); err != nil {
		t.Fatal(err)
	}
	xid := f.begin(t, "diff-agent", 1)
	request := toolRequest(xid, "diff-agent", "edit-workspace", "edit_workspace", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
	request.WorkspaceDir = workspace
	pre := f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, 0600); err != nil {
		t.Fatal(err)
	}
	added := filepath.Join(workspace, "unreviewed.txt")
	if err := os.WriteFile(added, []byte("temporary output\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.post(t, request, pre.BranchId, `{"changed":true}`)
	record, err := f.c.Store.GetBranch(xid, request.IdempotencyKey)
	if err != nil || record.AfterTreeHash == "" || record.AfterTreeHash == record.SnapshotHash || !strings.Contains(record.WorkspaceDiffJSON, "deploy.sh") || !strings.Contains(record.WorkspaceDiffJSON, "@@") {
		t.Fatalf("actual workspace changes lack durable Git diff: %+v %v", record, err)
	}
	if _, err := f.c.ExecuteTransactionalSQL(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "diff-agent", StepIndex: 2, DsnName: "business", SqlStatement: "UPDATE accounts SET balance = 650 WHERE id = 1"}); err != nil {
		t.Fatal(err)
	}
	rolled, err := f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "release check failed", FailedToolName: "release_check"})
	if err != nil || !rolled.RolledBack || rolled.RewindMemory == nil {
		t.Fatalf("real rollback failed: %+v %v", rolled, err)
	}
	for _, evidence := range []string{"accounts", "balance", "650", "1000", "deploy.sh", "unreviewed.txt"} {
		if !strings.Contains(rolled.RewindMemory.FormattedXmlPrompt, evidence) {
			t.Errorf("rewind omits actual environment restoration %q: %s", evidence, rolled.RewindMemory.FormattedXmlPrompt)
		}
	}
	body, err := os.ReadFile(script)
	if err != nil || string(body) != "#!/bin/sh\necho reviewed\n" {
		t.Fatalf("workspace bytes not restored: %q %v", body, err)
	}
	info, err := os.Stat(script)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("executable mode was not restored: %v %v", info, err)
	}
	if _, err := os.Stat(added); !os.IsNotExist(err) {
		t.Fatalf("untracked file was not removed: %v", err)
	}
	var balance int
	if err := f.db.QueryRow("SELECT balance FROM accounts WHERE id = 1").Scan(&balance); err != nil || balance != 1000 {
		t.Fatalf("SQL value not restored: %d %v", balance, err)
	}
	// Audit remains readable after the terminal branch released its shadow refs.
	record, err = f.c.Store.GetBranch(xid, request.IdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	if diff, err := f.c.Router.Sandbox.ComputeWorkspaceDiff(f.ctx, record); err != nil || diff == nil {
		t.Fatalf("cached audit disappeared during snapshot GC: %+v %v", diff, err)
	}
}

func TestPhase11CoordinatorDeadlockVictimRollsBackAndWakesSurvivor(t *testing.T) {
	f := newCoordinatorFixtureWithRetryLimit(t, 0, 3*time.Second)
	first := f.begin(t, "deadlock-a", 0)
	second := f.begin(t, "deadlock-b", 0)
	prepare := func(xid, session, key, lock string) *pb.ToolPreExecuteRequest {
		request := toolRequest(xid, session, key, "lock_resource", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
		request.LockKey = "agent_lock:" + lock
		return request
	}
	for _, request := range []*pb.ToolPreExecuteRequest{prepare(first, "deadlock-a", "first-a", "a"), prepare(second, "deadlock-b", "first-b", "b")} {
		pre := f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
		f.post(t, request, pre.BranchId, `{}`)
	}
	type outcome struct {
		response *pb.ToolPreExecuteResponse
		err      error
	}
	waiting := make(chan outcome, 1)
	request := prepare(first, "deadlock-a", "wait-b", "b")
	go func() {
		response, err := f.c.InterceptToolPreExecute(f.ctx, request)
		waiting <- outcome{response, err}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		graph, err := f.c.TC.WaitForGraphSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if len(graph) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first agent never entered real lock wait")
		}
		time.Sleep(time.Millisecond)
	}
	victim := f.pre(t, prepare(second, "deadlock-b", "close-cycle", "a"), pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_LOCK_CONFLICT)
	if !strings.Contains(strings.ToLower(victim.DenyReason), "deadlock") {
		t.Fatalf("cycle did not produce explicit deadlock diagnosis: %+v", victim)
	}
	phase9AssertTerminalRollback(t, f, second)
	select {
	case result := <-waiting:
		if result.err != nil || result.response.Decision != pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED {
			t.Fatalf("survivor was not awakened: %+v %v", result.response, result.err)
		}
		f.post(t, request, result.response.BranchId, `{}`)
	case <-time.After(2 * time.Second):
		t.Fatal("victim rollback did not wake survivor")
	}
	committed, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: first})
	if err != nil || !committed.Committed {
		t.Fatalf("survivor cannot commit: %+v %v", committed, err)
	}
	state, err := f.c.TC.Get(f.ctx, first)
	if err != nil || state.Status != tc.StatusCommitted {
		t.Fatalf("surviving transaction was incorrectly aborted: %+v %v", state, err)
	}
}

func TestPhase11KnownFailedWorkspaceStillCapturesDiffBeforeRestoration(t *testing.T) {
	f := newCoordinatorFixture(t)
	workspace := filepath.Join(f.dir, "failed-workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(workspace, "config.txt")
	if err := os.WriteFile(path, []byte("original\n"), 0600); err != nil {
		t.Fatal(err)
	}
	xid := f.begin(t, "failed-editor", 1)
	request := toolRequest(xid, "failed-editor", "edit", "edit_config", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
	request.WorkspaceDir = workspace
	pre := f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	if err := os.WriteFile(path, []byte("partially edited\n"), 0600); err != nil {
		t.Fatal(err)
	}
	post, err := f.c.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: xid, BranchId: pre.BranchId, IdempotencyKey: request.IdempotencyKey, ExecutionSucceeded: false, ForwardResultJson: `{}`, ErrorMessage: "editor failed after writing"})
	if err != nil || !post.Recorded || !post.TriggerImmediateRollback {
		t.Fatalf("known editor failure was not rolled back: %+v %v", post, err)
	}
	phase9AssertTerminalRollback(t, f, xid)
	record, err := f.c.Store.GetBranch(xid, request.IdempotencyKey)
	if err != nil || record.AfterTreeHash == "" || !strings.Contains(record.WorkspaceDiffJSON, "partially edited") || !strings.Contains(record.ReversionSummary, "config.txt") {
		t.Fatalf("known failed effect disappeared from audit: %+v %v", record, err)
	}
	body, err := os.ReadFile(path)
	if err != nil || string(body) != "original\n" {
		t.Fatalf("known failed edit was not restored: %q %v", body, err)
	}
}

func TestPhase11RecoveredPartialForwardReportCannotChangeEvidence(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "partial-report", 0)
	request := toolRequest(xid, "partial-report", "read", "read_status", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	pre := f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	good := &pb.ToolPostExecuteRequest{Xid: xid, BranchId: pre.BranchId, IdempotencyKey: request.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: `{"version":"reviewed"}`}
	// Recover the real intermediate durable checkpoint: physical evidence has
	// been saved, while causal/diff bookkeeping has not closed the branch yet.
	if err := f.c.Store.UpdateBranch(xid, request.IdempotencyKey, func(record *store.BranchControlRecord) error {
		record.ForwardReported = true
		record.ForwardSucceeded = true
		record.ForwardResultJSON = good.ForwardResultJson
		record.ErrorMessage = "interrupted derived bookkeeping"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*pb.ToolPostExecuteRequest){
		func(r *pb.ToolPostExecuteRequest) { r.ForwardResultJson = `{"version":"changed"}` },
		func(r *pb.ToolPostExecuteRequest) { r.ExecutionSucceeded = false },
		func(r *pb.ToolPostExecuteRequest) { r.ErrorMessage = "another outcome" },
		func(r *pb.ToolPostExecuteRequest) { r.OutputTaintTags = []string{"TAINT_UNTRUSTED_EXT"} },
	} {
		bad := proto.Clone(good).(*pb.ToolPostExecuteRequest)
		mutate(bad)
		if _, err := f.c.ReportToolPostExecute(f.ctx, bad); !errors.Is(err, store.ErrIdempotencyConflict) {
			t.Fatalf("partial durable evidence could be rewritten: %v", err)
		}
	}
	post, err := f.c.ReportToolPostExecute(f.ctx, good)
	if err != nil || !post.Recorded || post.TriggerImmediateRollback {
		t.Fatalf("original immutable report did not resume bookkeeping: %+v %v", post, err)
	}
	committed, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || !committed.Committed {
		t.Fatalf("recovered original outcome could not commit: %+v %v", committed, err)
	}
}

func TestPhase11SQLLockConflictMayRetryAfterOwnerFinishes(t *testing.T) {
	f := newCoordinatorFixture(t)
	owner := f.begin(t, "row-owner", 0)
	if _, err := f.c.ExecuteTransactionalSQL(f.ctx, &pb.TransactionalSQLRequest{Xid: owner, SessionId: "row-owner", StepIndex: 1, DsnName: "business", SqlStatement: "UPDATE accounts SET balance = 900 WHERE id = 1"}); err != nil {
		t.Fatal(err)
	}
	xid := f.begin(t, "row-waiter", 0)
	request := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "row-waiter", StepIndex: 1, DsnName: "business", SqlStatement: "UPDATE accounts SET balance = 850 WHERE id = 1"}
	if _, err := f.c.ExecuteTransactionalSQL(f.ctx, request); !errors.Is(err, tc.ErrLockConflict) {
		t.Fatalf("test did not hit a real transient row lock conflict: %v", err)
	}
	phase9AssertTerminalRollback(t, f, xid)
	committed, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: owner})
	if err != nil || !committed.Committed {
		t.Fatalf("owner could not release row: %+v %v", committed, err)
	}
	request.Xid = f.begin(t, "row-waiter", 0)
	if _, err := f.c.ExecuteTransactionalSQL(f.ctx, request); err != nil {
		t.Fatalf("transient lock contention incorrectly became a semantic loop: %v", err)
	}
	committed, err = f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: request.Xid})
	if err != nil || !committed.Committed {
		t.Fatalf("valid retry could not commit: %+v %v", committed, err)
	}
}
