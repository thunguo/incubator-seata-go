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
	"bytes"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

func phase9AssertTerminalRollback(t *testing.T, f *coordinatorFixture, xid string) {
	t.Helper()
	g, err := f.c.TC.Get(f.ctx, xid)
	if err != nil || g.Status != tc.StatusRollbacked || g.Decision != "rollback" {
		t.Fatalf("failure must complete actual rollback: global=%+v, error=%v", g, err)
	}
}

func phase9AssertLoopDenied(t *testing.T, response *pb.ToolPreExecuteResponse) {
	t.Helper()
	if response.Decision != pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY || !strings.Contains(response.DenyReason, "LOOP_BREAKER") || response.BranchId != 0 {
		t.Fatalf("repeat must be intercepted before reservation: %+v", response)
	}
}

func TestPhase9CoordinatorLoopBreakerAcrossTransactionsAndRPCReplays(t *testing.T) {
	f := newCoordinatorFixture(t)
	const session = "loop-worker"
	first := f.begin(t, session, 3)
	request := toolRequest(first, session, "failed-query", "lookup_account", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	request.ForwardArgsJson = `{"query":"missing-account","page":1}`
	prepared := f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	post, err := f.c.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: first, BranchId: prepared.BranchId, IdempotencyKey: request.IdempotencyKey, ExecutionSucceeded: false, ForwardResultJson: `{"found":false}`, ErrorMessage: "account does not exist"})
	if err != nil || !post.Recorded || !post.TriggerImmediateRollback {
		t.Fatalf("known physical failure was not recorded and rolled back: %+v, %v", post, err)
	}
	phase9AssertTerminalRollback(t, f, first)

	// A revised plan and another owner remain usable after the original action
	// failed. A successful idempotent RPC retry still returns its cached result.
	for _, variant := range []struct{ owner, args string }{
		{session, `{"query":"existing-account","page":1}`},
		{"another-worker", request.ForwardArgsJson},
	} {
		xid := f.begin(t, variant.owner, 3)
		allowed := toolRequest(xid, variant.owner, "allowed-query", request.ToolName, 1, request.Level)
		allowed.ForwardArgsJson = variant.args
		pre := f.pre(t, allowed, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
		f.post(t, allowed, pre.BranchId, `{"found":true}`)
		cached := f.pre(t, allowed, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT)
		if cached.BranchId != pre.BranchId || cached.MockOrCachedResultJson != `{"found":true}` {
			t.Fatalf("idempotent successful request changed: %+v", cached)
		}
		committed, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
		if err != nil || !committed.Committed {
			t.Fatalf("valid alternate plan could not commit: %+v, %v", committed, err)
		}
	}

	retryXID := f.begin(t, session, 3)
	retry := toolRequest(retryXID, session, "retry-query", request.ToolName, 1, request.Level)
	retry.ForwardArgsJson = ` { "page": 1, "query": "missing-account" } `
	blocked := f.pre(t, retry, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY)
	phase9AssertLoopDenied(t, blocked)
	if !strings.Contains(blocked.DenyReason, first) || !strings.Contains(blocked.DenyReason, "account does not exist") {
		t.Fatalf("first repeat warning lacks original failure evidence: %+v", blocked)
	}
	phase9AssertTerminalRollback(t, f, retryXID)
	for i := 0; i < 3; i++ {
		f.pre(t, retry, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED)
	}
	state, err := f.c.Store.GetSession(retryXID)
	if err != nil || state.AbortCode != "" {
		t.Fatalf("transport replays escalated the semantic retry count: %+v, %v", state, err)
	}

	finalXID := f.begin(t, session, 3)
	final := toolRequest(finalXID, session, "final-query", request.ToolName, 1, request.Level)
	final.ForwardArgsJson = request.ForwardArgsJson
	terminal := f.pre(t, final, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY)
	phase9AssertLoopDenied(t, terminal)
	if !strings.Contains(terminal.DenyReason, "ABORTED_BY_LOOP_BREAKER") {
		t.Fatalf("second semantic repeat lacks terminal diagnostic: %+v", terminal)
	}
	phase9AssertTerminalRollback(t, f, finalXID)
	state, err = f.c.Store.GetSession(finalXID)
	if err != nil || state.AbortCode != "ABORTED_BY_LOOP_BREAKER" || !strings.Contains(state.AbortReason, "ABORTED_BY_LOOP_BREAKER") {
		t.Fatalf("terminal loop abort was not durable: %+v, %v", state, err)
	}
	listed, err := f.c.ListTransactions(f.ctx, &pb.ListTransactionsRequest{StatusFilter: "ABORTED_BY_LOOP_BREAKER"})
	if err != nil || len(listed.Transactions) != 1 || listed.Transactions[0].Xid != finalXID || listed.Transactions[0].Status != "ABORTED_BY_LOOP_BREAKER" {
		t.Fatalf("terminal semantic abort is not visible to SDK/operators: %+v, %v", listed, err)
	}
}

func TestPhase9CoordinatorPolicyFailureBeforeReservationDoesNotStoreL3Secrets(t *testing.T) {
	f := newCoordinatorFixture(t)
	const session = "policy-loop-worker"
	const secret = "private-rejected-l3-argument-73919"
	xid := f.begin(t, session, 2)
	read := toolRequest(xid, session, "read-confidential", "read_confidential", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	pre := f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, read, pre.BranchId, `{"redacted":true}`, "CONFIDENTIAL_DATA")
	send := toolRequest(xid, session, "send-secret", "send_email", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
	send.ForwardArgsJson = `{"to":"outside@example.test","body":"` + secret + `"}`
	denied := f.pre(t, send, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY)
	if !strings.Contains(denied.DenyReason, "Taint Exfiltration") {
		t.Fatalf("test did not exercise the real OPA policy: %+v", denied)
	}
	phase9AssertTerminalRollback(t, f, xid)
	branches, err := f.c.Store.ListBranches(xid)
	if err != nil || len(branches) != 1 || branches[0].ToolName != read.ToolName {
		t.Fatalf("rejected L3 action should never reserve a branch: %+v, %v", branches, err)
	}

	// The retry transaction has no confidential read. Only durable failed-action
	// history can intercept this request before OPA would otherwise permit it.
	retryXID := f.begin(t, session, 2)
	retry := toolRequest(retryXID, session, "send-again", send.ToolName, 1, send.Level)
	retry.ForwardArgsJson = send.ForwardArgsJson
	blocked := f.pre(t, retry, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY)
	phase9AssertLoopDenied(t, blocked)
	phase9AssertTerminalRollback(t, f, retryXID)
	if err := f.c.Store.View(func(tx *bolt.Tx) error {
		return tx.ForEach(func(name []byte, bucket *bolt.Bucket) error {
			return bucket.ForEach(func(key, value []byte) error {
				if bytes.Contains(key, []byte(secret)) || bytes.Contains(value, []byte(secret)) {
					t.Errorf("rejected L3 argument leaked to durable bucket %s", name)
				}
				return nil
			})
		})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPhase9CoordinatorLoopHistoryWaitsForKnownRollbackOutcome(t *testing.T) {
	f := newCoordinatorFixture(t)
	const session = "pending-loop-worker"
	xid := f.begin(t, session, 1)
	pending := toolRequest(xid, session, "unknown-read", "read_pending", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	pendingPre := f.pre(t, pending, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	failed := toolRequest(xid, session, "failed-read", "lookup_missing", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	failed.ForwardArgsJson = `{"query":"missing"}`
	failedPre := f.pre(t, failed, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	if post, err := f.c.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: xid, BranchId: failedPre.BranchId, IdempotencyKey: failed.IdempotencyKey, ExecutionSucceeded: false, ForwardResultJson: `{}`, ErrorMessage: "lookup failed"}); err != nil || !post.TriggerImmediateRollback {
		t.Fatalf("failed read did not begin rollback: %+v, %v", post, err)
	}
	g, err := f.c.TC.Get(f.ctx, xid)
	if err != nil || g.Decision != "rollback" || g.Status == tc.StatusRollbacked {
		t.Fatalf("unreported physical outcome must keep rollback pending: %+v, %v", g, err)
	}
	beforeCompletion := f.begin(t, session, 1)
	allowed := toolRequest(beforeCompletion, session, "retry-before-clean", failed.ToolName, 1, failed.Level)
	allowed.ForwardArgsJson = failed.ForwardArgsJson
	allowedPre := f.pre(t, allowed, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, allowed, allowedPre.BranchId, `{"found":true}`)
	if committed, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: beforeCompletion}); err != nil || !committed.Committed {
		t.Fatalf("unconfirmed rollback incorrectly poisoned a new transaction: %+v, %v", committed, err)
	}
	if late, err := f.c.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: xid, BranchId: pendingPre.BranchId, IdempotencyKey: pending.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: `{"completed":true}`}); err != nil || !late.Recorded || !late.TriggerImmediateRollback {
		t.Fatalf("late successful outcome did not complete pending rollback: %+v, %v", late, err)
	}
	phase9AssertTerminalRollback(t, f, xid)
	afterCompletion := f.begin(t, session, 1)
	blocked := toolRequest(afterCompletion, session, "retry-after-clean", failed.ToolName, 1, failed.Level)
	blocked.ForwardArgsJson = failed.ForwardArgsJson
	phase9AssertLoopDenied(t, f.pre(t, blocked, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY))

	// The late successful read was a rollback participant, not the failure.
	successfulLate := f.begin(t, session, 1)
	retryLate := toolRequest(successfulLate, session, "read-again", pending.ToolName, 1, pending.Level)
	latePre := f.pre(t, retryLate, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, retryLate, latePre.BranchId, `{"completed":true}`)
	if committed, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: successfulLate}); err != nil || !committed.Committed {
		t.Fatalf("successful late outcome was incorrectly captured as a failure: %+v, %v", committed, err)
	}
}
