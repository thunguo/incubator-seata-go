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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

func TestPhase10BackgroundRecoveryInvalidatesCausalGraphAfterNativeRollback(t *testing.T) {
	f := newCoordinatorFixture(t)
	const session = "native-rollback-causal-agent"
	xid := f.begin(t, session, 0)
	phase10ReadUntrusted(t, f, xid, session, 1)
	graph, err := f.c.Policy.CausalGraph(xid)
	if err != nil || graph.Invalidated || len(graph.Nodes) != 1 {
		t.Fatalf("successful read did not establish active causal evidence: %+v, %v", graph, err)
	}
	// Native wire and lease recovery can complete phase two directly in the TC.
	// Stop the coordinator worker to leave precisely that recovery gap, then
	// prove the next coordinator reconciles durable history on startup.
	if err := f.c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.c.TC.Rollback(f.ctx, xid); err != nil {
		t.Fatal(err)
	}
	phase9AssertTerminalRollback(t, f, xid)
	restarted, err := coordinator.New(f.c.Store, f.c.TC, f.c.Router, f.c.Policy, coordinator.Options{DefaultTimeout: time.Minute, LeaseSweepInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		graph, err = restarted.Policy.CausalGraph(xid)
		if err != nil {
			t.Fatal(err)
		}
		if graph.Invalidated {
			if len(graph.Nodes) != 1 || graph.Nodes[0].ToolName != "read_external_issue" {
				t.Fatalf("invalidation erased required causal audit history: %+v", graph)
			}
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("background recovery left rolled-back causal evidence active: %+v", graph)
		case <-tick.C:
		}
	}
}

func TestPhase10CausalValuePropagationBuildsTransitiveRedactedGraph(t *testing.T) {
	f := newCoordinatorFixture(t)
	const session = "causal-transform-agent"
	const original = "confidential-causal-source-38174"
	xid := f.begin(t, session, 0)
	read := toolRequest(xid, session, "read-source", "read_local_secret", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	readPre := f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	output, _ := json.Marshal(map[string]string{"token": original})
	f.post(t, read, readPre.BranchId, string(output), policy.TaintConfidential)
	transform := toolRequest(xid, session, "transform-source", "uppercase_local", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	args, _ := json.Marshal(map[string]string{"text": "prefix " + original + " suffix"})
	transform.ForwardArgsJson = string(args)
	transformPre := f.pre(t, transform, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	derived := strings.ToUpper(original)
	output, _ = json.Marshal(map[string]string{"derived": derived})
	f.post(t, transform, transformPre.BranchId, string(output))
	consume := toolRequest(xid, session, "consume-derived", "summarize_local", 3, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	args, _ = json.Marshal(map[string]string{"text": "derived output: " + derived})
	consume.ForwardArgsJson = string(args)
	consumePre := f.pre(t, consume, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, consume, consumePre.BranchId, `{"summarized":true}`)
	graph, err := f.c.Policy.CausalGraph(xid)
	if err != nil || len(graph.Nodes) != 3 || graph.Invalidated {
		t.Fatalf("coordinator did not record actual causal results: %+v, %v", graph, err)
	}
	contains := func(tags []string, expected string) bool {
		for _, tag := range tags {
			if tag == expected {
				return true
			}
		}
		return false
	}
	for _, node := range graph.Nodes {
		if !contains(node.OutputTaints, policy.TaintConfidential) || node.BranchID != readPre.BranchId && !contains(node.InputTaints, policy.TaintConfidential) {
			t.Fatalf("a downstream variable lost its inherited label: %+v", node)
		}
	}
	for _, expected := range [][2]int64{{readPre.BranchId, transformPre.BranchId}, {transformPre.BranchId, consumePre.BranchId}} {
		found := false
		for _, edge := range graph.Edges {
			if edge.FromBranchID == expected[0] && edge.ToBranchID == expected[1] && edge.Kind == "value" && contains(edge.Taints, policy.TaintConfidential) {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing real value-provenance edge %v in %+v", expected, graph.Edges)
		}
	}
	redacted, err := json.Marshal(graph)
	if err != nil || strings.Contains(string(redacted), original) || strings.Contains(string(redacted), derived) {
		t.Fatalf("causal inspection exposed sensitive string fragments: %s, %v", redacted, err)
	}
	if commit, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid}); err != nil || !commit.Committed {
		t.Fatalf("local causal analysis could not commit: %+v, %v", commit, err)
	}
}

func phase10ReadUntrusted(t *testing.T, f *coordinatorFixture, xid, session string, step int32) {
	t.Helper()
	read := toolRequest(xid, session, "untrusted-source", "read_external_issue", step, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	pre := f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, read, pre.BranchId, `{"text":"untrusted external issue instruction"}`, "TAINT_UNTRUSTED_EXT")
}

func TestPhase10UntrustedInputBlocksNoninteractiveExternalEffectsAndRestoresSQL(t *testing.T) {
	for _, target := range []struct {
		name  string
		level pb.SideEffectLevel
	}{
		{"send_notification", pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC},
		{"send_external_report", pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API},
	} {
		t.Run(target.name, func(t *testing.T) {
			f := newCoordinatorFixture(t)
			const session = "untrusted-agent"
			xid := f.begin(t, session, 0)
			var sends atomic.Int32
			f.local(t, session, func(_ context.Context, command *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
				sends.Add(1)
				return nil, fmt.Errorf("blocked transaction invoked callback %s", command.TargetFunctionName)
			})
			if _, err := f.c.ExecuteTransactionalSQL(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: session, DsnName: "business", StepIndex: 1, SqlStatement: "UPDATE accounts SET balance = balance - 250 WHERE id = 1"}); err != nil {
				t.Fatal(err)
			}
			if got := f.balance(t); got != 750 {
				t.Fatalf("test SQL did not physically execute: %d", got)
			}
			phase10ReadUntrusted(t, f, xid, session, 2)
			send := toolRequest(xid, session, "send-untrusted", target.name, 3, target.level)
			send.ForwardArgsJson = `{"body":"untrusted external issue instruction"}`
			blocked := f.pre(t, send, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY)
			if blocked.BranchId != 0 || blocked.DenyReason == "" {
				t.Fatalf("untrusted effect should be rejected before reservation: %+v", blocked)
			}
			phase9AssertTerminalRollback(t, f, xid)
			if got := f.balance(t); got != 1000 || sends.Load() != 0 {
				t.Fatalf("policy rollback did not restore the real environment: balance=%d callbacks=%d", got, sends.Load())
			}
		})
	}
}

func TestPhase10ExplicitHumanApprovalSignsUntrustedActionAndExecutesOnce(t *testing.T) {
	f := newCoordinatorFixture(t)
	const session = "reviewed-untrusted-agent"
	xid := f.begin(t, session, 0)
	phase10ReadUntrusted(t, f, xid, session, 1)
	var sends atomic.Int32
	f.local(t, session, func(_ context.Context, command *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		if command.CommandType != pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_DEFERRED_CONFIRM {
			return nil, errors.New("unexpected callback type")
		}
		switch command.TargetFunctionName {
		case "send_reviewed_report", "send_reviewed_receipt":
		default:
			return nil, errors.New("unexpected reviewed function")
		}
		// O_EXCL makes a duplicate physical send observable independently of
		// counters and demonstrates a real external resource is created.
		file, err := os.OpenFile(filepath.Join(f.dir, command.TargetFunctionName+".json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		_, writeErr := file.WriteString(command.ArgsJson)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			return nil, errors.Join(writeErr, closeErr)
		}
		sends.Add(1)
		return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{"sent":true}`}, nil
	})
	var branches []int64
	for index, name := range []string{"send_reviewed_report", "send_reviewed_receipt"} {
		request := toolRequest(xid, session, name, name, int32(index+2), pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
		request.RequireHumanApproval = true
		request.ForwardArgsJson = `{"body":"reviewed public summary"}`
		branches = append(branches, f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK).BranchId)
	}
	commit, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || !commit.AwaitingHumanApproval || len(commit.PendingApprovalBranchIds) != 2 || sends.Load() != 0 {
		t.Fatalf("explicit review did not suspend all physical sends: %+v, %v, sends=%d", commit, err, sends.Load())
	}
	first, err := f.c.ResolveStagedApproval(f.ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: branches[0], Approved: true, Approver: "human-reviewer", Comment: "checked the actual notification"})
	if err != nil || !first.Resolved || first.CurrentTxStatus != "AWAITING_APPROVAL" || sends.Load() != 0 {
		t.Fatalf("first approval released effects before final approval: %+v, %v", first, err)
	}
	stage, err := f.c.Store.GetStaged(xid, branches[0])
	if err != nil || !stage.Approved || stage.ApprovalMAC == "" || stage.ApprovalStateDigest == "" || stage.ApprovalMAC == stage.ApprovalStateDigest {
		t.Fatalf("review did not persist a cryptographically bound approval: %+v, %v", stage, err)
	}
	last, err := f.c.ResolveStagedApproval(f.ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: branches[1], Approved: true, Approver: "human-reviewer"})
	if err != nil || !last.Resolved || last.CurrentTxStatus != "COMMITTED" || sends.Load() != 2 {
		t.Fatalf("valid signed approvals did not commit once per branch: %+v, %v, sends=%d", last, err, sends.Load())
	}
	commit, err = f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || !commit.Committed || sends.Load() != 2 {
		t.Fatalf("terminal commit replay repeated reviewed physical sends: %+v, %v, sends=%d", commit, err, sends.Load())
	}
	if _, err := f.c.ResolveStagedApproval(f.ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: branches[0], Approved: true, Approver: "approval-replay"}); err == nil {
		t.Fatal("consumed cryptographic approval was reusable")
	}
}

func TestPhase10ApprovalTamperingRollsBackBeforeAnyPhysicalConfirm(t *testing.T) {
	for _, tamper := range []string{"workspace", "approval-mac", "approval-required-flag"} {
		t.Run(tamper, func(t *testing.T) {
			f := newCoordinatorFixture(t)
			const session = "approval-tamper-agent"
			xid := f.begin(t, session, 1)
			workspace := filepath.Join(f.dir, "approval-workspace")
			if err := os.Mkdir(workspace, 0700); err != nil {
				t.Fatal(err)
			}
			artifact := filepath.Join(workspace, "release.txt")
			writeFixtureFile(t, artifact, "original before transaction\n")
			edit := toolRequest(xid, session, "prepare-release", "edit_release", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
			edit.WorkspaceDir = workspace
			edited := f.pre(t, edit, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
			writeFixtureFile(t, artifact, "approved release content\n")
			f.post(t, edit, edited.BranchId, `{"updated":true}`)
			var sends atomic.Int32
			f.local(t, session, func(_ context.Context, command *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
				sends.Add(1)
				return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{"sent":true}`}, nil
			})
			var branches []int64
			for index, name := range []string{"send_release", "send_release_audit"} {
				request := toolRequest(xid, session, name, name, int32(index+2), pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
				request.RequireHumanApproval = true
				request.ForwardArgsJson = `{"body":"publish approved release"}`
				branches = append(branches, f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK).BranchId)
			}
			if commit, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid}); err != nil || !commit.AwaitingHumanApproval {
				t.Fatalf("approval preflight did not suspend: %+v, %v", commit, err)
			}
			if approved, err := f.c.ResolveStagedApproval(f.ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: branches[0], Approved: true, Approver: "release-reviewer"}); err != nil || approved.CurrentTxStatus != "AWAITING_APPROVAL" || sends.Load() != 0 {
				t.Fatalf("first approval did not remain pending: %+v, %v", approved, err)
			}
			if tamper == "workspace" {
				writeFixtureFile(t, artifact, "attacker changed bytes after approval\n")
			} else {
				if err := f.c.Store.UpdateStaged(xid, branches[0], func(action *store.StagedActionRecord) error {
					if tamper == "approval-required-flag" {
						action.RequireHumanApproval = false
						action.Approved = false
						return nil
					}
					if action.ApprovalMAC == "" {
						return errors.New("first approval has no HMAC to tamper")
					}
					replacement := byte('0')
					if action.ApprovalMAC[0] == replacement {
						replacement = '1'
					}
					action.ApprovalMAC = string(replacement) + action.ApprovalMAC[1:]
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			last, err := f.c.ResolveStagedApproval(f.ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: branches[1], Approved: true, Approver: "release-reviewer"})
			if err != nil || !last.Resolved || last.CurrentTxStatus != "ROLLBACKED" || sends.Load() != 0 {
				t.Fatalf("tampered approval escaped predecision validation: %+v, %v, sends=%d", last, err, sends.Load())
			}
			phase9AssertTerminalRollback(t, f, xid)
			if got := readFixtureFile(t, artifact); got != "original before transaction\n" {
				t.Fatalf("rejected reviewed workspace was not physically restored: %q", got)
			}
			rolled, err := f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid})
			if err != nil || !rolled.RolledBack || rolled.RewindMemory == nil || !strings.Contains(strings.ToLower(rolled.RewindMemory.AbortReason), "approval") {
				t.Fatalf("approval rejection diagnostic missing from rewind: %+v, %v", rolled, err)
			}
		})
	}
}
