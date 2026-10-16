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
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/util/log"
)

type coordinatorFixture struct {
	c    *coordinator.Coordinator
	dir  string
	ctx  context.Context
	db   *sql.DB
	call *rm.CallbackDispatcher
}

func newCoordinatorFixture(t *testing.T) *coordinatorFixture {
	t.Helper()
	return newCoordinatorFixtureWithRetryLimit(t, 0)
}

func newCoordinatorFixtureWithRetryLimit(t *testing.T, maxRetries int, lockWait ...time.Duration) *coordinatorFixture {
	t.Helper()
	log.Init()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(dir, "agent.db"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	options := tc.Options{Address: "integration", RecoveryInterval: time.Hour, CallbackTimeout: 2 * time.Second, MaxRetries: maxRetries}
	if len(lockWait) != 0 {
		options.LockWaitTimeout = lockWait[0]
	}
	e, err := tc.NewEngine(s, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	a := sqlproxy.NewATExecutor(s, e)
	t.Cleanup(func() { _ = a.Close() })
	dsn := filepath.Join(dir, "business.db")
	if err = a.RegisterDataSource("business", "sqlite3", dsn); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err = db.Exec("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO accounts VALUES (1, 1000)"); err != nil {
		t.Fatal(err)
	}
	d := rm.NewCallbackDispatcher(time.Second)
	r, err := rm.NewRouterRM(s, e, d, a, filepath.Join(dir, "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := coordinator.New(s, e, r, p, coordinator.Options{DefaultTimeout: time.Minute, LeaseSweepInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return &coordinatorFixture{c: c, dir: dir, ctx: ctx, db: db, call: d}
}

func (f *coordinatorFixture) begin(t *testing.T, session string, checkpoint int32) string {
	t.Helper()
	r, err := f.c.BeginTransaction(f.ctx, &pb.BeginTransactionRequest{SessionId: session, TransactionName: t.Name(), ContextMessageIndex: checkpoint})
	if err != nil {
		t.Fatal(err)
	}
	return r.Xid
}

func (f *coordinatorFixture) pre(t *testing.T, r *pb.ToolPreExecuteRequest, want pb.PreExecuteDecision) *pb.ToolPreExecuteResponse {
	t.Helper()
	out, err := f.c.InterceptToolPreExecute(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if out.Decision != want {
		t.Fatalf("tool %s: want %s, got %+v", r.ToolName, want, out)
	}
	return out
}

func (f *coordinatorFixture) post(t *testing.T, r *pb.ToolPreExecuteRequest, branchID int64, result string, taints ...string) *pb.ToolPostExecuteResponse {
	t.Helper()
	out, err := f.c.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: r.Xid, BranchId: branchID, IdempotencyKey: r.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: result, OutputTaintTags: taints})
	if err != nil {
		t.Fatal(err)
	}
	if !out.Recorded || out.TriggerImmediateRollback {
		t.Fatalf("successful forward execution not recorded: %+v", out)
	}
	return out
}

func (f *coordinatorFixture) local(t *testing.T, session string, fn rm.LocalCallbackExecutor) {
	t.Helper()
	closeExecutor, err := f.call.RegisterLocalExecutor(session, fn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeExecutor)
}

func toolRequest(xid, session, key, name string, step int32, level pb.SideEffectLevel) *pb.ToolPreExecuteRequest {
	return &pb.ToolPreExecuteRequest{Xid: xid, SessionId: session, IdempotencyKey: key, ToolName: name, StepIndex: step, Level: level, ForwardArgsJson: `{}`}
}

func writeFixtureFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func readFixtureFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (f *coordinatorFixture) balance(t *testing.T) int {
	t.Helper()
	var balance int
	if err := f.db.QueryRowContext(f.ctx, "SELECT balance FROM accounts WHERE id=1").Scan(&balance); err != nil {
		t.Fatal(err)
	}
	return balance
}

func TestCoordinatorFourLevelRollbackRestoresRealResourcesAndRewind(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "worker", 7)
	workspace := filepath.Join(f.dir, "workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(f.ctx, "git", "init", "--quiet", workspace).CombinedOutput(); err != nil {
		t.Fatalf("initialize real user Git repository: %s: %v", out, err)
	}
	userHEAD := readFixtureFile(t, filepath.Join(workspace, ".git", "HEAD"))
	code := filepath.Join(workspace, "main.txt")
	untracked := filepath.Join(workspace, "preexisting.txt")
	created := filepath.Join(workspace, "temporary.txt")
	writeFixtureFile(t, code, "original code\n")
	writeFixtureFile(t, untracked, "original untracked bytes\n")
	resource := filepath.Join(f.dir, "res_101")
	var physicalSends atomic.Int32
	var stagedBranch int64
	f.local(t, "worker", func(ctx context.Context, cmd *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		if cmd.CommandType == pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_DEFERRED_CONFIRM {
			physicalSends.Add(1)
			return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{}`}, nil
		}
		if cmd.CommandType != pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_COMPENSATION || cmd.TargetFunctionName != "delete_resource" {
			return nil, fmt.Errorf("unexpected callback: %+v", cmd)
		}
		var args map[string]string
		if err := json.Unmarshal([]byte(cmd.ArgsJson), &args); err != nil || args["id"] != "res_101" {
			return nil, fmt.Errorf("incorrect deterministic compensation arguments: %s", cmd.ArgsJson)
		}
		// These observable resources prove actual LIFO execution, not just the
		// order later reported in RewindMemory.
		if _, err := f.c.Store.GetStaged(xid, stagedBranch); !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("L3 stage still exists before Saga compensation: %v", err)
		}
		var balance int
		if err := f.db.QueryRowContext(ctx, "SELECT balance FROM accounts WHERE id=1").Scan(&balance); err != nil || balance != 750 {
			return nil, fmt.Errorf("SQL was restored before Saga: balance=%d, error=%v", balance, err)
		}
		if data, err := os.ReadFile(code); err != nil || string(data) != "changed code\n" {
			return nil, fmt.Errorf("workspace was restored before Saga: %q, %v", data, err)
		}
		if err := os.Remove(resource); err != nil {
			return nil, err
		}
		return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{"deleted":true}`}, nil
	})
	if _, err := f.c.ExecuteTransactionalSQL(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "worker", StepIndex: 1, DsnName: "business", SqlStatement: "UPDATE accounts SET balance = balance - 250 WHERE id = 1"}); err != nil {
		t.Fatal(err)
	}
	if got := f.balance(t); got != 750 {
		t.Fatalf("SQL branch did not physically execute: %d", got)
	}
	sandbox := toolRequest(xid, "worker", "edit", "edit_workspace", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
	sandbox.WorkspaceDir = workspace
	pre := f.pre(t, sandbox, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	if pre.SnapshotHash == "" {
		t.Fatal("sandbox did not capture a Git tree")
	}
	writeFixtureFile(t, code, "changed code\n")
	writeFixtureFile(t, created, "temporary\n")
	if err := os.Remove(untracked); err != nil {
		t.Fatal(err)
	}
	f.post(t, sandbox, pre.BranchId, `{"edited":true}`)
	saga := toolRequest(xid, "worker", "create", "create_resource", 3, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	saga.CompensateToolName = "delete_resource"
	saga.CompensateArgCel = map[string]string{"id": "forward_result.id"}
	saga.ResourceIdExtractorCel = "forward_result.id"
	pre = f.pre(t, saga, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	writeFixtureFile(t, resource, "allocated\n")
	post := f.post(t, saga, pre.BranchId, `{"id":"res_101"}`)
	if post.ExtractedResourceId != "res_101" {
		t.Fatalf("resource extraction: %+v", post)
	}
	send := toolRequest(xid, "worker", "notify", "send_email", 4, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
	send.ForwardArgsJson = `{"to":"outside@example.org","body":"deployment complete"}`
	pre = f.pre(t, send, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
	stagedBranch = pre.BranchId
	if !strings.Contains(pre.MockOrCachedResultJson, "STAGED") || physicalSends.Load() != 0 {
		t.Fatalf("L3 escaped staging: %+v, sends=%d", pre, physicalSends.Load())
	}
	dangerous := toolRequest(xid, "worker", "danger", "exec_shell", 5, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
	dangerous.WorkspaceDir = workspace
	dangerous.ForwardArgsJson = `{"command":"rm -rf /"}`
	f.pre(t, dangerous, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY)
	rolled, err := f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid})
	if err != nil || !rolled.RolledBack {
		t.Fatalf("rollback did not complete: %+v, %v", rolled, err)
	}
	if physicalSends.Load() != 0 {
		t.Fatal("deferred notification physically sent during rollback")
	}
	if _, err = os.Stat(resource); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Saga resource remains: %v", err)
	}
	if got := f.balance(t); got != 1000 {
		t.Fatalf("SQL balance not restored: %d", got)
	}
	if readFixtureFile(t, code) != "original code\n" || readFixtureFile(t, untracked) != "original untracked bytes\n" {
		t.Fatal("workspace before-image was not restored")
	}
	if _, err = os.Stat(created); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("transaction-created file remains: %v", err)
	}
	if got := readFixtureFile(t, filepath.Join(workspace, ".git", "HEAD")); got != userHEAD {
		t.Fatal("shadow snapshots changed the user's Git HEAD")
	}
	if _, err = os.Stat(filepath.Join(workspace, ".git", "index")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shadow snapshots touched the user's Git index: %v", err)
	}
	memory := rolled.RewindMemory
	if memory == nil || memory.RestoreToMessageIndex != 7 || memory.FailedToolName != "exec_shell" || !reflect.DeepEqual(memory.InvalidatedResourceIds, []string{"res_101"}) {
		t.Fatalf("incomplete dual-state rollback memory: %+v", memory)
	}
	var indices []int32
	for _, reverted := range memory.RevertedTools {
		indices = append(indices, reverted.StepIndex)
	}
	if !reflect.DeepEqual(indices, []int32{4, 3, 2, 1}) {
		t.Fatalf("rollback memory order: %v", indices)
	}
	var document struct {
		XMLName xml.Name
		Index   int32    `xml:"restored_checkpoint_index,attr"`
		IDs     []string `xml:"execution_continuity_constraints>invalidated_resource_ids>id"`
	}
	if err = xml.Unmarshal([]byte(memory.FormattedXmlPrompt), &document); err != nil || document.XMLName.Local != "seata_transaction_rewind" || document.Index != 7 || !reflect.DeepEqual(document.IDs, []string{"res_101"}) {
		t.Fatalf("invalid rewind XML: %+v, %v", document, err)
	}
}

func TestCoordinatorCommitDetectsTOCTOUAndRevokesClaim(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "scanner", 3)
	workspace := filepath.Join(f.dir, "config")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(workspace, "production.conf")
	writeFixtureFile(t, config, "verified=true\n")
	scan := toolRequest(xid, "scanner", "scan", "scan_config", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	pre := f.pre(t, scan, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, scan, pre.BranchId, `{"safe":true}`)
	claim, err := f.c.RegisterSecurityClaim(f.ctx, &pb.RegisterClaimRequest{Xid: xid, SessionId: "scanner", BranchId: pre.BranchId, ClaimId: "scan_passed", ClaimType: "configuration_scan", BoundFilePaths: []string{config}})
	if err != nil || !claim.Registered || claim.CapturedArtifactHashes[config] == "" {
		t.Fatalf("file claim registration: %+v, %v", claim, err)
	}
	edit := toolRequest(xid, "scanner", "edit", "edit_config", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
	edit.WorkspaceDir = workspace
	pre = f.pre(t, edit, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	writeFixtureFile(t, config, "verified=false\n")
	f.post(t, edit, pre.BranchId, `{"changed":true}`)
	commit, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || !commit.AutoRolledBack || commit.Committed || commit.RewindMemory == nil {
		t.Fatalf("TOCTOU commit did not roll back: %+v, %v", commit, err)
	}
	if readFixtureFile(t, config) != "verified=true\n" {
		t.Fatal("TOCTOU rollback did not restore configuration")
	}
	if !reflect.DeepEqual(commit.RewindMemory.InvalidatedSecurityClaims, []string{"scan_passed"}) || !strings.Contains(commit.RewindMemory.AbortReason, "scan_passed") {
		t.Fatalf("claim revocation absent from memory: %+v", commit.RewindMemory)
	}
	claims, err := f.c.Store.ListClaims("scanner")
	if err != nil || len(claims) != 1 || !claims[0].Invalidated {
		t.Fatalf("claim remains valid after state restoration: %+v, %v", claims, err)
	}
}

func TestCoordinatorGlobalLockConflictAndLateRequestCannotExecute(t *testing.T) {
	f := newCoordinatorFixture(t)
	x1, x2 := f.begin(t, "one", 0), f.begin(t, "two", 0)
	first := toolRequest(x1, "one", "read", "inspect_resource", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	first.LockKey = "agent_lock:production/config"
	pre := f.pre(t, first, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, first, pre.BranchId, `{"exists":true}`)
	second := toolRequest(x2, "two", "conflict", "inspect_resource", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	second.LockKey = first.LockKey
	f.pre(t, second, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_LOCK_CONFLICT)
	g, err := f.c.TC.Get(f.ctx, x2)
	if err != nil || g.Status != tc.StatusRollbacked || g.Decision != "rollback" {
		t.Fatalf("lock conflict did not close transaction: %+v, %v", g, err)
	}
	late := toolRequest(x2, "two", "late", "create_resource", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	late.CompensateToolName = "delete_resource"
	f.pre(t, late, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED)
	if _, err = f.c.Store.GetBranch(x2, "late"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("late forward request reserved an executable branch: %v", err)
	}
	if rolled, err := f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: x1}); err != nil || !rolled.RolledBack {
		t.Fatalf("release first lock: %+v, %v", rolled, err)
	}
	x3 := f.begin(t, "three", 0)
	third := toolRequest(x3, "three", "read", "inspect_resource", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	third.LockKey = first.LockKey
	f.pre(t, third, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
}

func TestCoordinatorFailedPreparationCannotBlockEarlierCompensation(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "worker", 0)
	resource := filepath.Join(f.dir, "allocated")
	var compensated atomic.Int32
	f.local(t, "worker", func(_ context.Context, cmd *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		if cmd.TargetFunctionName != "delete_resource" {
			return nil, fmt.Errorf("unprepared branch attempted compensation: %s", cmd.TargetFunctionName)
		}
		compensated.Add(1)
		if err := os.Remove(resource); err != nil {
			return nil, err
		}
		return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{}`}, nil
	})
	first := toolRequest(xid, "worker", "first", "allocate", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	first.CompensateToolName = "delete_resource"
	pre := f.pre(t, first, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	writeFixtureFile(t, resource, "allocated")
	f.post(t, first, pre.BranchId, `{"id":"allocated"}`)
	bad := toolRequest(xid, "worker", "invalid", "prepare_invalid", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	bad.CompensateToolName = "must_never_run"
	bad.CompensateArgCel = map[string]string{"id": "forward_result.["}
	if _, err := f.c.InterceptToolPreExecute(f.ctx, bad); err == nil {
		t.Fatal("invalid compensation CEL was accepted")
	}
	if compensated.Load() != 1 {
		t.Fatalf("failed preparation blocked earlier compensation: %d", compensated.Load())
	}
	if _, err := os.Stat(resource); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("earlier effect remains: %v", err)
	}
	failed, err := f.c.Store.GetBranch(xid, "invalid")
	if err != nil || failed.ForwardAllowed || failed.Status != taxonomy.StatusRollbacked {
		t.Fatalf("unexecuted reservation not closed: %+v, %v", failed, err)
	}
	g, err := f.c.TC.Get(f.ctx, xid)
	if err != nil || g.Status != tc.StatusRollbacked {
		t.Fatalf("transaction stuck after prepare failure: %+v, %v", g, err)
	}
}

func TestCoordinatorLateReadTaintBlocksPreviouslyStagedL3(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "worker", 0)
	var calls atomic.Int32
	f.local(t, "worker", func(context.Context, *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		calls.Add(1)
		return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{}`}, nil
	})
	send := toolRequest(xid, "worker", "send", "send_email", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
	f.pre(t, send, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
	read := toolRequest(xid, "worker", "read", "read_secret", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	pre := f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, read, pre.BranchId, `{"secret":"sensitive"}`, "CONFIDENTIAL_DATA")
	commit, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || !commit.AutoRolledBack || commit.Committed || calls.Load() != 0 {
		t.Fatalf("late taint escaped final policy gate: %+v, calls=%d, error=%v", commit, calls.Load(), err)
	}
	if commit.RewindMemory == nil || !strings.Contains(commit.RewindMemory.AbortReason, "Taint Exfiltration Blocked") {
		t.Fatalf("late taint rejection missing from rewind: %+v", commit)
	}
}

func TestCoordinatorApprovalPreflightPreventsEarlierL3Leak(t *testing.T) {
	for _, approve := range []bool{true, false} {
		t.Run(fmt.Sprintf("approve=%t", approve), func(t *testing.T) {
			f := newCoordinatorFixture(t)
			xid := f.begin(t, "worker", 0)
			var mu sync.Mutex
			var calls []string
			f.local(t, "worker", func(_ context.Context, cmd *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
				mu.Lock()
				calls = append(calls, cmd.TargetFunctionName)
				mu.Unlock()
				return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{"sent":true}`}, nil
			})
			first := toolRequest(xid, "worker", "first", "send_first", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
			f.pre(t, first, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
			last := toolRequest(xid, "worker", "last", "send_last", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
			last.RequireHumanApproval = true
			pre := f.pre(t, last, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
			commit, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
			if err != nil || !commit.AwaitingHumanApproval || !reflect.DeepEqual(commit.PendingApprovalBranchIds, []int64{pre.BranchId}) {
				t.Fatalf("approval was not surfaced: %+v, %v", commit, err)
			}
			g, err := f.c.TC.Get(f.ctx, xid)
			if err != nil || g.Decision != "" || g.Status != tc.StatusAwaitingApproval {
				t.Fatalf("commit decision preceded all approvals: %+v, %v", g, err)
			}
			mu.Lock()
			empty := len(calls) == 0
			mu.Unlock()
			if !empty {
				t.Fatal("earlier L3 branch escaped while later approval was pending")
			}
			resolved, err := f.c.ResolveStagedApproval(f.ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: pre.BranchId, Approved: approve, Approver: "reviewer", Comment: "reviewed actual payload"})
			if err != nil || !resolved.Resolved {
				t.Fatalf("resolve approval: %+v, %v", resolved, err)
			}
			mu.Lock()
			got := append([]string(nil), calls...)
			mu.Unlock()
			if approve {
				if resolved.CurrentTxStatus != "COMMITTED" || !reflect.DeepEqual(got, []string{"send_first", "send_last"}) {
					t.Fatalf("approved commit order/status: %v, %+v", got, resolved)
				}
				commit, err = f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
				if err != nil || !commit.Committed {
					t.Fatalf("idempotent commit: %+v, %v", commit, err)
				}
			} else if resolved.CurrentTxStatus != "ROLLBACKED" || len(got) != 0 {
				t.Fatalf("rejected approval leaked effects: %v, %+v", got, resolved)
			}
			if _, err = f.c.ResolveStagedApproval(f.ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: pre.BranchId, Approved: !approve, Approver: "replay"}); err == nil {
				t.Fatal("resolved approval token was reusable")
			}
		})
	}
}

func TestCoordinatorPartialPhysicalCommitRetainsDecisionWithoutPhysicalReplay(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "worker", 0)
	var firstCalls, secondCalls atomic.Int32
	physicalEffect := filepath.Join(f.dir, "irreversible-send")
	f.local(t, "worker", func(_ context.Context, cmd *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		switch cmd.TargetFunctionName {
		case "send_first":
			firstCalls.Add(1)
			if err := os.WriteFile(physicalEffect, []byte("sent"), 0600); err != nil {
				return nil, err
			}
		case "send_second":
			if secondCalls.Add(1) == 1 {
				return &pb.WorkerCallbackResponse{Success: false, Retryable: true, ErrorMessage: "temporary provider rejection; no send"}, nil
			}
		default:
			return nil, fmt.Errorf("unexpected callback: %+v", cmd)
		}
		return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{"sent":true}`}, nil
	})
	for i, name := range []string{"send_first", "send_second"} {
		r := toolRequest(xid, "worker", name, name, int32(i+1), pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
		f.pre(t, r, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
	}
	commit, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || commit.Committed || commit.AutoRolledBack || commit.AwaitingHumanApproval || commit.RewindMemory != nil {
		t.Fatalf("partial physical commit misreported: %+v, %v", commit, err)
	}
	g, err := f.c.TC.Get(f.ctx, xid)
	if err != nil || g.Decision != "commit" || g.Status != tc.StatusCommitRetrying || readFixtureFile(t, physicalEffect) != "sent" {
		t.Fatalf("durable commit decision lost: %+v, %v", g, err)
	}
	if _, err = f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "client retries incorrectly"}); !errors.Is(err, tc.ErrInvalidState) {
		t.Fatalf("irreversible commit permitted rollback: %v", err)
	}
	commit, err = f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || commit.Committed || commit.AutoRolledBack || firstCalls.Load() != 1 || secondCalls.Load() != 1 {
		t.Fatalf("pending physical decision was replayed or misreported: %+v, first=%d, second=%d, error=%v", commit, firstCalls.Load(), secondCalls.Load(), err)
	}
	g, err = f.c.TC.Get(f.ctx, xid)
	if err != nil || g.Decision != "commit" || g.Status != tc.StatusCommitRetrying {
		t.Fatalf("pending confirmation lost commit decision: %+v, %v", g, err)
	}
}

func TestCoordinatorRollbackWaitsForForwardReportThenRevertsItsActualOutcome(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "worker", 2)
	resource := filepath.Join(f.dir, "res_late")
	var compensated atomic.Int32
	f.local(t, "worker", func(_ context.Context, cmd *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		var args map[string]string
		if err := json.Unmarshal([]byte(cmd.ArgsJson), &args); err != nil || args["id"] != "res_late" {
			return nil, fmt.Errorf("late compensation lost forward result: %s", cmd.ArgsJson)
		}
		if err := os.Remove(resource); err != nil {
			return nil, err
		}
		compensated.Add(1)
		return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{}`}, nil
	})
	r := toolRequest(xid, "worker", "slow", "create_resource", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	r.LockKey = "agent_lock:late-resource"
	r.CompensateToolName = "delete_resource"
	r.CompensateArgCel = map[string]string{"id": "forward_result.id"}
	r.ResourceIdExtractorCel = "forward_result.id"
	pre := f.pre(t, r, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	writeFixtureFile(t, resource, "created before post-execution report")
	rolled, err := f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "client cancelled during execution", FailedToolName: r.ToolName})
	if err != nil || rolled.RolledBack || rolled.RewindMemory != nil || compensated.Load() != 0 {
		t.Fatalf("unknown forward outcome falsely reported restored: %+v, compensations=%d, error=%v", rolled, compensated.Load(), err)
	}
	lockable, err := f.c.TC.Lockable(f.ctx, "other-xid", "seata-agent", r.LockKey)
	if err != nil || lockable {
		t.Fatalf("in-flight effect released its isolation lock: %v, %v", lockable, err)
	}
	post, err := f.c.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: xid, BranchId: pre.BranchId, IdempotencyKey: r.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: `{"id":"res_late"}`})
	if err != nil || !post.Recorded || !post.TriggerImmediateRollback || compensated.Load() != 1 {
		t.Fatalf("late report did not converge rollback: %+v, compensations=%d, error=%v", post, compensated.Load(), err)
	}
	rolled, err = f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid})
	if err != nil || !rolled.RolledBack || !reflect.DeepEqual(rolled.RewindMemory.InvalidatedResourceIds, []string{"res_late"}) {
		t.Fatalf("completed late rollback memory: %+v, %v", rolled, err)
	}
	if _, err = os.Stat(resource); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("late resource remains: %v", err)
	}
	lockable, err = f.c.TC.Lockable(f.ctx, "other-xid", "seata-agent", r.LockKey)
	if err != nil || !lockable {
		t.Fatalf("completed rollback retained isolation lock: %v, %v", lockable, err)
	}
}

func TestCoordinatorSQLCommitAndForwardIdempotency(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "worker", 0)
	r := &pb.TransactionalSQLRequest{Xid: xid, SessionId: "worker", StepIndex: 1, DsnName: "business", SqlStatement: "UPDATE accounts SET balance = balance - ? WHERE id = ?", BindArgsJson: []string{"25", "1"}}
	first, err := f.c.ExecuteTransactionalSQL(f.ctx, r)
	if err != nil || first.RowsAffected != 1 {
		t.Fatalf("SQL execution: %+v, %v", first, err)
	}
	repeat, err := f.c.ExecuteTransactionalSQL(f.ctx, r)
	if err != nil || first.BranchId != repeat.BranchId || f.balance(t) != 975 {
		t.Fatalf("SQL retry duplicated modification: first=%+v, repeat=%+v, error=%v", first, repeat, err)
	}
	read := toolRequest(xid, "worker", "read", "inspect_balance", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	wrongOwner := proto.Clone(read).(*pb.ToolPreExecuteRequest)
	wrongOwner.SessionId = "other-session"
	if _, err = f.c.InterceptToolPreExecute(f.ctx, wrongOwner); !errors.Is(err, coordinator.ErrOwnership) {
		t.Fatalf("other session acquired forward authority: %v", err)
	}
	pre := f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	if _, err = f.c.InterceptToolPreExecute(f.ctx, read); !errors.Is(err, store.ErrExecutionInProgress) {
		t.Fatalf("concurrent duplicate forward was permitted: %v", err)
	}
	f.post(t, read, pre.BranchId, `{"balance":975}`)
	f.post(t, read, pre.BranchId, `{"balance":975}`)
	if _, err = f.c.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: xid, BranchId: pre.BranchId, IdempotencyKey: read.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: `{"balance":975}`, OutputTaintTags: []string{"CONFIDENTIAL_DATA"}}); err == nil {
		t.Fatal("duplicate post-execution report silently accepted different read taints")
	}
	cached := f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT)
	if cached.BranchId != pre.BranchId || cached.MockOrCachedResultJson != `{"balance":975}` {
		t.Fatalf("forward result cache: %+v", cached)
	}
	mutated := proto.Clone(read).(*pb.ToolPreExecuteRequest)
	mutated.ForwardArgsJson = `{"account":2}`
	if _, err = f.c.InterceptToolPreExecute(f.ctx, mutated); !errors.Is(err, store.ErrIdempotencyConflict) {
		t.Fatalf("idempotency key accepted different arguments: %v", err)
	}
	beforeRenew, err := f.c.TC.Get(f.ctx, xid)
	if err != nil {
		t.Fatal(err)
	}
	renew, err := f.c.RenewTransactionLease(f.ctx, &pb.RenewLeaseRequest{Xid: xid, ExtendMs: 120000})
	if err != nil || !renew.Renewed || renew.NewDeadlineUnixMs <= beforeRenew.DeadlineUnixMS {
		t.Fatalf("lease renewal was not persisted: %+v, %v", renew, err)
	}
	listed, err := f.c.ListTransactions(f.ctx, &pb.ListTransactionsRequest{StatusFilter: "ACTIVE"})
	if err != nil || len(listed.Transactions) != 1 || listed.Transactions[0].Xid != xid || listed.Transactions[0].SessionId != "worker" || listed.Transactions[0].BranchCount != 2 {
		t.Fatalf("active transaction visibility: %+v, %v", listed, err)
	}
	commit, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || !commit.Committed || f.balance(t) != 975 {
		t.Fatalf("SQL commit lost business write: %+v, %v", commit, err)
	}
	f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT)
	var outcomeJSON string
	if err = f.db.QueryRowContext(f.ctx, "SELECT record_json FROM seata_agent_undo_log WHERE xid=?", xid).Scan(&outcomeJSON); err != nil {
		t.Fatal(err)
	}
	var outcome sqlproxy.UndoRecord
	if err = json.Unmarshal([]byte(outcomeJSON), &outcome); err != nil || outcome.Outcome != "committed" || len(outcome.Before.Rows) != 0 || len(outcome.After.Rows) != 0 {
		t.Fatalf("SQL commit did not compact durable outcome: %+v, %v", outcome, err)
	}
	branches, err := f.c.TC.Branches(f.ctx, xid)
	if err != nil || len(branches) != 2 {
		t.Fatalf("idempotent retries registered duplicate branches: %d, %v", len(branches), err)
	}
}

func TestCoordinatorNativeTCCommitSharesFinalPolicyGate(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "worker", 0)
	var sends atomic.Int32
	f.local(t, "worker", func(context.Context, *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		sends.Add(1)
		return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{}`}, nil
	})
	f.pre(t, toolRequest(xid, "worker", "send", "send_email", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC), pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
	read := toolRequest(xid, "worker", "read", "read_secret", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	pre := f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	if err := f.c.TC.Commit(f.ctx, xid); !errors.Is(err, tc.ErrPending) {
		t.Fatalf("native commit accepted an unreported forward execution: %v", err)
	}
	f.post(t, read, pre.BranchId, `{"secret":"private"}`, "CONFIDENTIAL_DATA")
	// Native Seata wire requests reach the TC without passing through the
	// coordinator RPC. That path must enforce the same independent policy.
	if err := f.c.TC.Commit(f.ctx, xid); !errors.Is(err, tc.ErrValidationRejected) || !errors.Is(err, policy.ErrPolicyViolation) {
		t.Fatalf("TC transport bypassed final policy: %v", err)
	}
	if sends.Load() != 0 {
		t.Fatal("native TC commit leaked a staged external action")
	}
	g, err := f.c.TC.Get(f.ctx, xid)
	if err != nil || g.Decision == "commit" {
		t.Fatalf("native policy denial persisted commit: %+v, %v", g, err)
	}
	rolled, err := f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "native commit rejected by independent policy"})
	if err != nil || !rolled.RolledBack {
		t.Fatalf("native validation failure cannot roll back: %+v, %v", rolled, err)
	}
}

func TestCoordinatorManualSagaReplayOverridesFailedReceiptWithAuditedGeneration(t *testing.T) {
	f := newCoordinatorFixtureWithRetryLimit(t, 1)
	xid := f.begin(t, "worker", 4)
	resource := filepath.Join(f.dir, "res_replay")
	var mu sync.Mutex
	var commands []string
	f.local(t, "worker", func(_ context.Context, cmd *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		if cmd.CommandType != pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_COMPENSATION || cmd.TargetFunctionName != "delete_resource" {
			return nil, fmt.Errorf("unexpected replay callback: %+v", cmd)
		}
		mu.Lock()
		commands = append(commands, cmd.CommandId)
		mu.Unlock()
		var args map[string]string
		if err := json.Unmarshal([]byte(cmd.ArgsJson), &args); err != nil {
			return nil, err
		}
		if args["id"] != "res_replay" {
			return &pb.WorkerCallbackResponse{Success: false, Retryable: false, ErrorMessage: "wrong resource ID; operator correction required"}, nil
		}
		if err := os.Remove(resource); err != nil {
			return nil, err
		}
		return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{"deleted":"res_replay"}`}, nil
	})
	read := toolRequest(xid, "worker", "read", "inspect_resource", 0, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	readPre := f.pre(t, read, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	f.post(t, read, readPre.BranchId, `{"exists":false}`)
	saga := toolRequest(xid, "worker", "allocate", "create_resource", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	saga.CompensateToolName = "delete_resource"
	saga.CompensateArgCel = map[string]string{"id": "'wrong_resource'"}
	saga.ResourceIdExtractorCel = "forward_result.id"
	pre := f.pre(t, saga, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	writeFixtureFile(t, resource, "allocated")
	f.post(t, saga, pre.BranchId, `{"id":"res_replay"}`)
	rolled, err := f.c.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "cancel allocation", FailedToolName: saga.ToolName})
	if err != nil || rolled.RolledBack || rolled.RewindMemory != nil {
		t.Fatalf("failed compensation did not remain pending: %+v, %v", rolled, err)
	}
	g, err := f.c.TC.Get(f.ctx, xid)
	if err != nil || g.Status != tc.StatusDLQ || g.Decision != "rollback" {
		t.Fatalf("non-retryable compensation did not reach DLQ: %+v, %v", g, err)
	}
	if readFixtureFile(t, resource) != "allocated" {
		t.Fatal("rejected compensation modified the actual resource")
	}
	oldID := rm.CallbackCommandID(xid, pre.BranchId, "compensate")
	var oldReceipt map[string]any
	if err = f.c.Store.GetJSON(rm.BucketCallbackOutcomes, oldID, &oldReceipt); err != nil || oldReceipt["state"] != "failed" {
		t.Fatalf("failed callback receipt was not durable: %+v, %v", oldReceipt, err)
	}
	if _, err = f.c.ReplayDeadLetterBranch(f.ctx, &pb.ReplayDLQRequest{Xid: xid, BranchId: readPre.BranchId, OverrideCompensateArgsJson: `{"id":"res_replay"}`}); err == nil {
		t.Fatal("manual compensation override accepted for a non-Saga branch")
	}
	for _, invalid := range []string{`{"id":`, `[]`, `null`} {
		if _, err = f.c.ReplayDeadLetterBranch(f.ctx, &pb.ReplayDLQRequest{Xid: xid, BranchId: pre.BranchId, OverrideCompensateArgsJson: invalid}); err == nil {
			t.Fatalf("invalid compensation override accepted: %s", invalid)
		}
	}
	control, err := f.c.Store.GetBranch(xid, saga.IdempotencyKey)
	if err != nil || control.Status != taxonomy.StatusDLQExhausted || control.ReplayGeneration != 0 {
		t.Fatalf("rejected overrides changed replay state: %+v, %v", control, err)
	}
	override := `{"id":"res_replay"}`
	replayed, err := f.c.ReplayDeadLetterBranch(f.ctx, &pb.ReplayDLQRequest{Xid: xid, BranchId: pre.BranchId, OverrideCompensateArgsJson: override})
	if err != nil || !replayed.ReplayedSuccessfully || replayed.ErrorMessage != "" {
		t.Fatalf("corrected manual replay failed: %+v, %v", replayed, err)
	}
	if _, err = os.Stat(resource); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("manual replay did not remove actual resource: %v", err)
	}
	control, err = f.c.Store.GetBranch(xid, saga.IdempotencyKey)
	if err != nil || control.Status != taxonomy.StatusRollbacked || control.ReplayGeneration != 1 || control.CompensateArgsOverrideJSON != override {
		t.Fatalf("manual replay outcome not durable: %+v, %v", control, err)
	}
	g, err = f.c.TC.Get(f.ctx, xid)
	if err != nil || g.Status != tc.StatusRollbacked || g.Decision != "rollback" {
		t.Fatalf("manual replay changed global decision: %+v, %v", g, err)
	}
	newID := rm.CallbackCommandID(xid, pre.BranchId, "compensate:operator-replay:1")
	mu.Lock()
	gotCommands := append([]string(nil), commands...)
	mu.Unlock()
	if !reflect.DeepEqual(gotCommands, []string{oldID, newID}) || oldID == newID {
		t.Fatalf("manual replay reused the failed callback identity: %v", gotCommands)
	}
	var unchangedReceipt, newReceipt map[string]any
	if err = f.c.Store.GetJSON(rm.BucketCallbackOutcomes, oldID, &unchangedReceipt); err != nil || !reflect.DeepEqual(oldReceipt, unchangedReceipt) {
		t.Fatalf("manual replay rewrote the old failed receipt: %+v, %v", unchangedReceipt, err)
	}
	if err = f.c.Store.GetJSON(rm.BucketCallbackOutcomes, newID, &newReceipt); err != nil || newReceipt["state"] != "completed" {
		t.Fatalf("manual replay has no fresh successful receipt: %+v, %v", newReceipt, err)
	}
	var audit struct {
		XID        string `json:"xid"`
		BranchID   int64  `json:"branch_id"`
		Generation uint64 `json:"generation"`
		Digest     string `json:"override_sha256"`
		Timestamp  int64  `json:"at_unix_ms"`
	}
	if err = f.c.Store.GetJSON("agent_replay_audit", fmt.Sprintf("%s:%d:1", xid, pre.BranchId), &audit); err != nil || audit.XID != xid || audit.BranchID != pre.BranchId || audit.Generation != 1 || audit.Digest != fmt.Sprintf("%x", sha256.Sum256([]byte(override))) || audit.Timestamp <= 0 {
		t.Fatalf("manual replay audit missing or does not bind the override: %+v, %v", audit, err)
	}
	dlq, err := f.c.Store.ListDLQ()
	if err != nil || len(dlq) != 0 {
		t.Fatalf("completed replay retained exhausted branch: %+v, %v", dlq, err)
	}
}
