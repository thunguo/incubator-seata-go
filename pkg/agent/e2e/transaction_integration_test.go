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

package e2e_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	"seata.apache.org/seata-go/v2/pkg/agent/grpcserver"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/util/log"
)

type environment struct {
	ctx    context.Context
	dir    string
	s      *store.Store
	c      *coordinator.Coordinator
	db     *sql.DB
	client pb.AgentTransactionServiceClient
}

func newEnvironment(t *testing.T) *environment {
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
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: 20 * time.Millisecond, CallbackTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	sqlExecutor := sqlproxy.NewATExecutor(s, e)
	t.Cleanup(func() { _ = sqlExecutor.Close() })
	dsn := filepath.Join(dir, "business.sqlite")
	if err = sqlExecutor.RegisterDataSource("business", "sqlite3", dsn); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err = db.Exec("CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO accounts VALUES(1,1000)"); err != nil {
		t.Fatal(err)
	}
	router, err := rm.NewRouterRM(s, e, rm.NewCallbackDispatcher(3*time.Second), sqlExecutor, filepath.Join(dir, "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	policies, err := policy.NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := coordinator.New(s, e, router, policies, coordinator.Options{LeaseSweepInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	// A short independent socket path also works on macOS's sockaddr_un limit.
	socketDir, err := os.MkdirTemp("", "sa-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	listener, err := grpcserver.ListenUnix(filepath.Join(socketDir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	server := grpc.NewServer()
	pb.RegisterAgentTransactionServiceServer(server, grpcserver.New(c))
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); <-done })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	connection, err := grpc.DialContext(ctx, "passthrough:///agent-e2e", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", listener.Addr().String())
	}), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return &environment{ctx: ctx, dir: dir, s: s, c: c, db: db, client: pb.NewAgentTransactionServiceClient(connection)}
}

func (e *environment) begin(t *testing.T, session string) string {
	t.Helper()
	r, err := e.client.BeginTransaction(e.ctx, &pb.BeginTransactionRequest{SessionId: session, ContextMessageIndex: 11, TransactionName: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	return r.Xid
}

func tool(xid, session, key string, step int32, level pb.SideEffectLevel) *pb.ToolPreExecuteRequest {
	return &pb.ToolPreExecuteRequest{Xid: xid, SessionId: session, IdempotencyKey: key, ToolName: key, StepIndex: step, Level: level, ForwardArgsJson: `{}`}
}

func (e *environment) pre(t *testing.T, r *pb.ToolPreExecuteRequest, decision pb.PreExecuteDecision) *pb.ToolPreExecuteResponse {
	t.Helper()
	out, err := e.client.InterceptToolPreExecute(e.ctx, r)
	if err != nil || out.Decision != decision {
		t.Fatalf("pre %s: %+v, %v", r.ToolName, out, err)
	}
	return out
}

func (e *environment) post(t *testing.T, r *pb.ToolPreExecuteRequest, branchID int64, result string) {
	t.Helper()
	out, err := e.client.ReportToolPostExecute(e.ctx, &pb.ToolPostExecuteRequest{Xid: r.Xid, BranchId: branchID, IdempotencyKey: r.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: result})
	if err != nil || !out.Recorded || out.TriggerImmediateRollback {
		t.Fatalf("post %s: %+v, %v", r.ToolName, out, err)
	}
}

func (e *environment) sql(t *testing.T, xid, session string, step int32, statement string) {
	t.Helper()
	r, err := e.client.ExecuteTransactionalSQL(e.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: session, StepIndex: step, DsnName: "business", SqlStatement: statement})
	if err != nil || r.RowsAffected != 1 {
		t.Fatalf("SQL branch: %+v, %v", r, err)
	}
}

func (e *environment) balance(t *testing.T) int {
	t.Helper()
	var value int
	if err := e.db.QueryRowContext(e.ctx, "SELECT balance FROM accounts WHERE id=1").Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func write(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(value)
}

type callbackWorker struct {
	mu    sync.Mutex
	err   error
	acks  int
	calls []string
}

func (e *environment) worker(t *testing.T, session string, execute func(*pb.SidecarCallbackCommand) (string, error)) *callbackWorker {
	t.Helper()
	ctx, cancel := context.WithCancel(e.ctx)
	stream, err := e.client.EstablishCallbackStream(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err = stream.Send(&pb.WorkerCallbackResponse{WorkerSessionId: session}); err != nil {
		cancel()
		t.Fatal(err)
	}
	hello, err := stream.Recv()
	if err != nil || hello.CommandId != "" || hello.SessionId != session {
		cancel()
		t.Fatalf("callback registration: %+v, %v", hello, err)
	}
	w := &callbackWorker{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			command, recvErr := stream.Recv()
			if recvErr != nil {
				if ctx.Err() == nil {
					w.mu.Lock()
					w.err = recvErr
					w.mu.Unlock()
				}
				return
			}
			if command.CommandType == pb.SidecarCallbackCommand_COMMAND_TYPE_UNSPECIFIED {
				w.mu.Lock()
				w.acks++
				w.mu.Unlock()
				continue
			}
			result, executeErr := execute(command)
			w.mu.Lock()
			w.calls = append(w.calls, command.TargetFunctionName)
			if executeErr != nil {
				w.err = executeErr
			}
			w.mu.Unlock()
			response := &pb.WorkerCallbackResponse{WorkerSessionId: session, CommandId: command.CommandId, Xid: command.Xid, BranchId: command.BranchId, Success: executeErr == nil, ResultJson: result}
			if executeErr != nil {
				response.ErrorMessage = executeErr.Error()
				response.ResultJson = `{}`
			}
			if sendErr := stream.Send(response); sendErr != nil {
				w.mu.Lock()
				w.err = sendErr
				w.mu.Unlock()
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("callback stream did not shut down")
		}
	})
	return w
}

func (w *callbackWorker) assert(t *testing.T, expected []string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		w.mu.Lock()
		calls, err, acks := append([]string(nil), w.calls...), w.err, w.acks
		w.mu.Unlock()
		if err != nil {
			t.Fatalf("physical worker failed: %v", err)
		}
		if reflect.DeepEqual(calls, expected) && acks >= len(expected) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("callback calls=%v ACKs=%d, expected=%v", calls, acks, expected)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestFourLevelLIFORollbackOverUDSRestoresResourcesAndRewindXML(t *testing.T) {
	e := newEnvironment(t)
	xid := e.begin(t, "agent")
	workspace := filepath.Join(e.dir, "workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.CommandContext(e.ctx, "git", "init", "--quiet", workspace).CombinedOutput(); err != nil {
		t.Fatalf("real Git repository: %s, %v", output, err)
	}
	head := read(t, filepath.Join(workspace, ".git", "HEAD"))
	code, untracked, added := filepath.Join(workspace, "code.txt"), filepath.Join(workspace, "original.txt"), filepath.Join(workspace, "new.txt")
	write(t, code, "original\n")
	write(t, untracked, "original untracked\n")
	resource := filepath.Join(e.dir, "res_101")
	var stagedID atomic.Int64
	var sends atomic.Int32
	worker := e.worker(t, "agent", func(command *pb.SidecarCallbackCommand) (string, error) {
		switch command.CommandType {
		case pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_BEFORE_PROBE:
			_, err := os.Stat(resource)
			if !errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("resource already exists before allocation: %v", err)
			}
			return `{"exists":false}`, nil
		case pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_DEFERRED_CONFIRM:
			sends.Add(1)
			return `{"sent":true}`, nil
		case pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_COMPENSATION:
			var args struct {
				ID    string `json:"id"`
				Prior bool   `json:"prior"`
			}
			if err := json.Unmarshal([]byte(command.ArgsJson), &args); err != nil || args.ID != "res_101" || args.Prior {
				return "", fmt.Errorf("incorrect deterministic compensation: %s", command.ArgsJson)
			}
			if _, err := e.s.GetStaged(xid, stagedID.Load()); !errors.Is(err, store.ErrNotFound) {
				return "", fmt.Errorf("L3 was not discarded before Saga compensation: %v", err)
			}
			var balance int
			if err := e.db.QueryRowContext(e.ctx, "SELECT balance FROM accounts WHERE id=1").Scan(&balance); err != nil || balance != 750 {
				return "", fmt.Errorf("SQL restored before Saga: %d, %v", balance, err)
			}
			if content, err := os.ReadFile(code); err != nil || string(content) != "changed\n" {
				return "", fmt.Errorf("workspace restored before Saga: %s, %v", content, err)
			}
			return `{"deleted":true}`, os.Remove(resource)
		default:
			return "", fmt.Errorf("unexpected physical command: %+v", command)
		}
	})
	e.sql(t, xid, "agent", 1, "UPDATE accounts SET balance=balance-250 WHERE id=1")
	edit := tool(xid, "agent", "edit_workspace", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
	edit.WorkspaceDir = workspace
	pre := e.pre(t, edit, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	if pre.SnapshotHash == "" {
		t.Fatal("sandbox did not capture its Git tree")
	}
	write(t, code, "changed\n")
	write(t, added, "temporary\n")
	if err := os.Remove(untracked); err != nil {
		t.Fatal(err)
	}
	e.post(t, edit, pre.BranchId, `{"edited":true}`)
	allocate := tool(xid, "agent", "allocate_resource", 3, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	allocate.BeforeProbeToolName = "inspect_resource"
	allocate.CompensateToolName = "delete_resource"
	allocate.CompensateArgCel = map[string]string{"id": "forward_result.id", "prior": "before_image.exists"}
	allocate.ResourceIdExtractorCel = "forward_result.id"
	pre = e.pre(t, allocate, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	write(t, resource, "allocated")
	e.post(t, allocate, pre.BranchId, `{"id":"res_101"}`)
	send := tool(xid, "agent", "send_notification", 4, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
	send.ForwardArgsJson = `{"body":"confidential deployment notification"}`
	pre = e.pre(t, send, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
	stagedID.Store(pre.BranchId)
	stage, err := e.s.GetStaged(xid, pre.BranchId)
	if err != nil || bytes.Contains(stage.Ciphertext, []byte("confidential deployment notification")) || !strings.Contains(pre.MockOrCachedResultJson, "STAGED") || sends.Load() != 0 {
		t.Fatalf("L3 did not remain encrypted and staged: %+v, %v", pre, err)
	}
	danger := tool(xid, "agent", "exec_shell", 5, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	danger.ForwardArgsJson = `{"command":"rm -rf /"}`
	e.pre(t, danger, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY)
	rolled, err := e.client.RollbackTransaction(e.ctx, &pb.RollbackTransactionRequest{Xid: xid})
	if err != nil || !rolled.RolledBack || rolled.RewindMemory == nil {
		t.Fatalf("physical rollback did not complete: %+v, %v", rolled, err)
	}
	worker.assert(t, []string{"inspect_resource", "delete_resource"})
	if sends.Load() != 0 || e.balance(t) != 1000 || read(t, code) != "original\n" || read(t, untracked) != "original untracked\n" {
		t.Fatal("rollback left a physical effect or lost the original workspace")
	}
	for _, path := range []string{added, resource, filepath.Join(workspace, ".git", "index")} {
		if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected artifact remains: %s: %v", path, err)
		}
	}
	if read(t, filepath.Join(workspace, ".git", "HEAD")) != head {
		t.Fatal("shadow snapshot modified the user's Git repository")
	}
	memory := rolled.RewindMemory
	if memory.RestoreToMessageIndex != 11 || !reflect.DeepEqual(memory.InvalidatedResourceIds, []string{"res_101"}) || memory.FailedToolName != "exec_shell" {
		t.Fatalf("incomplete rewind memory: %+v", memory)
	}
	var indices []int32
	for _, entry := range memory.RevertedTools {
		indices = append(indices, entry.StepIndex)
	}
	if !reflect.DeepEqual(indices, []int32{4, 3, 2, 1}) {
		t.Fatalf("rollback order: %v", indices)
	}
	var document struct {
		XMLName xml.Name
		Index   int32    `xml:"restored_checkpoint_index,attr"`
		IDs     []string `xml:"execution_continuity_constraints>invalidated_resource_ids>id"`
	}
	if err = xml.Unmarshal([]byte(memory.FormattedXmlPrompt), &document); err != nil || document.XMLName.Local != "seata_transaction_rewind" || document.Index != 11 || !reflect.DeepEqual(document.IDs, []string{"res_101"}) {
		t.Fatalf("rewind XML does not preserve the physical outcome: %+v, %v", document, err)
	}
	records, err := e.s.ListBranches(xid)
	if err != nil || len(records) != 4 {
		t.Fatalf("durable branch count: %d, %v", len(records), err)
	}
	for _, record := range records {
		if record.Status != taxonomy.StatusRollbacked || record.ReversionSummary == "" {
			t.Fatalf("branch rollback was not durable: %+v", record)
		}
	}
}

func TestEmptyRollbackAndDelayedPreExecuteHaveNoPhysicalEffect(t *testing.T) {
	e := newEnvironment(t)
	xid := e.begin(t, "delayed-agent")
	r, err := e.client.RollbackTransaction(e.ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "cancelled before first tool"})
	if err != nil || !r.RolledBack || r.RewindMemory == nil || len(r.RewindMemory.RevertedTools) != 0 || r.RewindMemory.RestoreToMessageIndex != 11 {
		t.Fatalf("empty rollback: %+v, %v", r, err)
	}
	late := tool(xid, "delayed-agent", "allocate_late", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	late.CompensateToolName = "delete_resource"
	pre := e.pre(t, late, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED)
	if pre.BranchId != 0 {
		t.Fatalf("late request received physical execution authority: %+v", pre)
	}
	if _, err = e.s.GetBranch(xid, late.IdempotencyKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("late request reserved a new branch after rollback: %v", err)
	}
	g, err := e.c.TC.Get(e.ctx, xid)
	if err != nil || g.Decision != "rollback" || g.Status != tc.StatusRollbacked || len(g.BranchIDs) != 0 {
		t.Fatalf("empty rollback decision was changed by delayed delivery: %+v, %v", g, err)
	}
}

func TestTOCTOUCommitRollsBackSQLWorkspaceAndQueuedNotification(t *testing.T) {
	e := newEnvironment(t)
	xid := e.begin(t, "scanner")
	workspace := filepath.Join(e.dir, "config")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(workspace, "service.conf")
	write(t, artifact, "verified=true\n")
	var sends atomic.Int32
	w := e.worker(t, "scanner", func(command *pb.SidecarCallbackCommand) (string, error) {
		sends.Add(1)
		return `{"sent":true}`, nil
	})
	e.sql(t, xid, "scanner", 1, "UPDATE accounts SET balance=500 WHERE id=1")
	scan := tool(xid, "scanner", "scan_config", 2, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
	pre := e.pre(t, scan, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	e.post(t, scan, pre.BranchId, `{"passed":true}`)
	claim, err := e.client.RegisterSecurityClaim(e.ctx, &pb.RegisterClaimRequest{Xid: xid, SessionId: "scanner", BranchId: pre.BranchId, ClaimId: "scan_passed", BoundFilePaths: []string{artifact}})
	if err != nil || !claim.Registered || claim.CapturedArtifactHashes[artifact] == "" {
		t.Fatalf("claim did not bind the real artifact: %+v, %v", claim, err)
	}
	edit := tool(xid, "scanner", "edit_config", 3, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
	edit.WorkspaceDir = workspace
	pre = e.pre(t, edit, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	write(t, artifact, "verified=false\n")
	e.post(t, edit, pre.BranchId, `{"changed":true}`)
	e.pre(t, tool(xid, "scanner", "send_notification", 4, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC), pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
	commit, err := e.client.CommitTransaction(e.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || !commit.AutoRolledBack || commit.Committed || commit.RewindMemory == nil {
		t.Fatalf("TOCTOU did not cause dual-state rollback: %+v, %v", commit, err)
	}
	if sends.Load() != 0 || e.balance(t) != 1000 || read(t, artifact) != "verified=true\n" {
		t.Fatal("TOCTOU rollback leaked notification or left SQL/workspace changes")
	}
	w.assert(t, nil)
	if !reflect.DeepEqual(commit.RewindMemory.InvalidatedSecurityClaims, []string{"scan_passed"}) || !strings.Contains(commit.RewindMemory.AbortReason, "scan_passed") {
		t.Fatalf("rewind omitted the revoked credential: %+v", commit.RewindMemory)
	}
	claims, err := e.s.ListClaims("scanner")
	if err != nil || len(claims) != 1 || !claims[0].Invalidated {
		t.Fatalf("restoring file bytes revived an invalid claim: %+v, %v", claims, err)
	}
}

func TestConcurrentWorkspaceTransactionsSerializeThroughSemanticLock(t *testing.T) {
	e := newEnvironment(t)
	workspace := filepath.Join(e.dir, "shared")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(workspace, "shared.conf")
	write(t, artifact, "original")
	requests := []*pb.ToolPreExecuteRequest{
		tool(e.begin(t, "one"), "one", "edit", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW),
		tool(e.begin(t, "two"), "two", "edit", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW),
	}
	type result struct {
		request  *pb.ToolPreExecuteRequest
		response *pb.ToolPreExecuteResponse
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for _, request := range requests {
		request.WorkspaceDir = workspace
		go func(request *pb.ToolPreExecuteRequest) {
			<-start
			response, err := e.client.InterceptToolPreExecute(e.ctx, request)
			results <- result{request, response, err}
		}(request)
	}
	close(start)
	var winner, loser *pb.ToolPreExecuteRequest
	var branchID int64
	for i := 0; i < 2; i++ {
		select {
		case completed := <-results:
			if completed.err != nil {
				t.Fatal(completed.err)
			}
			switch completed.response.Decision {
			case pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED:
				if winner != nil {
					t.Fatal("both concurrent clients received workspace execution authority")
				}
				winner, branchID = completed.request, completed.response.BranchId
			case pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_LOCK_CONFLICT:
				loser = completed.request
			default:
				t.Fatalf("unexpected concurrent decision: %+v", completed.response)
			}
		case <-e.ctx.Done():
			t.Fatal(e.ctx.Err())
		}
	}
	if winner == nil || loser == nil {
		t.Fatalf("expected one isolated winner and one rejected transaction: winner=%+v loser=%+v", winner, loser)
	}
	write(t, artifact, winner.SessionId)
	e.post(t, winner, branchID, `{"edited":true}`)
	denied, err := e.c.TC.Get(e.ctx, loser.Xid)
	if err != nil || denied.Status != tc.StatusRollbacked || denied.Decision != "rollback" {
		t.Fatalf("lock loser retained an executable transaction: %+v, %v", denied, err)
	}
	rolled, err := e.client.RollbackTransaction(e.ctx, &pb.RollbackTransactionRequest{Xid: winner.Xid, AbortReason: "restore winning edit"})
	if err != nil || !rolled.RolledBack || read(t, artifact) != "original" {
		t.Fatalf("winner did not restore its isolated snapshot: %+v, %v", rolled, err)
	}
	third := tool(e.begin(t, "three"), "three", "edit", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW)
	third.WorkspaceDir = workspace
	pre := e.pre(t, third, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED)
	e.post(t, third, pre.BranchId, `{"unchanged":true}`)
	committed, err := e.client.CommitTransaction(e.ctx, &pb.CommitTransactionRequest{Xid: third.Xid})
	if err != nil || !committed.Committed || read(t, artifact) != "original" {
		t.Fatalf("restored workspace lock was not reusable: %+v, %v", committed, err)
	}
}
