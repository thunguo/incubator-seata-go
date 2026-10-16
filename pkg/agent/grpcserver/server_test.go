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

package grpcserver_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	"seata.apache.org/seata-go/v2/pkg/agent/grpcserver"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/agent/telemetry"
	"seata.apache.org/seata-go/v2/pkg/util/log"
)

type grpcFixture struct {
	ctx    context.Context
	c      *coordinator.Coordinator
	client pb.AgentTransactionServiceClient
	dir    string
	db     *sql.DB
}

func newGRPCFixture(t *testing.T, network string, callbackTimeout time.Duration) *grpcFixture {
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
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: time.Hour, CallbackTimeout: callbackTimeout, MaxRetries: 1})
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
	if _, err = db.Exec("CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO accounts VALUES(1,1000)"); err != nil {
		t.Fatal(err)
	}
	r, err := rm.NewRouterRM(s, e, rm.NewCallbackDispatcher(callbackTimeout), a, filepath.Join(dir, "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := coordinator.New(s, e, r, p, coordinator.Options{LeaseSweepInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	var listener net.Listener
	if network == "unix" {
		// Keep below the platform sockaddr_un length limit regardless of test name.
		socketDir, mkErr := os.MkdirTemp("", "sa-")
		if mkErr != nil {
			t.Fatal(mkErr)
		}
		t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
		listener, err = grpcserver.ListenUnix(filepath.Join(socketDir, "s"))
	} else {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	server := grpc.NewServer()
	pb.RegisterAgentTransactionServiceServer(server, grpcserver.New(c, telemetry.New(c)))
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); <-serveDone })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	conn, err := grpc.DialContext(ctx, "passthrough:///agent-test", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &grpcFixture{ctx: ctx, c: c, client: pb.NewAgentTransactionServiceClient(conn), dir: dir, db: db}
}

func (f *grpcFixture) begin(t *testing.T, session string) string {
	t.Helper()
	r, err := f.client.BeginTransaction(f.ctx, &pb.BeginTransactionRequest{SessionId: session, ContextMessageIndex: 3})
	if err != nil {
		t.Fatal(err)
	}
	return r.Xid
}

func request(xid, session, key string, level pb.SideEffectLevel) *pb.ToolPreExecuteRequest {
	return &pb.ToolPreExecuteRequest{Xid: xid, SessionId: session, IdempotencyKey: key, ToolName: key, Level: level, ForwardArgsJson: `{}`}
}

func (f *grpcFixture) pre(t *testing.T, r *pb.ToolPreExecuteRequest) *pb.ToolPreExecuteResponse {
	t.Helper()
	pre, err := f.client.InterceptToolPreExecute(f.ctx, r)
	if err != nil || pre.Decision != pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED && pre.Decision != pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK {
		t.Fatalf("tool pre-execution: %+v, %v", pre, err)
	}
	return pre
}

func (f *grpcFixture) callbackStream(t *testing.T, session string) (pb.AgentTransactionService_EstablishCallbackStreamClient, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(f.ctx)
	stream, err := f.client.EstablishCallbackStream(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err = stream.Send(&pb.WorkerCallbackResponse{WorkerSessionId: session}); err != nil {
		cancel()
		t.Fatal(err)
	}
	ack, err := stream.Recv()
	if err != nil || ack.CommandId != "" || ack.SessionId != session {
		cancel()
		t.Fatalf("worker registration ACK: %+v, %v", ack, err)
	}
	return stream, cancel
}

func TestAllUnaryRPCsAndRepeatedCallbackACKOverTCPAndUnix(t *testing.T) {
	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			f := newGRPCFixture(t, network, 2*time.Second)
			stream, cancel := f.callbackStream(t, "worker")
			var mu sync.Mutex
			var callbacks []string
			issued := map[string]*pb.SidecarCallbackCommand{}
			receiptACKs := map[string]int{}
			workerDone := make(chan struct{})
			workerErrors := make(chan error, 1)
			go func() {
				defer close(workerDone)
				for {
					cmd, err := stream.Recv()
					if err != nil {
						return
					}
					if cmd.CommandType == pb.SidecarCallbackCommand_COMMAND_TYPE_UNSPECIFIED && cmd.TargetFunctionName == "" {
						mu.Lock()
						original := issued[cmd.CommandId]
						if original != nil && cmd.SessionId == original.SessionId && cmd.Xid == original.Xid && cmd.BranchId == original.BranchId && cmd.ArgsJson == "" {
							receiptACKs[cmd.CommandId]++
						}
						mu.Unlock()
						if original == nil || cmd.SessionId != original.SessionId || cmd.Xid != original.Xid || cmd.BranchId != original.BranchId || cmd.ArgsJson != "" {
							workerErrors <- fmt.Errorf("uncorrelated durable receipt ACK: %+v", cmd)
							return
						}
						continue
					}
					mu.Lock()
					callbacks = append(callbacks, cmd.TargetFunctionName)
					issued[cmd.CommandId] = cmd
					mu.Unlock()
					response := &pb.WorkerCallbackResponse{WorkerSessionId: "worker", CommandId: cmd.CommandId, Xid: cmd.Xid, BranchId: cmd.BranchId, Success: true, ResultJson: `{}`}
					switch cmd.TargetFunctionName {
					case "send_first", "send_second":
						err = os.WriteFile(filepath.Join(f.dir, cmd.TargetFunctionName), []byte("sent once"), 0600)
					case "delete_resource":
						var args map[string]string
						err = json.Unmarshal([]byte(cmd.ArgsJson), &args)
						if err == nil && args["id"] != "res_rpc" {
							response.Success = false
							response.ErrorMessage = "incorrect resource ID"
						} else if err == nil {
							err = os.Remove(filepath.Join(f.dir, "res_rpc"))
						}
					default:
						err = fmt.Errorf("unexpected callback target %q", cmd.TargetFunctionName)
					}
					if err == nil {
						err = stream.Send(response)
					}
					// An outbox can replay a durable receipt before its original
					// waiter has been removed. The next callback must still arrive.
					if err == nil {
						err = stream.Send(response)
					}
					if err != nil {
						workerErrors <- err
						return
					}
				}
			}()
			t.Cleanup(func() { cancel(); <-workerDone })
			xid := f.begin(t, "worker")
			read := request(xid, "worker", "scan_config", pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY)
			pre := f.pre(t, read)
			if _, err := f.client.InterceptToolPreExecute(f.ctx, read); status.Code(err) != codes.Aborted {
				t.Fatalf("executing duplicate status: %v", err)
			}
			wrongOwner := proto.Clone(read).(*pb.ToolPreExecuteRequest)
			wrongOwner.SessionId = "intruder"
			if _, err := f.client.InterceptToolPreExecute(f.ctx, wrongOwner); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("ownership status: %v", err)
			}
			if post, err := f.client.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: xid, BranchId: pre.BranchId, IdempotencyKey: read.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: `{"safe":true}`}); err != nil || !post.Recorded {
				t.Fatalf("post execution: %+v, %v", post, err)
			}
			artifact := filepath.Join(f.dir, "verified.conf")
			if err := os.WriteFile(artifact, []byte("verified"), 0600); err != nil {
				t.Fatal(err)
			}
			if claim, err := f.client.RegisterSecurityClaim(f.ctx, &pb.RegisterClaimRequest{Xid: xid, SessionId: "worker", BranchId: pre.BranchId, ClaimId: "scan_passed", BoundFilePaths: []string{artifact}}); err != nil || !claim.Registered || claim.CapturedArtifactHashes[artifact] == "" {
				t.Fatalf("register security claim: %+v, %v", claim, err)
			}
			if sqlResult, err := f.client.ExecuteTransactionalSQL(f.ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: "worker", StepIndex: 1, DsnName: "business", SqlStatement: "UPDATE accounts SET balance=900 WHERE id=1"}); err != nil || sqlResult.RowsAffected != 1 {
				t.Fatalf("transactional SQL: %+v, %v", sqlResult, err)
			}
			if renewed, err := f.client.RenewTransactionLease(f.ctx, &pb.RenewLeaseRequest{Xid: xid, ExtendMs: 60000}); err != nil || !renewed.Renewed {
				t.Fatalf("renew lease: %+v, %v", renewed, err)
			}
			first := request(xid, "worker", "send_first", pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
			f.pre(t, first)
			second := request(xid, "worker", "send_second", pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
			second.RequireHumanApproval = true
			approval := f.pre(t, second)
			if listed, err := f.client.ListTransactions(f.ctx, &pb.ListTransactionsRequest{StatusFilter: "ACTIVE"}); err != nil || len(listed.Transactions) != 1 || listed.Transactions[0].BranchCount != 4 {
				t.Fatalf("list transactions: %+v, %v", listed, err)
			}
			if commit, err := f.client.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid}); err != nil || !commit.AwaitingHumanApproval || len(commit.PendingApprovalBranchIds) != 1 {
				t.Fatalf("commit approval: %+v, %v", commit, err)
			}
			if resolved, err := f.client.ResolveStagedApproval(f.ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: approval.BranchId, Approved: true, Approver: "operator"}); err != nil || !resolved.Resolved || resolved.CurrentTxStatus != "COMMITTED" {
				t.Fatalf("resolve approval: %+v, %v", resolved, err)
			}
			for _, name := range []string{"send_first", "send_second"} {
				if data, err := os.ReadFile(filepath.Join(f.dir, name)); err != nil || string(data) != "sent once" {
					t.Fatalf("physical callback %s: %s, %v", name, data, err)
				}
			}
			var balance int
			if err := f.db.QueryRow("SELECT balance FROM accounts WHERE id=1").Scan(&balance); err != nil || balance != 900 {
				t.Fatalf("committed business write: %d, %v", balance, err)
			}
			rollbackXID := f.begin(t, "worker")
			saga := request(rollbackXID, "worker", "allocate", pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
			saga.CompensateToolName = "delete_resource"
			saga.CompensateArgCel = map[string]string{"id": "'wrong_id'"}
			pre = f.pre(t, saga)
			if err := os.WriteFile(filepath.Join(f.dir, "res_rpc"), []byte("allocated"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := f.client.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: rollbackXID, BranchId: pre.BranchId, IdempotencyKey: saga.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: `{"id":"res_rpc"}`}); err != nil {
				t.Fatal(err)
			}
			if rolled, err := f.client.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: rollbackXID, AbortReason: "cancel allocation"}); err != nil || rolled.RolledBack {
				t.Fatalf("failed compensation pending: %+v, %v", rolled, err)
			}
			if replayed, err := f.client.ReplayDeadLetterBranch(f.ctx, &pb.ReplayDLQRequest{Xid: rollbackXID, BranchId: pre.BranchId, OverrideCompensateArgsJson: `{"id":"res_rpc"}`}); err != nil || !replayed.ReplayedSuccessfully {
				t.Fatalf("DLQ replay over transport: %+v, %v", replayed, err)
			}
			if _, err := os.Stat(filepath.Join(f.dir, "res_rpc")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("replay did not compensate physical resource: %v", err)
			}
			mu.Lock()
			gotCallbacks := append([]string(nil), callbacks...)
			mu.Unlock()
			if !reflect.DeepEqual(gotCallbacks, []string{"send_first", "send_second", "delete_resource", "delete_resource"}) {
				t.Fatalf("duplicate ACK interrupted or duplicated callbacks: %v", gotCallbacks)
			}
			deadline := time.Now().Add(2 * time.Second)
			for {
				mu.Lock()
				allAcknowledged := len(issued) == 4
				for id := range issued {
					allAcknowledged = allAcknowledged && receiptACKs[id] == 2
				}
				mu.Unlock()
				if allAcknowledged {
					break
				}
				if time.Now().After(deadline) {
					mu.Lock()
					counts := fmt.Sprint(receiptACKs)
					mu.Unlock()
					t.Fatalf("server did not acknowledge every durable receipt replay: %s", counts)
				}
				time.Sleep(5 * time.Millisecond)
			}
			if _, err := f.client.BeginTransaction(f.ctx, &pb.BeginTransactionRequest{}); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("invalid argument status: %v", err)
			}
			if _, err := f.client.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: "missing"}); status.Code(err) != codes.NotFound {
				t.Fatalf("missing transaction status: %v", err)
			}
			if _, err := f.client.RenewTransactionLease(f.ctx, &pb.RenewLeaseRequest{Xid: rollbackXID, ExtendMs: 100}); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("terminal state status: %v", err)
			}
			cancelled, cancelCall := context.WithCancel(f.ctx)
			cancelCall()
			if _, err := f.client.ListTransactions(cancelled, &pb.ListTransactionsRequest{}); status.Code(err) != codes.Canceled {
				t.Fatalf("cancelled operation status: %v", err)
			}
			if err := f.c.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := f.client.ListTransactions(f.ctx, &pb.ListTransactionsRequest{}); status.Code(err) != codes.Unavailable {
				t.Fatalf("closed coordinator status: %v", err)
			}
			select {
			case err := <-workerErrors:
				t.Fatal(err)
			default:
			}
		})
	}
}

func TestCallbackLateReceiptImportAndForgedReceiptRejection(t *testing.T) {
	f := newGRPCFixture(t, "tcp", 150*time.Millisecond)
	stream, cancel := f.callbackStream(t, "worker")
	defer cancel()
	xid := f.begin(t, "worker")
	f.pre(t, request(xid, "worker", "send", pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC))
	type commitResult struct {
		response *pb.CommitTransactionResponse
		err      error
	}
	commits := make(chan commitResult, 1)
	go func() {
		r, err := f.client.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
		commits <- commitResult{r, err}
	}()
	cmd, err := stream.Recv()
	if err != nil || cmd.CommandType != pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_DEFERRED_CONFIRM {
		t.Fatalf("receive physical command: %+v, %v", cmd, err)
	}
	result := <-commits
	if result.err != nil || result.response.Committed || result.response.AutoRolledBack {
		t.Fatalf("unacknowledged command was misreported: %+v, %v", result.response, result.err)
	}
	ack := &pb.WorkerCallbackResponse{WorkerSessionId: "worker", CommandId: cmd.CommandId, Xid: cmd.Xid, BranchId: cmd.BranchId, Success: true, ResultJson: `{"sent":true}`}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for f.c.Router.Callbacks.HasWorker("worker") {
		if time.Now().After(deadline) {
			t.Fatal("cancelled callback worker retained its session registration")
		}
		time.Sleep(5 * time.Millisecond)
	}
	reconnectCtx, reconnectCancel := context.WithCancel(f.ctx)
	defer reconnectCancel()
	stream, err = f.client.EstablishCallbackStream(reconnectCtx)
	if err != nil {
		t.Fatal(err)
	}
	// The first reconnect message may itself be a durable SDK outbox receipt.
	// The old callback waiter has already timed out and no longer exists.
	if err = stream.Send(ack); err != nil {
		t.Fatal(err)
	}
	registrationACK, err := stream.Recv()
	if err != nil || registrationACK.CommandId != "" || registrationACK.SessionId != "worker" {
		t.Fatalf("receipt-bearing reconnect registration ACK: %+v, %v", registrationACK, err)
	}
	assertReceiptACK := func() {
		t.Helper()
		receiptACK, recvErr := stream.Recv()
		if recvErr != nil || receiptACK.CommandId != ack.CommandId || receiptACK.SessionId != ack.WorkerSessionId || receiptACK.Xid != ack.Xid || receiptACK.BranchId != ack.BranchId || receiptACK.CommandType != pb.SidecarCallbackCommand_COMMAND_TYPE_UNSPECIFIED || receiptACK.TargetFunctionName != "" || receiptACK.ArgsJson != "" {
			t.Fatalf("durable receipt ACK: %+v, %v", receiptACK, recvErr)
		}
		var receipt struct {
			State string `json:"state"`
		}
		if readErr := f.c.Store.GetJSON(rm.BucketCallbackOutcomes, cmd.CommandId, &receipt); readErr != nil || receipt.State != "completed" {
			t.Fatalf("server acknowledged a receipt before durable persistence: %+v, %v", receipt, readErr)
		}
	}
	assertReceiptACK()
	if committed, err := f.client.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid}); err != nil || !committed.Committed {
		t.Fatalf("durable late receipt did not resolve commit: %+v, %v", committed, err)
	}
	if err = stream.Send(ack); err != nil {
		t.Fatal(err)
	}
	assertReceiptACK()
	forged := proto.Clone(ack).(*pb.WorkerCallbackResponse)
	forged.ResultJson = `{"sent":false,"forged":true}`
	if err = stream.Send(forged); err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("changed durable acknowledgement was accepted: %v", err)
	}
	var receipt struct {
		Ciphertext []byte `json:"ciphertext"`
		Nonce      []byte `json:"nonce"`
	}
	if err = f.c.Store.GetJSON(rm.BucketCallbackOutcomes, cmd.CommandId, &receipt); err != nil {
		t.Fatal(err)
	}
	plaintext, err := f.c.Store.DecryptPayload(receipt.Ciphertext, receipt.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	var saved pb.WorkerCallbackResponse
	if err = proto.Unmarshal(plaintext, &saved); err != nil || !proto.Equal(&saved, ack) {
		t.Fatalf("forged acknowledgement overwrote durable receipt: %v", err)
	}
}

func TestListenUnixProtectsFilesSymlinksAndLiveSocketsAndReclaimsStaleSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "sa-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "file")
	if err = os.WriteFile(file, []byte("must survive"), 0600); err != nil {
		t.Fatal(err)
	}
	if listener, err := grpcserver.ListenUnix(file); err == nil {
		_ = listener.Close()
		t.Fatal("regular file was replaced by a socket")
	}
	symlink := filepath.Join(dir, "link")
	if err = os.Symlink(file, symlink); err != nil {
		t.Fatal(err)
	}
	if listener, err := grpcserver.ListenUnix(symlink); err == nil {
		_ = listener.Close()
		t.Fatal("symlink was replaced by a socket")
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "must survive" {
		t.Fatalf("protected file changed: %s, %v", data, err)
	}
	path := filepath.Join(dir, "socket")
	listener, err := grpcserver.ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("socket permission: %v, %v", info, err)
	}
	if duplicate, err := grpcserver.ListenUnix(path); err == nil {
		_ = duplicate.Close()
		t.Fatal("active listener was reclaimed")
	}
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	stale, err := os.Lstat(path)
	if err != nil || stale.Mode()&os.ModeSocket == 0 {
		t.Fatalf("stale socket fixture: %v, %v", stale, err)
	}
	replacement, err := grpcserver.ListenUnix(path)
	if err != nil {
		t.Fatalf("same-user stale socket was not reclaimed: %v", err)
	}
	defer replacement.Close()
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatalf("replacement socket does not accept connections: %v", err)
	}
	_ = connection.Close()
}
