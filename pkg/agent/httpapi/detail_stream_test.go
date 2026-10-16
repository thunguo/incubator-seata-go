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

package httpapi

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/agent/telemetry"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

func TestHTTPTransactionDetailUsesRealDiffsClaimsGraphAndSignedAudit(t *testing.T) {
	f := newHTTPFixture(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	database := filepath.Join(root, "business.db")
	executor := sqlproxy.NewATExecutor(f.c.Store, f.c.TC)
	require.NoError(t, executor.RegisterDataSource("local", "sqlite3", database))
	f.c.Router.SQL = executor
	t.Cleanup(func() { _ = executor.Close() })
	raw, err := sql.Open("sqlite3", database)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	_, err = raw.Exec("CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance BIGINT,note TEXT,payload BLOB)")
	require.NoError(t, err)
	_, err = raw.Exec("INSERT INTO accounts VALUES(1,9007199254740993,NULL,X'00ff')")
	require.NoError(t, err)
	workspace := filepath.Join(root, "workspace")
	require.NoError(t, os.Mkdir(workspace, 0700))
	path := filepath.Join(workspace, "notes<svg onload=alert(1)>.txt")
	require.NoError(t, os.WriteFile(path, []byte("reviewed before\n"), 0644))
	secret := "private-deferred-token-do-not-expose-43920"
	begun, err := f.c.BeginTransaction(context.Background(), &pb.BeginTransactionRequest{SessionId: "http-session", TransactionName: "Real audit", Metadata: map[string]string{"private_token": secret}})
	require.NoError(t, err)
	xid := begun.Xid
	read, err := f.c.InterceptToolPreExecute(context.Background(), &pb.ToolPreExecuteRequest{Xid: xid, SessionId: "http-session", StepIndex: 0, ToolName: "read_issue", IdempotencyKey: "read", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY, ForwardArgsJson: `{}`})
	require.NoError(t, err)
	_, err = f.c.ReportToolPostExecute(context.Background(), &pb.ToolPostExecuteRequest{Xid: xid, BranchId: read.BranchId, IdempotencyKey: "read", ExecutionSucceeded: true, ForwardResultJson: `{"body":"external release request"}`, OutputTaintTags: []string{"TAINT_UNTRUSTED_EXT"}})
	require.NoError(t, err)
	args, _ := json.Marshal(map[string]string{"path": path})
	cow, err := f.c.InterceptToolPreExecute(context.Background(), &pb.ToolPreExecuteRequest{Xid: xid, SessionId: "http-session", StepIndex: 1, ToolName: "write_release", IdempotencyKey: "cow", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW, ForwardArgsJson: string(args), WorkspaceDir: workspace, LockKey: "agent_lock:release"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("after <script>literal text</script>\n"), 0644))
	_, err = f.c.ReportToolPostExecute(context.Background(), &pb.ToolPostExecuteRequest{Xid: xid, BranchId: cow.BranchId, IdempotencyKey: "cow", ExecutionSucceeded: true, ForwardResultJson: `{"written":true}`})
	require.NoError(t, err)
	sqlResult, err := f.c.ExecuteTransactionalSQL(context.Background(), &pb.TransactionalSQLRequest{Xid: xid, SessionId: "http-session", StepIndex: 2, DsnName: "local", SqlStatement: "UPDATE accounts SET balance=balance-1 WHERE id=1"})
	require.NoError(t, err)
	_, err = f.c.RegisterSecurityClaim(context.Background(), &pb.RegisterClaimRequest{Xid: xid, SessionId: "http-session", BranchId: cow.BranchId, ClaimId: "reviewed-release", ClaimType: "validation", BoundFilePaths: []string{path}})
	require.NoError(t, err)
	stageArgs, _ := json.Marshal(map[string]string{"token": secret})
	stageMock, _ := json.Marshal(map[string]string{"literal_private_template": secret})
	staged, err := f.c.InterceptToolPreExecute(context.Background(), &pb.ToolPreExecuteRequest{Xid: xid, SessionId: "http-session", StepIndex: 3, ToolName: "send_release", IdempotencyKey: "deferred", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: string(stageArgs), CustomMockReceiptJson: string(stageMock), RequireHumanApproval: true})
	require.NoError(t, err)
	commit, err := f.c.CommitTransaction(context.Background(), &pb.CommitTransactionRequest{Xid: xid})
	require.NoError(t, err)
	require.True(t, commit.AwaitingHumanApproval)
	response := f.request(http.MethodGet, "/api/v1/transactions/"+url.PathEscape(xid), "", nil)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	for _, privateField := range []string{secret, `"ciphertext"`, `"nonce"`, `"metadata"`, `"dsn_name"`, `"resource_id":"agent-sql:`} {
		require.NotContains(t, response.Body.String(), privateField)
	}
	require.NotContains(t, response.Body.String(), "<script>")
	var detail TransactionDetail
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &detail))
	require.Equal(t, xid, detail.Xid)
	require.NotNil(t, detail.Global)
	require.NotNil(t, detail.Session)
	require.Equal(t, "AWAITING_APPROVAL", detail.Status)
	require.Len(t, detail.Branches, 4)
	require.NotEmpty(t, detail.Locks)
	require.Len(t, detail.Claims, 1)
	require.NotNil(t, detail.CausalGraph)
	// Only completed tool POSTs add causal nodes: the SQL RPC records its typed
	// row images separately, and the deferred action has not executed yet.
	require.Len(t, detail.CausalGraph.Nodes, 2)
	nodes := map[int64]string{}
	for _, node := range detail.CausalGraph.Nodes {
		nodes[node.BranchID] = node.ToolName
	}
	require.Equal(t, map[int64]string{read.BranchId: "read_issue", cow.BranchId: "write_release"}, nodes)
	require.Contains(t, detail.Taints, "TAINT_UNTRUSTED_EXT")
	for _, record := range detail.Branches {
		switch record.BranchID {
		case cow.BranchId:
			require.Contains(t, string(record.WorkspaceDiff), "unified_diff")
			require.Contains(t, string(record.WorkspaceDiff), "reviewed before")
			require.Contains(t, string(record.WorkspaceDiff), "literal text")
		case sqlResult.BranchId:
			var diff sqlproxy.RowDiffSummary
			require.NoError(t, json.Unmarshal(record.SQLDiff, &diff))
			require.Equal(t, "accounts", diff.Table)
			require.Equal(t, "UPDATE", diff.Operation)
			require.NotNil(t, record.BeforeImage)
			require.NotNil(t, record.AfterImage)
			require.Equal(t, "9007199254740993", record.BeforeImage.Rows[0][1].Text)
			require.Equal(t, "9007199254740992", record.AfterImage.Rows[0][1].Text)
		case staged.BranchId:
			require.NotNil(t, record.Request)
			require.Empty(t, record.Request.ForwardArgsJson)
			require.Empty(t, record.Request.CustomMockReceiptJson)
		}
	}
	require.Len(t, detail.Approvals, 1)
	require.True(t, detail.Approvals[0].Pending)
	approval := f.request(http.MethodPost, "/api/v1/approvals/resolve", fmt.Sprintf(`{"xid":%q,"branch_id":%d,"approved":true,"approver":"reviewer"}`, xid, staged.BranchId), map[string]string{"Origin": "http://127.0.0.1:18092"})
	require.Equal(t, http.StatusOK, approval.Code, approval.Body.String())
	after := f.request(http.MethodGet, "/api/v1/transactions/"+url.PathEscape(xid), "", nil)
	require.NoError(t, json.Unmarshal(after.Body.Bytes(), &detail))
	require.Equal(t, "COMMITTED", detail.Status)
	require.True(t, detail.Approvals[0].Approved)
	require.Len(t, detail.Approvals[0].ApprovalMAC, 64)
	require.Len(t, detail.Approvals[0].ApprovalStateDigest, 64)
	require.Equal(t, int32(1), f.calls.Load())
	require.NotContains(t, after.Body.String(), secret)
}

func TestHTTPDetailRedactsNativeResourceDSNsAndProtectsOrigins(t *testing.T) {
	f := newHTTPFixture(t)
	xid := f.begin(t)
	resource := "mysql://user:private-db-password@127.0.0.1:3306/production"
	_, err := f.c.TC.Register(context.Background(), &tc.BranchSession{XID: xid, BranchType: branch.BranchTypeAT, ResourceID: resource, LockKey: "accounts:1"})
	require.NoError(t, err)
	response := f.request(http.MethodGet, "/api/v1/transactions/"+url.PathEscape(xid), "", nil)
	require.Equal(t, http.StatusOK, response.Code)
	require.NotContains(t, response.Body.String(), "private-db-password")
	require.NotContains(t, response.Body.String(), "mysql://")
	require.Contains(t, response.Body.String(), "resource-sha256")
	for _, path := range []string{"/api/v1/events/stream", "/api/v1/transactions/" + url.PathEscape(xid)} {
		crossOrigin := f.request(http.MethodGet, path, "", map[string]string{"Origin": "https://attacker.example"})
		require.Equal(t, http.StatusForbidden, crossOrigin.Code)
		wrongMethod := f.request(http.MethodPost, path, `{}`, nil)
		require.Equal(t, http.StatusMethodNotAllowed, wrongMethod.Code)
	}
	require.Equal(t, http.StatusNotFound, f.request(http.MethodGet, "/api/v1/transactions/missing", "", nil).Code)
}

type streamFrame struct {
	ID, Event, Data string
	Heartbeat       bool
}

func readStreamFrame(t *testing.T, reader *bufio.Reader) streamFrame {
	t.Helper()
	for {
		var frame streamFrame
		for {
			line, err := reader.ReadString('\n')
			require.NoError(t, err)
			line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
			if line == "" {
				break
			}
			switch {
			case strings.HasPrefix(line, "id: "):
				frame.ID = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				frame.Event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				frame.Data = strings.TrimPrefix(line, "data: ")
			case strings.HasPrefix(line, ": heartbeat"):
				frame.Heartbeat = true
			}
		}
		if frame.Event != "" || frame.Heartbeat {
			return frame
		}
	}
}

func awaitStreamSnapshot(t *testing.T, reader *bufio.Reader, matches func(*EventSnapshot) bool) streamFrame {
	t.Helper()
	for {
		frame := readStreamFrame(t, reader)
		if frame.Event == "" {
			continue
		}
		var snapshot EventSnapshot
		require.NoError(t, json.Unmarshal([]byte(frame.Data), &snapshot))
		require.Equal(t, frame.ID, snapshot.Cursor)
		if matches(&snapshot) {
			return frame
		}
	}
}

func TestHTTPRealSSEFlushesChangesHeartbeatsAndReconnectSnapshots(t *testing.T) {
	f := newHTTPFixture(t)
	lifetime, stop := context.WithCancel(context.Background())
	defer stop()
	handler := NewWithContext(lifetime, f.c, telemetry.New(f.c)).(*server)
	handler.eventPollInterval = 10 * time.Millisecond
	handler.eventHeartbeatInterval = 15 * time.Millisecond
	// Shorten ordinary HTTP deadlines while using the actual streaming route;
	// a stream must continue beyond that deadline and keep sending heartbeats.
	handler.operationTimeout = 10 * time.Millisecond
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/api/v1/events/stream", nil)
	require.NoError(t, err)
	request.Header.Set("Origin", httpServer.URL)
	response, err := httpServer.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Contains(t, response.Header.Get("Content-Type"), "text/event-stream")
	reader := bufio.NewReader(response.Body)
	initial := awaitStreamSnapshot(t, reader, func(snapshot *EventSnapshot) bool { return len(snapshot.Transactions) == 0 })
	require.Equal(t, "snapshot", initial.Event)
	for heartbeats := 0; heartbeats < 3; {
		if readStreamFrame(t, reader).Heartbeat {
			heartbeats++
		}
	}
	xid := f.begin(t)
	begun := awaitStreamSnapshot(t, reader, func(snapshot *EventSnapshot) bool {
		return len(snapshot.Transactions) == 1 && snapshot.Transactions[0].Xid == xid
	})
	require.Equal(t, "state_changed", begun.Event)
	require.NotEqual(t, initial.ID, begun.ID)
	f.stage(t, xid, "send_release", `{"token":"private-sse-token-never-publish"}`)
	committed, err := f.c.CommitTransaction(context.Background(), &pb.CommitTransactionRequest{Xid: xid})
	require.NoError(t, err)
	require.True(t, committed.AwaitingHumanApproval)
	pending := awaitStreamSnapshot(t, reader, func(snapshot *EventSnapshot) bool { return snapshot.PendingApprovals == 1 })
	require.NotContains(t, pending.Data, "private-sse-token")
	rolledBack, err := f.c.RollbackTransaction(context.Background(), &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "cancel pending send"})
	require.NoError(t, err)
	require.True(t, rolledBack.RolledBack)
	terminal := awaitStreamSnapshot(t, reader, func(snapshot *EventSnapshot) bool {
		return len(snapshot.Transactions) == 1 && snapshot.Transactions[0].Status == "ROLLBACKED"
	})
	require.NoError(t, response.Body.Close())
	reconnect, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/api/v1/events/stream", nil)
	require.NoError(t, err)
	reconnect.Header.Set("Last-Event-ID", terminal.ID)
	replayed, err := httpServer.Client().Do(reconnect)
	require.NoError(t, err)
	defer replayed.Body.Close()
	latest := awaitStreamSnapshot(t, bufio.NewReader(replayed.Body), func(snapshot *EventSnapshot) bool {
		return len(snapshot.Transactions) == 1 && snapshot.Transactions[0].Status == "ROLLBACKED"
	})
	require.Equal(t, "snapshot", latest.Event, "reconnect returns current state rather than inventing an event history")
	require.Equal(t, terminal.ID, latest.ID)
}

func TestHTTPEventStreamsReleaseOnClientDisconnectAndDaemonShutdown(t *testing.T) {
	f := newHTTPFixture(t)
	lifetime, stop := context.WithCancel(context.Background())
	defer stop()
	handler := NewWithContext(lifetime, f.c, nil)
	var active atomic.Int32
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active.Add(1)
		defer active.Add(-1)
		handler.ServeHTTP(w, r)
	}))
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	connect := func() *http.Response {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/api/v1/events/stream", nil)
		require.NoError(t, err)
		response, err := httpServer.Client().Do(request)
		require.NoError(t, err)
		readStreamFrame(t, bufio.NewReader(response.Body))
		return response
	}
	first := connect()
	require.NoError(t, first.Body.Close())
	require.Eventually(t, func() bool { return active.Load() == 0 }, time.Second, 5*time.Millisecond)
	second := connect()
	stop()
	_, err := io.ReadAll(second.Body)
	require.NoError(t, err)
	require.NoError(t, second.Body.Close())
	require.Eventually(t, func() bool { return active.Load() == 0 }, time.Second, 5*time.Millisecond)
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), time.Second)
	defer shutdownCancel()
	require.NoError(t, httpServer.Config.Shutdown(shutdownCtx))
}
