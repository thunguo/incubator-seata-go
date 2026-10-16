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

package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/agent/telemetry"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	"seata.apache.org/seata-go/v2/pkg/util/log"
)

type httpFixture struct {
	c               *coordinator.Coordinator
	handler         http.Handler
	calls           atomic.Int32
	callbackSuccess atomic.Bool
}

func newHTTPFixture(t *testing.T) *httpFixture {
	t.Helper()
	log.Init()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	s, err := store.Open(filepath.Join(dir, "state.db"), make([]byte, 32))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	engine, err := tc.NewEngine(s, tc.Options{Address: "http-test-" + uuid.NewString(), RecoveryInterval: time.Hour, MaxRetries: 1})
	require.NoError(t, err)
	t.Cleanup(func() { _ = engine.Close() })
	dispatcher := rm.NewCallbackDispatcher(time.Second)
	router, err := rm.NewRouterRM(s, engine, dispatcher, nil, filepath.Join(dir, "shadow"))
	require.NoError(t, err)
	guard, err := policy.NewEngine(s)
	require.NoError(t, err)
	c, err := coordinator.New(s, engine, router, guard, coordinator.Options{DefaultTimeout: time.Minute, LeaseSweepInterval: time.Hour})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	fixture := &httpFixture{c: c, handler: New(c, nil)}
	fixture.callbackSuccess.Store(true)
	cleanup, err := dispatcher.RegisterLocalExecutor("http-session", func(_ context.Context, command *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		fixture.calls.Add(1)
		return &pb.WorkerCallbackResponse{CommandId: command.CommandId, Xid: command.Xid, BranchId: command.BranchId, Success: fixture.callbackSuccess.Load(), ResultJson: `{"done":true}`, ErrorMessage: "simulated upstream failure"}, nil
	})
	require.NoError(t, err)
	t.Cleanup(cleanup)
	return fixture
}

func (f *httpFixture) begin(t *testing.T) string {
	t.Helper()
	response, err := f.c.BeginTransaction(context.Background(), &pb.BeginTransactionRequest{SessionId: "http-session", TransactionName: "HTTP test"})
	require.NoError(t, err)
	return response.Xid
}

func (f *httpFixture) stage(t *testing.T, xid, tool, args string) int64 {
	t.Helper()
	response, err := f.c.InterceptToolPreExecute(context.Background(), &pb.ToolPreExecuteRequest{Xid: xid, SessionId: "http-session", StepIndex: 1, ToolName: tool, Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, IdempotencyKey: "deferred", ForwardArgsJson: args, RequireHumanApproval: true})
	require.NoError(t, err)
	require.Equal(t, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK, response.Decision)
	return response.BranchId
}

func (f *httpFixture) request(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "http://127.0.0.1:18092"+path, strings.NewReader(body))
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	f.handler.ServeHTTP(recorder, request)
	return recorder
}

func TestHTTPApprovalFlowPreviewAndImmutableAudit(t *testing.T) {
	f := newHTTPFixture(t)
	xid := f.begin(t)
	secret := `</script><script>alert("unsafe")</script>`
	args, _ := json.Marshal(map[string]string{"message": secret})
	branchID := f.stage(t, xid, `<img src=x onerror="alert(1)">`, string(args))
	before := f.request(http.MethodGet, "/api/v1/approvals/pending", "", nil)
	require.JSONEq(t, `{"approvals":[]}`, before.Body.String(), "staged alone is not awaiting approval")
	committed, err := f.c.CommitTransaction(context.Background(), &pb.CommitTransactionRequest{Xid: xid})
	require.NoError(t, err)
	require.True(t, committed.AwaitingHumanApproval)
	preview := f.request(http.MethodGet, "/api/v1/approvals/pending", "", nil)
	require.Equal(t, http.StatusOK, preview.Code)
	require.NotContains(t, preview.Body.String(), "<script>")
	require.NotContains(t, preview.Body.String(), "ciphertext")
	var pending struct {
		Approvals []pendingApproval `json:"approvals"`
	}
	require.NoError(t, json.Unmarshal(preview.Body.Bytes(), &pending))
	require.Len(t, pending.Approvals, 1)
	var decoded map[string]string
	require.NoError(t, json.Unmarshal(pending.Approvals[0].ForwardArgs, &decoded))
	require.Equal(t, secret, decoded["message"])
	history := f.request(http.MethodGet, "/api/v1/transactions?status=AWAITING_APPROVAL", "", nil)
	require.NotContains(t, history.Body.String(), "unsafe")
	require.Contains(t, history.Body.String(), "L3_DEFERRED_TCC")
	body := fmt.Sprintf(`{"xid":%q,"branch_id":%d,"approved":true,"approver":"operator","comment":"Reviewed exact preview"}`, xid, branchID)
	approved := f.request(http.MethodPost, "/api/v1/approvals/resolve", body, map[string]string{"Origin": "http://127.0.0.1:18092"})
	require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())
	require.Contains(t, approved.Body.String(), "COMMITTED")
	require.Equal(t, int32(1), f.calls.Load())
	duplicate := f.request(http.MethodPost, "/api/v1/approvals/resolve", strings.Replace(body, "operator", "another operator", 1), nil)
	require.Equal(t, http.StatusConflict, duplicate.Code)
	require.Equal(t, int32(1), f.calls.Load())
	audit, err := f.c.Router.Deferred.GetApprovalAudit(xid, branchID)
	require.NoError(t, err)
	require.Equal(t, "operator", audit.Approver)
	require.Equal(t, "Reviewed exact preview", audit.Comment)
	require.True(t, audit.Approved)
	after := f.request(http.MethodGet, "/api/v1/approvals/pending", "", nil)
	require.JSONEq(t, `{"approvals":[]}`, after.Body.String())
}

func TestHTTPRejectRollsBackWithoutPhysicalExecution(t *testing.T) {
	f := newHTTPFixture(t)
	xid := f.begin(t)
	branch := f.stage(t, xid, "send_email", `{"to":"external@example.com"}`)
	_, err := f.c.CommitTransaction(context.Background(), &pb.CommitTransactionRequest{Xid: xid})
	require.NoError(t, err)
	response := f.request(http.MethodPost, "/api/v1/approvals/resolve", fmt.Sprintf(`{"xid":%q,"branch_id":%d,"approved":false,"approver":"reviewer","comment":"Wrong recipient"}`, xid, branch), nil)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Contains(t, response.Body.String(), "ROLLBACKED")
	require.Zero(t, f.calls.Load())
	audit, err := f.c.Router.Deferred.GetApprovalAudit(xid, branch)
	require.NoError(t, err)
	require.False(t, audit.Approved)
	require.Equal(t, "Wrong recipient", audit.Comment)
}

func TestHTTPHostOriginAndStrictBodyProtection(t *testing.T) {
	f := newHTTPFixture(t)
	for _, test := range []struct {
		name, body string
		headers    map[string]string
		code       int
	}{
		{"cross origin", `{}`, map[string]string{"Origin": "https://attacker.example"}, http.StatusForbidden},
		{"opaque origin", `{}`, map[string]string{"Origin": "null"}, http.StatusForbidden},
		{"different port", `{}`, map[string]string{"Origin": "http://127.0.0.1:12345"}, http.StatusForbidden},
		{"no origin cross site", `{}`, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"form content", `{}`, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, http.StatusUnsupportedMediaType},
		{"unknown field", `{"unknown":true}`, nil, http.StatusBadRequest},
		{"missing approved", `{"xid":"x","branch_id":1,"approver":"a"}`, nil, http.StatusBadRequest},
		{"duplicate field", `{"approved":true,"approved":false}`, nil, http.StatusBadRequest},
		{"trailing JSON", `{} {}`, nil, http.StatusBadRequest},
		{"too large", `{"comment":"` + strings.Repeat("a", maxJSONBody) + `"}`, nil, http.StatusRequestEntityTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := f.request(http.MethodPost, "/api/v1/approvals/resolve", test.body, test.headers)
			require.Equal(t, test.code, response.Code, response.Body.String())
			require.Contains(t, response.Header().Get("Content-Type"), "application/json")
		})
	}
	request := httptest.NewRequest(http.MethodGet, "http://attacker.example/api/v1/health", nil)
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, request)
	require.Equal(t, http.StatusForbidden, response.Code)
	for _, host := range []string{"localhost:18092", "127.0.0.2:18092", "[::1]:18092"} {
		require.True(t, loopbackHost(host))
	}
	for _, host := range []string{"attacker.example", "localhost.attacker.example", "127.0.0.1.attacker.example", "0.0.0.0:18092"} {
		require.False(t, loopbackHost(host))
	}
}

func TestHTTPDashboardAndErrorPaths(t *testing.T) {
	f := newHTTPFixture(t)
	health := f.request(http.MethodGet, "/api/v1/health", "", nil)
	require.Equal(t, http.StatusOK, health.Code)
	require.Contains(t, health.Body.String(), `"tc_mode":"standalone"`)
	ui := f.request(http.MethodGet, "/", "", nil)
	require.Equal(t, http.StatusOK, ui.Code)
	require.Contains(t, ui.Header().Get("Content-Security-Policy"), "script-src 'nonce-")
	require.NotContains(t, ui.Body.String(), "__CSP_NONCE__")
	require.NotContains(t, ui.Body.String(), "innerHTML")
	require.Contains(t, ui.Body.String(), "textContent")
	require.Equal(t, "no-store", ui.Header().Get("Cache-Control"))
	for _, test := range []struct {
		method, path, body string
		code               int
	}{
		{http.MethodGet, "/missing", "", http.StatusNotFound},
		{http.MethodPost, "/api/v1/health", `{}`, http.StatusMethodNotAllowed},
		{http.MethodGet, "/metrics", "", http.StatusServiceUnavailable},
		{http.MethodPost, "/api/v1/dlq/replay", `{"xid":"missing","branch_id":1}`, http.StatusNotFound},
		{http.MethodPost, "/api/v1/dlq/replay", `{"xid":"missing","branch_id":1,"override_compensate_args_json":"[]"}`, http.StatusBadRequest},
	} {
		response := f.request(test.method, test.path, test.body, nil)
		require.Equal(t, test.code, response.Code, response.Body.String())
	}
	empty := f.request(http.MethodGet, "/api/v1/dlq", "", nil)
	require.JSONEq(t, `{"branches":[]}`, empty.Body.String())
}

func TestHTTPDLQReplayUsesCoordinatorAndRetainsAudit(t *testing.T) {
	f := newHTTPFixture(t)
	f.callbackSuccess.Store(false)
	xid := f.begin(t)
	pre, err := f.c.InterceptToolPreExecute(context.Background(), &pb.ToolPreExecuteRequest{Xid: xid, SessionId: "http-session", StepIndex: 1, ToolName: "create_resource", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API, IdempotencyKey: "saga", ForwardArgsJson: `{}`, CompensateToolName: "delete_resource", CompensateArgCel: map[string]string{"id": "forward_result.id"}})
	require.NoError(t, err)
	_, err = f.c.ReportToolPostExecute(context.Background(), &pb.ToolPostExecuteRequest{Xid: xid, BranchId: pre.BranchId, IdempotencyKey: "saga", ExecutionSucceeded: true, ForwardResultJson: `{"id":"original"}`})
	require.NoError(t, err)
	_, _ = f.c.RollbackTransaction(context.Background(), &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "test recovery"})
	dlq := f.request(http.MethodGet, "/api/v1/dlq", "", nil)
	require.Equal(t, http.StatusOK, dlq.Code)
	require.Contains(t, dlq.Body.String(), "simulated upstream failure")
	f.callbackSuccess.Store(true)
	replay := f.request(http.MethodPost, "/api/v1/dlq/replay", fmt.Sprintf(`{"xid":%q,"branch_id":%d,"override_compensate_args_json":"{\"id\":\"corrected\"}"}`, xid, pre.BranchId), nil)
	require.Equal(t, http.StatusOK, replay.Code, replay.Body.String())
	require.Contains(t, replay.Body.String(), `"replayed_successfully":true`)
	record, err := f.c.Store.GetBranchByID(xid, pre.BranchId)
	require.NoError(t, err)
	require.Equal(t, taxonomy.StatusRollbacked, record.Status)
	require.Equal(t, uint64(1), record.ReplayGeneration)
	require.JSONEq(t, `{"id":"corrected"}`, record.CompensateArgsOverrideJSON)
	global, err := f.c.TC.Get(context.Background(), xid)
	require.NoError(t, err)
	require.Equal(t, "rollback", global.Decision)
}

func TestHTTPMetricsAndNativeBranchDetails(t *testing.T) {
	f := newHTTPFixture(t)
	xid := f.begin(t)
	_, err := f.c.TC.Register(context.Background(), &tc.BranchSession{XID: xid, BranchType: branch.BranchTypeTCC, ResourceID: "native-resource"})
	require.NoError(t, err)
	f.handler = New(f.c, telemetry.New(f.c))
	history := f.request(http.MethodGet, "/api/v1/transactions", "", nil)
	require.Equal(t, http.StatusOK, history.Code)
	require.Contains(t, history.Body.String(), "NATIVE_TCC")
	require.Contains(t, history.Body.String(), "native-resource")
	metrics := f.request(http.MethodGet, "/metrics", "", nil)
	require.Equal(t, http.StatusOK, metrics.Code)
	require.Contains(t, metrics.Body.String(), "seata_agent_transactions")
	require.Contains(t, metrics.Body.String(), `seata_agent_rpc_requests_total{operation="ListTransactions",outcome="ok"} 1`)
	require.NotContains(t, metrics.Body.String(), xid)
}
