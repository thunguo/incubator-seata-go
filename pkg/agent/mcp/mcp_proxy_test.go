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

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

// This is a real MCP subprocess fixture, launched through exec.Command. It is
// deliberately confined to the test binary and emits only JSON-RPC on stdout.
func TestMCPHelperProcess(t *testing.T) {
	if os.Getenv("SEATA_MCP_HELPER") != "1" {
		return
	}
	var mu sync.Mutex
	var work sync.WaitGroup
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), MaxMessageBytes)
	for scanner.Scan() {
		var request rpcMessage
		if json.Unmarshal(scanner.Bytes(), &request) != nil {
			os.Exit(3)
		}
		if !hasID(request.ID) {
			continue
		}
		work.Add(1)
		go func(request rpcMessage) {
			defer work.Done()
			var result any
			switch request.Method {
			case "initialize":
				var params map[string]any
				_ = json.Unmarshal(request.Params, &params)
				result = map[string]any{"protocolVersion": params["protocolVersion"], "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "helper", "version": "1"}}
			case "tools/list":
				var tools []map[string]any
				for _, name := range []string{"create", "delete", "read", "send", "fail", "uncertain", "slow", "fast", "unclassified"} {
					tools = append(tools, map[string]any{"name": name, "inputSchema": map[string]string{"type": "object"}})
				}
				if catalog := os.Getenv("SEATA_MCP_TOOL_CATALOG"); catalog != "" {
					data, err := os.ReadFile(catalog)
					if err != nil || json.Unmarshal(data, &tools) != nil {
						os.Exit(5)
					}
				}
				result = map[string]any{"tools": tools}
			case "tools/call":
				var params struct {
					Name string         `json:"name"`
					Args map[string]any `json:"arguments"`
					Meta map[string]any `json:"_meta"`
				}
				_ = json.Unmarshal(request.Params, &params)
				if path := os.Getenv("SEATA_MCP_EVENTS"); path != "" {
					data, _ := json.Marshal(params)
					mu.Lock()
					file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
					if err != nil {
						os.Exit(4)
					}
					_, _ = file.Write(append(data, '\n'))
					_ = file.Close()
					mu.Unlock()
				}
				if params.Name == "uncertain" {
					os.Exit(2)
				}
				if params.Name == "slow" {
					time.Sleep(50 * time.Millisecond)
				}
				result = map[string]any{"content": []map[string]string{{"type": "text", "text": params.Name}, {"type": "image", "data": "AA==", "mimeType": "image/png"}}, "structuredContent": map[string]any{"id": params.Args["id"], "tool": params.Name}, "_meta": map[string]string{"provider": "helper"}}
				if root := os.Getenv("SEATA_MCP_PROVIDER_ROOT"); root != "" {
					object := result.(map[string]any)
					var actionErr error
					switch params.Name {
					case "create_vm":
						id := "vm-" + fmt.Sprint(params.Args["name"])
						actionErr = os.MkdirAll(filepath.Join(root, "resources"), 0700)
						if actionErr == nil {
							actionErr = os.WriteFile(filepath.Join(root, "resources", id), []byte("running"), 0600)
						}
						object["structuredContent"] = map[string]any{"id": id, "region": params.Args["region"]}
					case "delete_vm":
						actionErr = os.Remove(filepath.Join(root, "resources", fmt.Sprint(params.Args["id"])))
					case "write_file":
						actionErr = os.WriteFile(fmt.Sprint(params.Args["path"]), []byte(fmt.Sprint(params.Args["content"])), 0644)
					case "read_file":
						var content []byte
						content, actionErr = os.ReadFile(fmt.Sprint(params.Args["path"]))
						object["structuredContent"] = map[string]any{"content": string(content)}
					case "send_email":
						var file *os.File
						file, actionErr = os.OpenFile(filepath.Join(root, "notifications"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
						if actionErr == nil {
							_, actionErr = file.WriteString(fmt.Sprint(params.Args["body"]) + "\n")
							_ = file.Close()
						}
					}
					if actionErr != nil {
						object["isError"] = true
						object["content"] = []map[string]string{{"type": "text", "text": actionErr.Error()}}
					}
				}
				if params.Name == "fail" {
					result.(map[string]any)["isError"] = true
				}
			default:
				result = map[string]any{}
			}
			encoded, _ := json.Marshal(result)
			response, _ := json.Marshal(rpcMessage{JSONRPC: "2.0", ID: request.ID, Result: encoded})
			mu.Lock()
			_, _ = os.Stdout.Write(append(response, '\n'))
			mu.Unlock()
		}(request)
	}
	work.Wait()
	os.Exit(0)
}

type mcpFixture struct {
	g      *Gateway
	c      *coordinator.Coordinator
	s      *store.Store
	engine *tc.Engine
	sql    *sqlproxy.ATExecutor
	events string
	config UpstreamConfig
}

func newMCPFixture(t *testing.T, extra map[string]ToolConfig) *mcpFixture {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "state.db"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: 5 * time.Millisecond, CallbackTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	d := rm.NewCallbackDispatcher(time.Second)
	sqlExecutor := sqlproxy.NewATExecutor(s, e)
	r, err := rm.NewRouterRM(s, e, d, sqlExecutor, filepath.Join(dir, "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := coordinator.New(s, e, r, p, coordinator.Options{LeaseSweepInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	config := UpstreamConfig{ID: "integration-helper", Transport: "stdio", Command: os.Args[0], Args: []string{"-test.run=^TestMCPHelperProcess$"}, Env: map[string]string{"SEATA_MCP_HELPER": "1", "SEATA_MCP_EVENTS": filepath.Join(dir, "events.ndjson")}, ProtocolVersion: "2025-11-25"}
	u, err := StartStdioClient(context.Background(), config, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	tools := map[string]ToolConfig{"create": {Level: "L2_SAGA_API", CompensateTool: "delete", CompensateArgCEL: map[string]string{"id": "result.structuredContent.id"}, ResourceIDExtractorCEL: "result.structuredContent.id"}, "read": {Level: "L0_READ_ONLY"}, "fail": {Level: "L0_READ_ONLY"}, "send": {Level: "L3_DEFERRED_TCC"}, "uncertain": {Level: "L2_SAGA_API", CompensateTool: "delete", CompensateArgCEL: map[string]string{"id": "args.id"}}}
	for name, cfg := range extra {
		tools[name] = cfg
	}
	g, err := NewGateway(c, d, &Manifest{Version: 1, Upstream: config, Tools: tools}, u)
	if err != nil {
		t.Fatal(err)
	}
	f := &mcpFixture{g: g, c: c, s: s, engine: e, sql: sqlExecutor, events: config.Env["SEATA_MCP_EVENTS"], config: config}
	t.Cleanup(func() { _ = f.g.Close(); _ = f.c.Close(); _ = f.engine.Close(); _ = f.sql.Close(); _ = f.s.Close() })
	return f
}

func mcpRequest(t *testing.T, g *Gateway, token, method string, params any) (rpcMessage, string) {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := json.Marshal(rpcMessage{JSONRPC: "2.0", ID: json.RawMessage(`7`), Method: method, Params: encoded})
	raw, next := g.process(context.Background(), token, request)
	var response rpcMessage
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatalf("invalid MCP response %s: %v", raw, err)
	}
	return response, next
}

func mcpInitialize(t *testing.T, g *Gateway) string {
	t.Helper()
	response, token := mcpRequest(t, g, "", "initialize", map[string]string{"protocolVersion": "2025-11-25"})
	if response.Error != nil || token == "" {
		t.Fatalf("initialize failed: %+v", response)
	}
	return token
}

func mcpCall(t *testing.T, g *Gateway, token, name string, args map[string]any) rpcMessage {
	t.Helper()
	response, _ := mcpRequest(t, g, token, "tools/call", map[string]any{"name": name, "arguments": args})
	return response
}

type mcpEvent struct {
	Name string         `json:"name"`
	Args map[string]any `json:"arguments"`
	Meta map[string]any `json:"_meta"`
}

func mcpEvents(t *testing.T, path string) []mcpEvent {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var events []mcpEvent
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var event mcpEvent
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return events
}

func TestGatewayPreservesCompleteResultsAndCompensatesReusedRequestIDs(t *testing.T) {
	f := newMCPFixture(t, nil)
	token := mcpInitialize(t, f.g)
	listed, _ := mcpRequest(t, f.g, token, "tools/list", map[string]any{})
	if listed.Error != nil || bytes.Contains(listed.Result, []byte("unclassified")) || !bytes.Contains(listed.Result, []byte("seata_begin_tx")) {
		t.Fatalf("classified tool discovery failed: %s %+v", listed.Result, listed.Error)
	}
	if response := mcpCall(t, f.g, token, "create", map[string]any{"id": "outside"}); response.Error == nil {
		t.Fatal("mutation outside transaction was forwarded")
	}
	if response := mcpCall(t, f.g, token, "unclassified", nil); response.Error == nil {
		t.Fatal("unknown tool was forwarded")
	}
	if response := mcpCall(t, f.g, token, "seata_begin_tx", nil); response.Error != nil {
		t.Fatal(response.Error)
	}
	for _, id := range []string{"one", "two"} {
		response := mcpCall(t, f.g, token, "create", map[string]any{"id": id})
		if response.Error != nil || !bytes.Contains(response.Result, []byte(`"type":"image"`)) || !bytes.Contains(response.Result, []byte(`"provider":"helper"`)) || !bytes.Contains(response.Result, []byte(`"structuredContent"`)) {
			t.Fatalf("MCP content lost: %s %+v", response.Result, response.Error)
		}
	}
	c, _ := f.g.client(token, false)
	branches, err := f.s.ListBranches(c.XID)
	if err != nil || len(branches) != 2 || branches[0].StepIndex != 0 || branches[1].StepIndex != 1 || branches[0].IdempotencyKey == branches[1].IdempotencyKey {
		t.Fatalf("reusable JSON-RPC IDs replaced durable tool invocation identities: %+v %v", branches, err)
	}
	if response := mcpCall(t, f.g, token, "seata_rollback_tx", nil); response.Error != nil {
		t.Fatal(response.Error)
	}
	events := mcpEvents(t, f.events)
	if len(events) != 4 || events[2].Name != "delete" || events[2].Args["id"] != "two" || events[3].Args["id"] != "one" || events[2].Meta["seata/command_id"] == "" {
		t.Fatalf("MCP compensation/command correlation failed: %+v", events)
	}
}

func TestGatewayStagesL3WithoutCallingUpstream(t *testing.T) {
	f := newMCPFixture(t, nil)
	token := mcpInitialize(t, f.g)
	for _, finish := range []string{"seata_rollback_tx", "seata_commit_tx"} {
		if response := mcpCall(t, f.g, token, "seata_begin_tx", nil); response.Error != nil {
			t.Fatal(response.Error)
		}
		response := mcpCall(t, f.g, token, "send", map[string]any{"id": "mail"})
		if response.Error != nil || !bytes.Contains(response.Result, []byte("STAGED")) {
			t.Fatalf("L3 was not staged: %+v", response)
		}
		if len(mcpEvents(t, f.events)) != 0 {
			t.Fatal("L3 pre-execution invoked the physical upstream tool")
		}
		if response := mcpCall(t, f.g, token, finish, nil); response.Error != nil {
			t.Fatal(response.Error)
		}
	}
	events := mcpEvents(t, f.events)
	if len(events) != 1 || events[0].Name != "send" || events[0].Meta["seata/command_id"] == "" {
		t.Fatalf("deferred confirm was not exactly once: %+v", events)
	}
}

func TestGatewayReportsMCPIsErrorAndPreservesUnknownForwardOutcome(t *testing.T) {
	for _, name := range []string{"fail", "uncertain"} {
		t.Run(name, func(t *testing.T) {
			f := newMCPFixture(t, nil)
			token := mcpInitialize(t, f.g)
			mcpCall(t, f.g, token, "seata_begin_tx", nil)
			response := mcpCall(t, f.g, token, name, map[string]any{"id": "resource"})
			c, _ := f.g.client(token, false)
			branches, err := f.s.ListBranches(c.XID)
			if err != nil || len(branches) != 1 {
				t.Fatalf("missing forward record: %+v %v", branches, err)
			}
			if name == "fail" {
				if response.Error != nil || !resultIsError(response.Result) || branches[0].Status != taxonomy.StatusRollbacked {
					t.Fatalf("isError was treated as successful execution: %s %+v %+v", response.Result, response.Error, branches[0])
				}
			} else {
				if response.Error == nil || branches[0].Status != taxonomy.StatusTrying || !branches[0].ForwardAllowed || !c.Pending {
					t.Fatalf("unknown effect was falsely reported failed/restored: %+v %+v", response, branches[0])
				}
				if retried := mcpCall(t, f.g, token, name, map[string]any{"id": "resource"}); retried.Error == nil || len(mcpEvents(t, f.events)) != 1 {
					t.Fatal("uncertain mutation was automatically retried")
				}
			}
		})
	}
}

func TestGatewayL1UsesActualATDatabaseAndNeverUpstreamSQL(t *testing.T) {
	f := newMCPFixture(t, map[string]ToolConfig{"insert": {Level: "L1_SQL_AT", SQL: &SQLConfig{DSNName: "business", StatementCEL: `"INSERT INTO records(id, value) VALUES (?, ?)"`, BindArgsCEL: []string{"args.id", "args.value"}}}})
	databasePath := filepath.Join(t.TempDir(), "business.db")
	db, err := sql.Open("sqlite3", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE records(id INTEGER PRIMARY KEY, value TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := f.sql.RegisterDataSource("business", "sqlite3", databasePath); err != nil {
		t.Fatal(err)
	}
	token := mcpInitialize(t, f.g)
	mcpCall(t, f.g, token, "seata_begin_tx", nil)
	if response := mcpCall(t, f.g, token, "insert", map[string]any{"id": 1, "value": "inside AT"}); response.Error != nil {
		t.Fatal(response.Error)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM records").Scan(&count); err != nil || count != 1 {
		t.Fatalf("declared SQL was not executed: %d %v", count, err)
	}
	if response := mcpCall(t, f.g, token, "seata_rollback_tx", nil); response.Error != nil {
		t.Fatal(response.Error)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM records").Scan(&count); err != nil || count != 0 {
		t.Fatalf("SQL escaped AT rollback: %d %v", count, err)
	}
	if len(mcpEvents(t, f.events)) != 0 {
		t.Fatal("SQL was forwarded to arbitrary upstream execution")
	}
}

func TestStdioTransportCorrelatesConcurrentRequestsAndStdoutIsJSONOnly(t *testing.T) {
	f := newMCPFixture(t, nil)
	var work sync.WaitGroup
	for _, name := range []string{"slow", "fast"} {
		work.Add(1)
		go func(name string) {
			defer work.Done()
			result, err := f.g.upstream.Call(context.Background(), "tools/call", map[string]any{"name": name, "arguments": map[string]any{}})
			if err != nil || !bytes.Contains(result, []byte(fmt.Sprintf(`"text":"%s"`, name))) {
				t.Errorf("response correlation for %s failed: %s %v", name, result, err)
			}
		}(name)
	}
	work.Wait()
	input := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
	var output bytes.Buffer
	if err := f.g.ServeStdio(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("stdout contains logs or missing JSON-RPC replies: %s", output.String())
	}
	for _, line := range lines {
		var message rpcMessage
		if json.Unmarshal(line, &message) != nil || message.JSONRPC != "2.0" {
			t.Fatalf("non-JSON-RPC stdout: %s", line)
		}
	}
}

func TestGatewayRestoresClientOwnershipAndCompensationWorkersAfterDaemonReopen(t *testing.T) {
	f := newMCPFixture(t, nil)
	token := mcpInitialize(t, f.g)
	mcpCall(t, f.g, token, "seata_begin_tx", nil)
	for _, id := range []string{"one", "two"} {
		if response := mcpCall(t, f.g, token, "create", map[string]any{"id": id}); response.Error != nil {
			t.Fatal(response.Error)
		}
	}
	client, _ := f.g.client(token, false)
	xid := client.XID
	oldSession, err := f.s.GetSession(xid)
	if err != nil {
		t.Fatal(err)
	}
	branches, err := f.s.ListBranches(xid)
	if err != nil {
		t.Fatal(err)
	}
	path := f.s.DB().Path()
	manifest := f.g.manifest
	_ = f.g.Close()
	// Persist rollback while the upstream worker is absent. Remaining physical
	// compensation must resume through its original stable worker after reopen.
	_, _ = f.c.RollbackTransaction(context.Background(), &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "daemon restart recovery"})
	_ = f.c.Close()
	_ = f.engine.Close()
	_ = f.sql.Close()
	_ = f.s.Close()
	f.s, err = store.Open(path, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.engine, err = tc.NewEngine(f.s, tc.Options{RecoveryInterval: time.Hour, CallbackTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	f.sql = sqlproxy.NewATExecutor(f.s, f.engine)
	dispatcher := rm.NewCallbackDispatcher(time.Second)
	router, err := rm.NewRouterRM(f.s, f.engine, dispatcher, f.sql, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	guard, err := policy.NewEngine(f.s)
	if err != nil {
		t.Fatal(err)
	}
	f.c, err = coordinator.New(f.s, f.engine, router, guard)
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := StartStdioClient(context.Background(), f.config, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	f.g, err = NewGateway(f.c, dispatcher, manifest, upstream)
	if err != nil {
		t.Fatal(err)
	}
	response, resumed := mcpRequest(t, f.g, "", "initialize", map[string]any{"protocolVersion": "2025-11-25", "_meta": map[string]string{"seataSession": token}})
	if response.Error != nil || resumed != token {
		t.Fatalf("durable downstream ownership did not resume: %+v %q", response, resumed)
	}
	newSession, err := f.s.GetSession(xid)
	if err != nil || newSession.SessionID != oldSession.SessionID || !dispatcher.HasWorker(newSession.SessionID) {
		t.Fatalf("stable callback worker was lost: %+v %v", newSession, err)
	}
	if response := mcpCall(t, f.g, resumed, "seata_rollback_tx", nil); response.Error != nil {
		t.Fatal(response.Error)
	}
	events := mcpEvents(t, f.events)
	if len(events) != 4 || events[2].Name != "delete" || events[2].Args["id"] != "two" || events[3].Args["id"] != "one" {
		t.Fatalf("remaining compensation did not resume after daemon reopen: %+v", events)
	}
	if events[2].Meta["seata/command_id"] != rm.CallbackCommandID(xid, branches[1].BranchID, "compensate") {
		t.Fatalf("callback command identity changed across restart: %+v", events[2])
	}
}

func TestManifestCELAliasesDoNotRewriteQuotedDataOrBoundVariables(t *testing.T) {
	for _, expression := range []string{`args.id`, `result.structuredContent.id`, `"args.id"`, `[1,2].map(args, args + 1)`} {
		normalized, err := sagaExpression(expression)
		if err != nil {
			t.Fatalf("normalize %s: %v", expression, err)
		}
		if expression == `"args.id"` && normalized != `"args.id"` || expression == `args.id` && normalized != `forward_args.id` {
			t.Fatalf("alias normalization altered meaning: %s -> %s", expression, normalized)
		}
	}
}
