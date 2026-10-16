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

package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/httpapi"
	"seata.apache.org/seata-go/v2/pkg/agent/mcp"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	"seata.apache.org/seata-go/v2/pkg/util/log"
)

type phase12CLIEnvironment struct {
	c      *coordinator.Coordinator
	db     *sql.DB
	dir    string
	server *httptest.Server
}

func newPhase12CLIEnvironment(t *testing.T) *phase12CLIEnvironment {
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
	e, err := tc.NewEngine(s, tc.Options{Address: "cli-inspect", RecoveryInterval: time.Hour, LockWaitTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	a := sqlproxy.NewATExecutor(s, e)
	t.Cleanup(func() { _ = a.Close() })
	dsn := filepath.Join(dir, "business.sqlite")
	if err := a.RegisterDataSource("business", "sqlite3", dsn); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER NOT NULL); INSERT INTO accounts VALUES (1,1000)"); err != nil {
		t.Fatal(err)
	}
	d := rm.NewCallbackDispatcher(time.Second)
	router, err := rm.NewRouterRM(s, e, d, a, filepath.Join(dir, "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := coordinator.New(s, e, router, p, coordinator.Options{DefaultTimeout: time.Minute, LeaseSweepInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	server := httptest.NewServer(httpapi.New(c, nil))
	t.Cleanup(server.Close)
	return &phase12CLIEnvironment{c: c, db: db, dir: dir, server: server}
}

func TestPhase12CLIInspectRealTransactionAuditAndTerminalSafety(t *testing.T) {
	f := newPhase12CLIEnvironment(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	const session = "cli-review-session"
	begin, err := f.c.BeginTransaction(ctx, &pb.BeginTransactionRequest{SessionId: session, TransactionName: "release\x1b]0;injected-title\x07\nname"})
	if err != nil {
		t.Fatal(err)
	}
	xid := begin.Xid
	if _, err := f.c.ExecuteTransactionalSQL(ctx, &pb.TransactionalSQLRequest{Xid: xid, SessionId: session, DsnName: "business", StepIndex: 1, SqlStatement: "UPDATE accounts SET balance=750 WHERE id=1"}); err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(f.dir, "workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(workspace, "release\x1b[31m.txt")
	if err := os.WriteFile(file, []byte("before\n"), 0644); err != nil {
		t.Fatal(err)
	}
	pre := func(request *pb.ToolPreExecuteRequest) *pb.ToolPreExecuteResponse {
		t.Helper()
		response, err := f.c.InterceptToolPreExecute(ctx, request)
		if err != nil || response.Decision != pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED && response.Decision != pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK {
			t.Fatalf("prepare actual fixture: %+v, %v", response, err)
		}
		return response
	}
	post := func(request *pb.ToolPreExecuteRequest, branchID int64, result string, tags ...string) {
		t.Helper()
		response, err := f.c.ReportToolPostExecute(ctx, &pb.ToolPostExecuteRequest{Xid: xid, BranchId: branchID, IdempotencyKey: request.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: result, OutputTaintTags: tags})
		if err != nil || !response.Recorded || response.TriggerImmediateRollback {
			t.Fatalf("record actual fixture: %+v, %v", response, err)
		}
	}
	edit := &pb.ToolPreExecuteRequest{Xid: xid, SessionId: session, IdempotencyKey: "edit", StepIndex: 2, ToolName: "edit_release\x1b[31m\u202e", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW, WorkspaceDir: workspace, ForwardArgsJson: `{}`}
	edited := pre(edit)
	if err := os.WriteFile(file, []byte("after\n"), 0755); err != nil {
		t.Fatal(err)
	}
	post(edit, edited.BranchId, `{"edited":true}`, policy.TaintUnverifiedCode)
	read := &pb.ToolPreExecuteRequest{Xid: xid, SessionId: session, IdempotencyKey: "read", StepIndex: 3, ToolName: "read_external_issue", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L0_READ_ONLY, ForwardArgsJson: `{}`}
	readPrepared := pre(read)
	post(read, readPrepared.BranchId, `{"text":"untrusted external issue content"}`, policy.TaintUntrustedExternal)
	var staged []int64
	for index, name := range []string{"send_report", "send_audit"} {
		request := &pb.ToolPreExecuteRequest{Xid: xid, SessionId: session, IdempotencyKey: name, StepIndex: int32(4 + index), ToolName: name, Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"body":"reviewed summary"}`, RequireHumanApproval: true}
		staged = append(staged, pre(request).BranchId)
	}
	if commit, err := f.c.CommitTransaction(ctx, &pb.CommitTransactionRequest{Xid: xid}); err != nil || !commit.AwaitingHumanApproval {
		t.Fatalf("fixture did not await review: %+v, %v", commit, err)
	}
	if approved, err := f.c.ResolveStagedApproval(ctx, &pb.ResolveApprovalRequest{Xid: xid, BranchId: staged[0], Approved: true, Approver: "cli-reviewer"}); err != nil || approved.CurrentTxStatus != "AWAITING_APPROVAL" {
		t.Fatalf("fixture did not retain signed pending review: %+v, %v", approved, err)
	}
	other, err := f.c.BeginTransaction(ctx, &pb.BeginTransactionRequest{SessionId: "other-cli-worker"})
	if err != nil {
		t.Fatal(err)
	}
	waitCtx, stopWait := context.WithCancel(ctx)
	defer stopWait()
	waited := make(chan error, 1)
	go func() {
		_, err := f.c.TC.Register(waitCtx, &tc.BranchSession{XID: other.Xid, ResourceID: "seata-agent", BranchType: branch.BranchTypeAT, LockKey: "agent_lock:workspace:" + workspace})
		waited <- err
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
			t.Fatal("fixture did not establish actual global lock contention")
		}
		time.Sleep(time.Millisecond)
	}
	var out, errOut bytes.Buffer
	if err := run(ctx, []string{"inspect", xid, "--addr", f.server.URL}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, expected := range []string{"Transaction " + xid, "Branches (FIFO commit / LIFO rollback)", "SQL UPDATE on accounts", "BEFORE", "AFTER", "int(1000)", "int(750)", "-before", "+after", "Workspace trees:", "Causal taint DAG", policy.TaintUntrustedExternal, "Held global locks", "agent_lock:workspace", "Wait-for graph", other.Xid, "cli-reviewer", "state digest", "HMAC"} {
		if !strings.Contains(text, expected) {
			t.Fatalf("inspection omitted %q: %s", expected, text)
		}
	}
	if strings.ContainsAny(text, "\x1b\x07\u202e") {
		t.Fatalf("untrusted metadata injected terminal controls: %q", text)
	}
	var balance int
	if err := f.db.QueryRowContext(ctx, "SELECT balance FROM accounts WHERE id=1").Scan(&balance); err != nil || balance != 750 {
		t.Fatalf("read-only inspection changed actual SQL state: %d, %v", balance, err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "after\n" {
		t.Fatalf("read-only inspection changed actual workspace state: %q, %v", data, err)
	}
	stopWait()
	select {
	case err := <-waited:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CLI fixture retained a waiting worker")
	}
	if rolled, err := f.c.RollbackTransaction(ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "inspection complete"}); err != nil || !rolled.RolledBack {
		t.Fatalf("real fixture cleanup failed: %+v, %v", rolled, err)
	}
}

func phase12WriteRuntime(t *testing.T, base, address string) string {
	t.Helper()
	dir := filepath.Join(base, "run")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"pid": os.Getpid(), "http_console_addr": address})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "daemon.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPhase12CLIDiscoversActualRuntimePortAndExplicitAddressWins(t *testing.T) {
	f := newPhase12CLIEnvironment(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := phase12WriteRuntime(t, filepath.Join(home, ".seata-agent"), strings.TrimPrefix(f.server.URL, "http://"))
	for _, explicit := range []bool{false, true} {
		args := []string{"status"}
		if explicit {
			if err := os.WriteFile(path, []byte(`{"pid":1,"http_console_addr":"198.51.100.1:80"}`), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--addr", f.server.URL)
		}
		var out, errOut bytes.Buffer
		if err := run(context.Background(), args, &out, &errOut); err != nil || !strings.Contains(out.String(), "standalone") {
			t.Fatalf("actual runtime discovery/explicit override failed: %s, %v", out.String(), err)
		}
	}
	legacy, err := discoverControlAddressFrom([]string{filepath.Join(t.TempDir(), "absent", "run", "daemon.json")})
	if err != nil || legacy != defaultAddress {
		t.Fatalf("legacy fallback changed: %s, %v", legacy, err)
	}
	fallback := phase12WriteRuntime(t, t.TempDir(), "127.0.0.1:34222")
	address, err := discoverControlAddressFrom([]string{path, fallback})
	if err != nil || address != "http://127.0.0.1:34222" {
		t.Fatalf("private per-user fallback metadata ignored: %s, %v", address, err)
	}
}

func TestPhase12CLIRuntimeMetadataRejectsUnsafeFilesAndAddresses(t *testing.T) {
	for _, scenario := range []string{"public-address", "localhost-name", "zero-port", "oversized", "world-readable", "hardlink", "symlink", "fifo", "directory-symlink"} {
		t.Run(scenario, func(t *testing.T) {
			base := t.TempDir()
			path := phase12WriteRuntime(t, base, "127.0.0.1:43210")
			switch scenario {
			case "public-address", "localhost-name", "zero-port":
				address := map[string]string{"public-address": "192.0.2.1:80", "localhost-name": "localhost:43210", "zero-port": "127.0.0.1:0"}[scenario]
				phase12WriteRuntime(t, base, address)
			case "oversized":
				if err := os.WriteFile(path, bytes.Repeat([]byte(" "), maxRuntimeMetadataBytes+1), 0600); err != nil {
					t.Fatal(err)
				}
			case "world-readable":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, filepath.Join(base, "another-link")); err != nil {
					t.Fatal(err)
				}
			case "symlink", "fifo":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if scenario == "symlink" {
					if err := os.Symlink(filepath.Join(base, "other"), path); err != nil {
						t.Fatal(err)
					}
				} else if err := syscall.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory-symlink":
				if err := os.Rename(filepath.Dir(path), filepath.Join(base, "physical-run")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(base, "physical-run"), filepath.Dir(path)); err != nil {
					t.Fatal(err)
				}
			}
			if address, err := readRuntimeControlAddress(path); err == nil {
				t.Fatalf("unsafe metadata accepted: %s", address)
			}
		})
	}
}

func TestPhase12CLIInspectEscapesXIDAndColorOnlyAddsTrustedCodes(t *testing.T) {
	const xid = "remote/transaction?space #percent%"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/api/v1/transactions/"+url.PathEscape(xid) {
			t.Errorf("XID escaped path changed: %s", r.URL.EscapedPath())
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"xid": xid, "status": "ACTIVE", "branches": []any{}})
	}))
	defer server.Close()
	var out, errOut bytes.Buffer
	if err := run(context.Background(), []string{"inspect", xid, "--addr", server.URL}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	var diff bytes.Buffer
	writeInspectionDiff(&diff, "--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\x1b]0;untrusted\x07\n+new\rforged\n", true)
	colored := diff.String()
	if !strings.Contains(colored, "\x1b[31m") || !strings.Contains(colored, "\x1b[32m") || strings.Contains(colored, "\x1b]") || strings.ContainsRune(colored, '\r') || strings.ContainsRune(colored, '\x07') {
		t.Fatalf("diff color trusted unescaped input: %q", colored)
	}
	diff.Reset()
	writeInspectionDiff(&diff, "+new\x1b[31m\n", false)
	if strings.ContainsRune(diff.String(), '\x1b') || terminalWriter(&diff) {
		t.Fatal("non-TTY output contained ANSI or was identified as a terminal")
	}
}

func TestPhase12CLIWrapMCPHelperProcess(t *testing.T) {
	if os.Getenv("SEATA_CLI_MCP_HELPER") != "1" {
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 8<<20)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(scanner.Bytes(), &request) != nil || len(request.ID) == 0 {
			continue
		}
		var result any = map[string]any{}
		switch request.Method {
		case "initialize":
			var parameters struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(request.Params, &parameters)
			result = map[string]any{"protocolVersion": parameters.ProtocolVersion, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "cli-local-files", "version": "1"}}
		case "tools/list":
			result = map[string]any{"tools": []any{
				map[string]any{"name": "read_file", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]string{"type": "string"}}, "required": []string{"path"}}},
			}}
		case "tools/call":
			var parameters struct {
				Name      string            `json:"name"`
				Arguments map[string]string `json:"arguments"`
			}
			_ = json.Unmarshal(request.Params, &parameters)
			content, err := os.ReadFile(parameters.Arguments["path"])
			result = map[string]any{"content": []any{map[string]string{"type": "text", "text": string(content)}}, "isError": err != nil}
		}
		if err := encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result}); err != nil {
			break
		}
	}
	os.Exit(0)
}

func TestPhase12CLIMCPWrapUsesRealDiscoveryWithoutControlPlane(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// Invalid daemon metadata would reject every automatic HTTP operation;
	// wrapping a live upstream still works without creating a control client.
	phase12WriteRuntime(t, filepath.Join(home, ".seata-agent"), "198.51.100.1:80")
	input := filepath.Join(home, "mcp.json")
	output := filepath.Join(home, "mcp.seata.json")
	manifest := filepath.Join(home, "mcp-seata-manifest.yaml")
	config, err := json.Marshal(map[string]any{"mcpServers": map[string]any{"local-files": map[string]any{"command": os.Args[0], "args": []string{"-test.run=^TestPhase12CLIWrapMCPHelperProcess$"}, "env": map[string]string{"SEATA_CLI_MCP_HELPER": "1", "CLI_FIXTURE_SECRET": "never-print-upstream-secret"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, config, 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := run(context.Background(), []string{"mcp", "wrap", "--input", input, "--output", output, "--manifest", manifest, "--timeout", "10s"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "never-print-upstream-secret") || !strings.Contains(out.String(), "Discovered tools: 1") {
		t.Fatalf("wrap output leaked private environment or lost actual tools: %s", out.String())
	}
	generated, err := mcp.LoadManifest(manifest)
	if err != nil || len(generated.Tools) != 1 {
		t.Fatalf("generated manifest is not directly executable: %+v, %v", generated, err)
	}
	for _, tool := range generated.Tools {
		if tool.Level != "L0_READ_ONLY" {
			t.Fatalf("real read_file classification: %+v", tool)
		}
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var wrapped struct {
		Servers map[string]struct {
			Command string
			Args    []string
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil || len(wrapped.Servers) != 1 || wrapped.Servers["seata-agent"].Command != "seata-agent-daemon" || !strings.Contains(strings.Join(wrapped.Servers["seata-agent"].Args, " "), "mcp-proxy") {
		t.Fatalf("generated client did not point at the aggregate transactional gateway: %s, %v", data, err)
	}
	original, err := os.ReadFile(input)
	if err != nil || !bytes.Equal(original, config) {
		t.Fatal("wrapping modified the user's source configuration")
	}
	for _, path := range []string{output, manifest} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("generated private config permissions: %s %v %v", path, info, err)
		}
	}
}
