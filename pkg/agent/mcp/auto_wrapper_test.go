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

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func wrapperSchema(properties map[string]string, required ...string) map[string]any {
	fields := map[string]any{}
	for name, kind := range properties {
		fields[name] = map[string]any{"type": kind}
	}
	names := make([]any, len(required))
	for i, name := range required {
		names[i] = name
	}
	return map[string]any{"type": "object", "properties": fields, "required": names, "additionalProperties": false}
}
func wrapperTool(name string, input, output map[string]any) map[string]any {
	tool := map[string]any{"name": name, "inputSchema": input}
	if output != nil {
		tool["outputSchema"] = output
	}
	return tool
}
func wrapperCatalog() []map[string]any {
	return []map[string]any{
		wrapperTool("read_file", wrapperSchema(map[string]string{"path": "string"}, "path"), nil),
		wrapperTool("write_file", wrapperSchema(map[string]string{"path": "string", "content": "string"}, "path", "content"), nil),
		wrapperTool("create_vm", wrapperSchema(map[string]string{"name": "string", "region": "string"}, "name", "region"), wrapperSchema(map[string]string{"id": "string", "region": "string"}, "id", "region")),
		wrapperTool("delete_vm", wrapperSchema(map[string]string{"id": "string", "region": "string"}, "id", "region"), nil),
		wrapperTool("send_email", wrapperSchema(map[string]string{"body": "string"}, "body"), nil),
		wrapperTool("exec_shell", wrapperSchema(map[string]string{"command": "string"}, "command"), nil),
		wrapperTool("mystery", wrapperSchema(nil), nil),
	}
}
func writeWrapperJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
func wrapperServer(t *testing.T, root, workspace, catalog string) map[string]any {
	t.Helper()
	server := map[string]any{"command": os.Args[0], "args": []string{"-test.run=^TestMCPHelperProcess$"}, "env": map[string]string{"SEATA_MCP_HELPER": "1", "SEATA_MCP_PROVIDER_ROOT": root, "SEATA_MCP_TOOL_CATALOG": catalog, "SEATA_MCP_EVENTS": filepath.Join(root, "events.ndjson"), "LITERAL": "${TOKEN} $(not-a-shell-command)"}}
	if workspace != "" {
		server["cwd"] = workspace
	}
	return server
}

func TestAutoWrapperDiscoversSchemasAndPreservesConfigPrivately(t *testing.T) {
	dir := t.TempDir()
	workspace := t.TempDir()
	catalog := filepath.Join(dir, "catalog.json")
	writeWrapperJSON(t, catalog, wrapperCatalog())
	source := filepath.Join(dir, "mcp.json")
	output := filepath.Join(dir, "wrapped.json")
	manifest := filepath.Join(dir, "manifest.yaml")
	writeWrapperJSON(t, source, map[string]any{"mcpServers": map[string]any{"cloud": wrapperServer(t, dir, "", catalog), "files": wrapperServer(t, t.TempDir(), workspace, catalog)}, "theme": "dark", "approvalSettings": map[string]any{"enabled": true}})
	original, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wrapped, err := WrapConfig(ctx, source, output, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if wrapped.Manifest.Version != 2 || len(wrapped.Manifest.Upstreams) != 2 || len(wrapped.Manifest.Tools) != 14 || wrapped.Manifest.Upstream.Transport != "aggregate" {
		t.Fatalf("not a single aggregate: %+v", wrapped.Manifest)
	}
	policies := wrapped.Manifest.Tools
	if policies["cloud__read_file"].Level != "L0_READ_ONLY" || policies["files__write_file"].Level != "L2_SANDBOX_COW" || policies["cloud__write_file"].Level != "L3_DEFERRED_TCC" || policies["cloud__create_vm"].Level != "L2_SAGA_API" || policies["cloud__mystery"].Level != "L3_DEFERRED_TCC" {
		t.Fatalf("schema-aware classification: %+v", policies)
	}
	saga := policies["cloud__create_vm"]
	if saga.CompensateTool != "cloud__delete_vm" || saga.CompensateArgCEL["id"] != `forward_result.structuredContent["id"]` || saga.ResourceIDExtractorCEL != `forward_result.structuredContent["id"]` {
		t.Fatalf("inferred an invalid MCP result namespace: %+v", saga)
	}
	for _, name := range []string{"cloud__send_email", "cloud__delete_vm", "cloud__exec_shell", "cloud__mystery"} {
		if !policies[name].RequireHumanApproval {
			t.Fatalf("unreviewed irreversible tool: %s", name)
		}
	}
	var config map[string]any
	data, err := os.ReadFile(output)
	if err != nil || json.Unmarshal(data, &config) != nil {
		t.Fatal(err)
	}
	servers := config["mcpServers"].(map[string]any)
	gateway := servers["seata-agent"].(map[string]any)
	if len(servers) != 1 || gateway["command"] != "seata-agent-daemon" || config["theme"] != "dark" || config["approvalSettings"].(map[string]any)["enabled"] != true {
		t.Fatalf("configuration extensions or aggregate command lost: %s", data)
	}
	if bytes.Contains(data, []byte("LITERAL")) {
		t.Fatal("wrapped client config duplicated upstream secrets")
	}
	for _, path := range []string{output, manifest} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("not private: %s %v %v", path, info, err)
		}
	}
	loaded, err := LoadManifest(manifest)
	if err != nil || loaded.Version != 2 || len(loaded.Upstreams) != 2 {
		t.Fatalf("generated manifest cannot be used: %+v %v", loaded, err)
	}
	if loaded.Upstreams[0].Env["LITERAL"] != "${TOKEN} $(not-a-shell-command)" {
		t.Fatal("environment was interpolated")
	}
	after, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("wrapping mutated original client config")
	}
	if _, err := os.Stat(filepath.Join(dir, "events.ndjson")); !os.IsNotExist(err) {
		t.Fatal("discovery executed a business tool")
	}
	data, err = os.ReadFile(manifest)
	if err != nil || !bytes.HasPrefix(data, []byte("# Licensed to the Apache")) || !bytes.Contains(data, []byte("# Review:")) {
		t.Fatalf("manifest lacks review/license annotations: %v", err)
	}
}

func TestAutoWrapperAggregateSagaCoWAndDeferredApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	provider := t.TempDir()
	workspace := t.TempDir()
	catalog := filepath.Join(dir, "catalog.json")
	writeWrapperJSON(t, catalog, wrapperCatalog())
	file := filepath.Join(workspace, "release.txt")
	if err := os.WriteFile(file, []byte("before"), 0644); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "input.json")
	writeWrapperJSON(t, source, map[string]any{"mcpServers": map[string]any{"cloud": wrapperServer(t, provider, "", catalog), "files": wrapperServer(t, t.TempDir(), workspace, catalog)}})
	wrapped, err := WrapConfig(ctx, source, filepath.Join(dir, "output.json"), filepath.Join(dir, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := StartUpstream(ctx, wrapped.Manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := newMCPFixture(t, nil)
	gateway, err := NewGateway(f.c, f.g.dispatcher, wrapped.Manifest, upstream)
	if err != nil {
		upstream.Close()
		t.Fatal(err)
	}
	defer gateway.Close()
	token := mcpInitialize(t, gateway)
	if response := mcpCall(t, gateway, token, "seata_begin_tx", nil); response.Error != nil {
		t.Fatal(response.Error)
	}
	created := mcpCall(t, gateway, token, "cloud__create_vm", map[string]any{"name": "first", "region": "region-1"})
	if created.Error != nil || !bytes.Contains(created.Result, []byte(`"type":"image"`)) {
		t.Fatalf("full MCP result lost: %s %v", created.Result, created.Error)
	}
	if _, err := os.Stat(filepath.Join(provider, "resources", "vm-first")); err != nil {
		t.Fatal("physical create did not run", err)
	}
	if response := mcpCall(t, gateway, token, "files__write_file", map[string]any{"path": file, "content": "after"}); response.Error != nil {
		t.Fatal(response.Error)
	}
	if string(readFile(t, file)) != "after" {
		t.Fatal("CoW forward write did not run")
	}
	if response := mcpCall(t, gateway, token, "cloud__send_email", map[string]any{"body": "must-not-leak"}); response.Error != nil {
		t.Fatal(response.Error)
	}
	if _, err := os.Stat(filepath.Join(provider, "notifications")); !os.IsNotExist(err) {
		t.Fatal("L3 prepare leaked notification")
	}
	owner, err := gateway.client(token, false)
	if err != nil {
		t.Fatal(err)
	}
	records, err := f.s.ListBranches(owner.XID)
	if err != nil || len(records) != 3 {
		t.Fatalf("cross-server tools did not share transaction: %+v %v", records, err)
	}
	for _, record := range records {
		if record.XID != owner.XID {
			t.Fatal("tools split into independent coordinators")
		}
	}
	if response := mcpCall(t, gateway, token, "seata_rollback_tx", map[string]any{"reason": "release validation failed"}); response.Error != nil {
		t.Fatal(response.Error)
	}
	if _, err := os.Stat(filepath.Join(provider, "resources", "vm-first")); !os.IsNotExist(err) {
		t.Fatal("schema-derived compensation failed", err)
	}
	if string(readFile(t, file)) != "before" {
		t.Fatal("workspace did not rewind")
	}
	if response := mcpCall(t, gateway, token, "seata_begin_tx", nil); response.Error != nil {
		t.Fatal(response.Error)
	}
	if response := mcpCall(t, gateway, token, "cloud__send_email", map[string]any{"body": "approved-once"}); response.Error != nil {
		t.Fatal(response.Error)
	}
	awaiting := mcpCall(t, gateway, token, "seata_commit_tx", nil)
	if awaiting.Error != nil || !bytes.Contains(awaiting.Result, []byte(`"awaiting_human_approval":true`)) {
		t.Fatalf("deferred action did not await review: %s %v", awaiting.Result, awaiting.Error)
	}
	owner, err = gateway.client(token, false)
	if err != nil {
		t.Fatal(err)
	}
	records, err = f.s.ListBranches(owner.XID)
	if err != nil || len(records) != 1 {
		t.Fatal(err)
	}
	if err := f.c.Router.Deferred.ResolveApproval(ctx, owner.XID, records[0].BranchID, true, "reviewer", "verified generated manifest"); err != nil {
		t.Fatal(err)
	}
	committed := mcpCall(t, gateway, token, "seata_commit_tx", nil)
	if committed.Error != nil || !bytes.Contains(committed.Result, []byte(`"committed":true`)) {
		t.Fatalf("approved commit failed: %s %v", committed.Result, committed.Error)
	}
	if string(readFile(t, filepath.Join(provider, "notifications"))) != "approved-once\n" {
		t.Fatal("notification escaped, duplicated or did not execute")
	}
	if response := mcpCall(t, gateway, token, "seata_begin_tx", nil); response.Error != nil {
		t.Fatal(response.Error)
	}
	dangerous := mcpCall(t, gateway, token, "cloud__exec_shell", map[string]any{"command": "rm -rf /"})
	if dangerous.Error == nil || !strings.Contains(dangerous.Error.Message, "Destructive") {
		t.Fatalf("namespaced shell bypassed policy: %s %v", dangerous.Result, dangerous.Error)
	}
	for _, event := range mcpEvents(t, filepath.Join(provider, "events.ndjson")) {
		if event.Name == "exec_shell" {
			t.Fatal("dangerous command reached upstream")
		}
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAutoWrapperDiscoversRealStdioSSEAndHTTPBundle(t *testing.T) {
	f := newMCPFixture(t, nil)
	httpServer := httptest.NewServer(f.g.Handler())
	defer httpServer.Close()
	dir := t.TempDir()
	source := filepath.Join(dir, "input.json")
	writeWrapperJSON(t, source, map[string]any{"mcpServers": map[string]any{
		"stdio": map[string]any{"command": os.Args[0], "args": []string{"-test.run=^TestMCPHelperProcess$"}, "env": map[string]string{"SEATA_MCP_HELPER": "1"}},
		"sse":   map[string]any{"url": httpServer.URL + "/sse", "type": "sse", "headers": map[string]string{"X-Private": "kept-private"}},
		"http":  map[string]any{"url": httpServer.URL + "/mcp", "type": "streamable-http"},
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	wrapped, err := WrapConfig(ctx, source, filepath.Join(dir, "output.json"), filepath.Join(dir, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped.Manifest.Upstreams) != 3 {
		t.Fatal("transport missing from aggregate")
	}
	upstream, err := StartUpstream(ctx, wrapped.Manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	listed, err := upstream.Call(ctx, "tools/list", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"stdio__read", "sse__read", "http__read"} {
		if !bytes.Contains(listed, []byte(name)) {
			t.Fatalf("namespace missing: %s", listed)
		}
		result, err := upstream.Call(ctx, "tools/call", map[string]any{"name": name, "arguments": map[string]any{"id": name}})
		if err != nil || !bytes.Contains(result, []byte(`"type":"image"`)) || !bytes.Contains(result, []byte(name)) {
			t.Fatalf("transport/routing/media failed: %s %v", result, err)
		}
	}
}

func TestAutoWrapperFailsClosedForAmbiguousRecoveryAndPaths(t *testing.T) {
	input := wrapperSchema(map[string]string{"name": "string"}, "name")
	remove := wrapperTool("delete_vm", wrapperSchema(map[string]string{"id": "string", "region": "string"}, "id", "region"), nil)
	for _, output := range []map[string]any{nil, wrapperSchema(map[string]string{"id": "string"}, "id"), wrapperSchema(map[string]string{"id": "integer", "region": "string"}, "id", "region")} {
		tools := []map[string]any{wrapperTool("create_vm", input, output), remove}
		policy, _ := classifyDiscoveredTools(UpstreamConfig{ID: "cloud"}, tools)
		if policy["cloud__create_vm"].Level != "L3_DEFERRED_TCC" {
			t.Fatal("guessed an incomplete compensation contract")
		}
	}
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := validateWrappedWorkspacePaths(root, map[string]any{"path": filepath.Join(root, "alias", "secret")}, []string{"path"}); err == nil {
		t.Fatal("wrapped workspace path escaped through symlink")
	}
	if err := validateWrappedWorkspacePaths(root, map[string]any{"path": "new.txt"}, []string{"path"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"exec_shell", "a.exec_shell", "run_terminal_command", strings.Repeat("tool", 32)} {
		alias := namespacedToolName(strings.Repeat("long-server", 12), name)
		if len(alias) > 64 || strings.Contains(alias, ".") {
			t.Fatalf("alias is not OpenAI compatible: %s", alias)
		}
		if strings.HasSuffix(name, "exec_shell") && !strings.HasSuffix(alias, "__exec_shell") {
			t.Fatalf("alias hid policy-sensitive physical tool: %s", alias)
		}
	}
}

func TestAutoWrapperAtomicFilesAndStrictVersionOne(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "input.json")
	outside := filepath.Join(dir, "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0644); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "output.json")
	if err := os.Symlink(outside, output); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, "manifest.yaml")
	if err := publishWrappedFiles(manifest, []byte("new manifest"), output, []byte("new output")); err == nil {
		t.Fatal("published through a symlink")
	}
	if _, err := os.Stat(manifest); !os.IsNotExist(err) {
		t.Fatal("partially published manifest after second target validation failed")
	}
	if string(readFile(t, outside)) != "untouched" {
		t.Fatal("modified symlink target")
	}
	if err := os.Remove(output); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, output); err != nil {
		t.Fatal(err)
	}
	if err := publishWrappedFiles(manifest, []byte("new manifest"), output, []byte("new output")); err == nil {
		t.Fatal("published through hardlink")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".seata-mcp-wrap-") {
			t.Fatal("failed write left private staging files")
		}
	}
	if err := os.WriteFile(source, []byte(`{"mcpServers":{},"mcpServers":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WrapConfig(context.Background(), source, output, manifest); err == nil {
		t.Fatal("duplicate JSON config keys were accepted")
	}
	bad := strings.Replace(validManifestYAML, "version: 1", "version: 1\nupstreams: []", 1)
	if _, err := ParseManifest(strings.NewReader(bad)); err == nil {
		t.Fatal("version-one parser silently accepted bundle extension")
	}
	for _, extension := range []string{"upstreams: null\n", "upstream:\n  id: test\n  transport: stdio\n  command: test\n  cwd: ''\n"} {
		var source string
		if strings.HasPrefix(extension, "upstreams:") {
			source = strings.Replace(validManifestYAML, "version: 1", "version: 1\n"+strings.TrimSuffix(extension, "\n"), 1)
		} else {
			source = "version: 1\n" + extension + "tools:\n  read:\n    level: L0_READ_ONLY\n"
		}
		if _, err := ParseManifest(strings.NewReader(source)); err == nil {
			t.Fatal("version-one accepted zero-valued new field")
		}
	}
	m := minimalManifest()
	m.Upstream.WorkDir = dir
	if err := m.Validate(); err == nil {
		t.Fatal("version-one semantics changed")
	}
}
