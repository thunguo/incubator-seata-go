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
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPDeferredChainBindsFullProviderStructuredContent(t *testing.T) {
	f := newMCPFixture(t, nil)
	root := t.TempDir()
	config := f.config
	config.ID += "-symbolic"
	config.Env = map[string]string{"SEATA_MCP_HELPER": "1", "SEATA_MCP_PROVIDER_ROOT": root, "SEATA_MCP_EVENTS": filepath.Join(root, "events.ndjson")}
	upstream, err := StartStdioClient(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewGateway(f.c, f.g.dispatcher, &Manifest{Version: 1, Upstream: config, Tools: map[string]ToolConfig{"create_vm": {Level: "L3_DEFERRED_TCC"}, "send_email": {Level: "L3_DEFERRED_TCC"}}}, upstream)
	if err != nil {
		upstream.Close()
		t.Fatal(err)
	}
	defer gateway.Close()
	token := mcpInitialize(t, gateway)
	if response := mcpCall(t, gateway, token, "seata_begin_tx", nil); response.Error != nil {
		t.Fatal(response.Error)
	}
	produced := mcpCall(t, gateway, token, "create_vm", map[string]any{"name": "late-bound", "region": "local"})
	if produced.Error != nil {
		t.Fatal(produced.Error)
	}
	var staged struct {
		StructuredContent map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal(produced.Result, &staged); err != nil {
		t.Fatal(err)
	}
	id, ok := staged.StructuredContent["id"].(string)
	if !ok || !strings.Contains(id, "/$.structuredContent.id") {
		t.Fatalf("wrong provider result namespace: %s", produced.Result)
	}
	if response := mcpCall(t, gateway, token, "send_email", map[string]any{"body": id}); response.Error != nil {
		t.Fatal(response.Error)
	}
	if _, err := os.Stat(filepath.Join(root, "resources")); !os.IsNotExist(err) {
		t.Fatalf("producer ran during prepare: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "notifications")); !os.IsNotExist(err) {
		t.Fatalf("consumer ran during prepare: %v", err)
	}
	committed := mcpCall(t, gateway, token, "seata_commit_tx", nil)
	if committed.Error != nil || !strings.Contains(string(committed.Result), `"committed":true`) {
		t.Fatalf("FIFO chain failed: %s %v", committed.Result, committed.Error)
	}
	if string(readFile(t, filepath.Join(root, "resources", "vm-late-bound"))) != "running" {
		t.Fatal("physical VM resource absent")
	}
	if string(readFile(t, filepath.Join(root, "notifications"))) != "vm-late-bound\n" {
		t.Fatal("consumer received symbolic or incorrect ID")
	}
	events := mcpEvents(t, filepath.Join(root, "events.ndjson"))
	if len(events) != 2 || events[0].Name != "create_vm" || events[1].Name != "send_email" || events[1].Args["body"] != "vm-late-bound" {
		t.Fatalf("physical FIFO/once fence: %+v", events)
	}
}
