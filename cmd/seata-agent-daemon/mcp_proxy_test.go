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
	"os"
	"path/filepath"
	"testing"
)

func TestMCPProxyCommandBootstrapsPrivateStdioRuntime(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	manifest := filepath.Join(home, "wrapped.yaml")
	cfg, stdio, err := parseConfig([]string{"mcp-proxy", "--mcp-manifest", manifest})
	if err != nil || !stdio || cfg.Runtime == nil || cfg.MCPManifest != manifest || cfg.TC.Address != "127.0.0.1:0" || cfg.HTTPAddress != "127.0.0.1:0" {
		t.Fatalf("mcp-proxy did not default to isolated stdio: %+v %v %v", cfg, stdio, err)
	}
	if _, _, err := parseConfig([]string{"mcp-proxy", "--mcp-manifest", manifest, "--silent-daemon"}); err == nil {
		t.Fatal("stdio protocol was allowed to redirect stdout to a log")
	}
	if _, _, err := parseConfig([]string{"mcp-proxy"}); err == nil {
		t.Fatal("proxy without manifest accepted")
	}
}

func TestMCPProxyExplicitIsolationKeepsCallerPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	directory := t.TempDir()
	cfg, stdio, err := parseConfig([]string{"mcp-proxy", "--mcp-manifest", filepath.Join(directory, "policy.yaml"), "--store-path", filepath.Join(directory, "agent.db"), "--socket-path", filepath.Join(directory, "agent.sock"), "--tc-address", "127.0.0.1:0", "--http-address", ""})
	if err != nil || !stdio || cfg.Runtime != nil || cfg.StorePath != filepath.Join(directory, "agent.db") {
		t.Fatalf("explicit proxy paths changed: %+v %v %v", cfg, stdio, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".seata-agent")); !os.IsNotExist(err) {
		t.Fatal("explicit proxy flags initialized an unrelated home runtime")
	}
}
