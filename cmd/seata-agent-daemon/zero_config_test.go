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
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseZeroConfigDefaultsAndSilentDaemon(t *testing.T) {
	for _, silent := range []bool{false, true} {
		t.Run(strconv.FormatBool(silent), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			var args []string
			if silent {
				args = []string{"--silent-daemon"}
			}
			cfg, stdio, err := parseConfig(args)
			if err != nil {
				t.Fatal(err)
			}
			if stdio || cfg.SilentDaemon != silent || cfg.Runtime == nil {
				t.Fatalf("wrong default process mode: stdio=%t config=%+v", stdio, cfg)
			}
			physicalHome, err := filepath.EvalSymlinks(home)
			if err != nil {
				t.Fatal(err)
			}
			base := filepath.Join(physicalHome, ".seata-agent")
			if cfg.Runtime.BaseDir != base || cfg.StorePath != filepath.Join(base, "data", "seata_agent.db") || cfg.ShadowDir != filepath.Join(base, "shadow") || cfg.MasterKeyPath != filepath.Join(base, "master.key") {
				t.Fatalf("zero-config state not private to selected home: %+v", cfg)
			}
			if cfg.Runtime.LogPath != filepath.Join(base, "logs", "daemon.log") || cfg.Runtime.MetadataPath != filepath.Join(base, "run", "daemon.json") || cfg.Runtime.PIDPath != filepath.Join(base, "run", "daemon.pid") {
				t.Fatalf("wrong runtime metadata/log paths: %+v", cfg.Runtime)
			}
			if cfg.TC.Mode != "standalone" || cfg.TC.Address != "127.0.0.1:0" || !cfg.TC.AllowPortFallback || cfg.HTTPAddress != "127.0.0.1:0" || cfg.SocketPath != "/tmp/seata-agent-"+strconv.Itoa(os.Geteuid())+".sock" {
				t.Fatalf("zero config must avoid fixed network ports: %+v", cfg)
			}
			for _, path := range []string{cfg.StorePath, cfg.MasterKeyPath, cfg.Runtime.LogPath} {
				info, err := os.Lstat(path)
				if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
					t.Fatalf("unsafe initialized state %s: %v, %v", path, info, err)
				}
			}
			key, err := os.ReadFile(cfg.MasterKeyPath)
			if err != nil || len(key) != 32 {
				t.Fatalf("zero config did not create AES-256 master key: %d bytes, %v", len(key), err)
			}
		})
	}
}

func TestParseExplicitOverridesPreserveIsolatedDeployment(t *testing.T) {
	for _, silent := range []bool{false, true} {
		t.Run(strconv.FormatBool(silent), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			socket := filepath.Join(home, "isolated.sock")
			state := filepath.Join(home, "isolated-state.db")
			args := []string{"--socket-path", socket, "--store-path", state, "--tc-address", "127.0.0.1:0", "--http-address", ""}
			if silent {
				args = append(args, "--silent-daemon")
			}
			cfg, stdio, err := parseConfig(args)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Runtime != nil || cfg.SocketPath != socket || cfg.StorePath != state || cfg.TC.Address != "127.0.0.1:0" || cfg.HTTPAddress != "" || cfg.SilentDaemon != silent || stdio {
				t.Fatalf("explicit isolated deployment was replaced by shared defaults: %+v, stdio=%t", cfg, stdio)
			}
			if _, err := os.Stat(filepath.Join(home, ".seata-agent")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("explicit parsing initialized unrelated shared state: %v", err)
			}
			if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("explicit parsing opened the isolated database: %v", err)
			}
		})
	}
}

func TestParseExplicitConfigurationRemainsStrict(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	missing := filepath.Join(home, "missing.yaml")
	if _, _, err := parseConfig([]string{"--config", missing}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("explicit missing configuration was ignored: %v", err)
	}
	path := filepath.Join(home, "config.yaml")
	if err := os.WriteFile(path, []byte("unknown_setting: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseConfig([]string{"--config", path}); err == nil || !strings.Contains(err.Error(), "unknown_setting") {
		t.Fatalf("explicit YAML must reject unknown fields: %v", err)
	}
	if err := os.WriteFile(path, []byte("tc:\n  mode: standalone\n  address: 127.0.0.1:0\nhttp_address: \"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, stdio, err := parseConfig([]string{"--config", path})
	if err != nil || cfg.Runtime != nil || cfg.TC.Address != "127.0.0.1:0" || cfg.TC.AllowPortFallback || cfg.HTTPAddress != "" || stdio {
		t.Fatalf("explicit YAML semantics changed: config=%+v, stdio=%t, error=%v", cfg, stdio, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".seata-agent")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("strict YAML parsing initialized shared runtime state: %v", err)
	}
}

func TestParseSilentDaemonRejectsMCPProtocolRedirection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	_, _, err := parseConfig([]string{"--silent-daemon", "--mcp-stdio", "--mcp-manifest", filepath.Join(home, "manifest.yaml")})
	if err == nil || !strings.Contains(err.Error(), "cannot redirect") {
		t.Fatalf("silent stdout redirection would corrupt the MCP protocol: %v", err)
	}
	cfg, stdio, err := parseConfig([]string{"--mcp-stdio", "--mcp-manifest", filepath.Join(home, "manifest.yaml")})
	if err != nil || !stdio || cfg.SilentDaemon || cfg.Runtime != nil {
		t.Fatalf("existing explicit MCP stdio configuration changed: config=%+v, stdio=%t, error=%v", cfg, stdio, err)
	}
}
