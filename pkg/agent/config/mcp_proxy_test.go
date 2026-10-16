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

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestMCPProxyHasStablePrivateAggregateRuntime(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	manifest := filepath.Join(home, "mcp-seata.yaml")
	first, err := PrepareMCPProxyConfig(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if first.Runtime == nil || first.TC.Address != "127.0.0.1:0" || first.HTTPAddress != "127.0.0.1:0" || first.MCPManifest != manifest {
		t.Fatalf("proxy is not an isolated zero-config aggregate: %+v", first)
	}
	key, err := os.ReadFile(first.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	again, err := PrepareMCPProxyConfig(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if first.StorePath != again.StorePath || first.SocketPath != again.SocketPath || first.Runtime.PIDPath != again.Runtime.PIDPath {
		t.Fatal("same manifest did not recover the same durable runtime")
	}
	other, err := PrepareMCPProxyConfig(filepath.Join(home, "another-manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if first.StorePath == other.StorePath || first.SocketPath == other.SocketPath || first.Runtime.PIDPath == other.Runtime.PIDPath {
		t.Fatal("unrelated stdio hosts share a runtime or socket")
	}
	otherKey, err := os.ReadFile(other.MasterKeyPath)
	if err != nil || !bytes.Equal(key, otherKey) {
		t.Fatalf("user master key was not safely reused: %v", err)
	}
	for _, path := range []string{first.StorePath, filepath.Join(first.Runtime.DataDir, "business.sqlite"), first.Runtime.LogPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("proxy file not private %s: %v %v", path, info, err)
		}
	}
	lock, err := AcquireDaemonLock(first.Runtime.PIDPath)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := AcquireDaemonLock(again.Runtime.PIDPath); err != ErrDaemonAlreadyRunning {
		t.Fatalf("same manifest does not enforce its real process lock: %v", err)
	}
	otherLock, err := AcquireDaemonLock(other.Runtime.PIDPath)
	if err != nil {
		t.Fatal(err)
	}
	otherLock.Close()
}

func TestMCPProxyRequiresManifestAndRejectsSymlinkState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if _, err := PrepareMCPProxyConfig(""); err == nil {
		t.Fatal("empty manifest accepted")
	}
	if _, err := os.Stat(filepath.Join(home, ".seata-agent")); !os.IsNotExist(err) {
		t.Fatal("invalid proxy request mutated the home directory")
	}
	_, paths, err := PrepareZeroConfig()
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(paths.BaseDir, "mcp")); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareMCPProxyConfig(filepath.Join(home, "mcp.yaml")); err == nil {
		t.Fatal("proxy followed an unsafe state-directory symlink")
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unsafe state alias changed its target: %v %v", entries, err)
	}
}
