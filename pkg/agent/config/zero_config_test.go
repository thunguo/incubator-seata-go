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

package config

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

func TestPrepareZeroConfigPrivateInitializationAndKeyReuse(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c, paths, err := PrepareZeroConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.Runtime != paths {
		t.Fatal("runtime paths are not attached to generated configuration")
	}
	physicalHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	if paths.BaseDir != filepath.Join(physicalHome, ".seata-agent") {
		t.Fatalf("wrong base: %s", paths.BaseDir)
	}
	for _, path := range []string{paths.BaseDir, paths.DataDir, paths.ShadowDir, paths.LogsDir, paths.RunDir} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatalf("private directory %s: %v %v", path, info, err)
		}
	}
	for _, path := range []string{c.StorePath, c.MasterKeyPath, paths.LogPath, filepath.Join(paths.DataDir, "business.sqlite")} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("private file %s: %v %v", path, info, err)
		}
	}
	before, err := os.ReadFile(c.MasterKeyPath)
	if err != nil || len(before) != 32 {
		t.Fatalf("master key: %d %v", len(before), err)
	}
	if c.TC.Mode != "standalone" || c.TC.Address != "127.0.0.1:0" || c.HTTPAddress != "127.0.0.1:0" || c.GRPCAddress != "" || !c.TC.AllowPortFallback {
		t.Fatalf("not isolated standalone configuration: %+v", c)
	}
	if c.SocketPath != "/tmp/seata-agent-"+strconv.Itoa(os.Geteuid())+".sock" {
		t.Fatal(c.SocketPath)
	}
	source := c.SQLDataSources["default"]
	if source.Driver != "sqlite3" || source.DSN != filepath.Join(paths.DataDir, "business.sqlite")+"?_busy_timeout=5000" {
		t.Fatalf("default business source: %+v", source)
	}
	if info, err := os.Stat(filepath.Join(paths.DataDir, "business.sqlite")); err != nil || info.Size() != 0 {
		t.Fatalf("preparation initialized business tables: %v %v", info, err)
	}
	// The reserved empty file is a valid starting point for the actual bbolt
	// store, and reuse must preserve encrypted durable state.
	database, err := store.Open(c.StorePath, before)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.PutJSON(store.BucketAgentSessions, "persisted", map[string]string{"status": "retained"}); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	second, secondPaths, err := PrepareZeroConfig()
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(second.MasterKeyPath)
	if err != nil || !bytes.Equal(before, after) || *paths != *secondPaths {
		t.Fatalf("initialization changed identity: %v", err)
	}
	database, err = store.Open(second.StorePath, after)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var record map[string]string
	if err := database.GetJSON(store.BucketAgentSessions, "persisted", &record); err != nil || record["status"] != "retained" {
		t.Fatalf("state not retained: %v %v", record, err)
	}
	if _, err := os.Stat(paths.MetadataPath); !os.IsNotExist(err) {
		t.Fatalf("metadata was prematurely published: %v", err)
	}
	if _, err := os.Stat(paths.PIDPath); !os.IsNotExist(err) {
		t.Fatalf("PID lock belongs to runtime bootstrap: %v", err)
	}
}

func TestZeroConfigHomeFallback(t *testing.T) {
	for _, variant := range []string{"missing", "regular-file", "unwritable", "empty"} {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			switch variant {
			case "regular-file":
				if err := os.WriteFile(home, []byte("untouched"), 0600); err != nil {
					t.Fatal(err)
				}
			case "unwritable":
				if err := os.Mkdir(home, 0500); err != nil {
					t.Fatal(err)
				}
			case "empty":
				home = ""
			}
			fallback := filepath.Join(root, "fallback")
			c, paths, err := prepareZeroConfig(home, fallback)
			if err != nil {
				t.Fatal(err)
			}
			physical, err := filepath.EvalSymlinks(fallback)
			if err != nil || paths.BaseDir != physical {
				t.Fatalf("missing fallback: %v %v", paths, err)
			}
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
			if variant == "regular-file" {
				body, err := os.ReadFile(home)
				if err != nil || string(body) != "untouched" {
					t.Fatalf("altered invalid HOME: %q %v", body, err)
				}
			}
		})
	}
}

func TestZeroConfigRejectsUnsafeStateAndPreservesExternalTargets(t *testing.T) {
	for _, target := range []string{"base", "data", "shadow", "logs", "run", "master.key", ".master-key.init.lock", "data/business.sqlite", "data/seata_agent.db", "logs/daemon.log"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			if err := os.Mkdir(home, 0700); err != nil {
				t.Fatal(err)
			}
			base := filepath.Join(home, ".seata-agent")
			if target != "base" {
				if err := os.MkdirAll(filepath.Join(base, "data"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(base, "logs"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			outside := filepath.Join(root, "outside")
			isFile := strings.Contains(target, ".")
			if isFile {
				if err := os.WriteFile(outside, []byte("outside-unchanged"), 0644); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(outside, 0755); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(base, target)
			if target == "base" {
				link = base
			}
			if target == "data" || target == "logs" {
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(outside, link); err != nil {
				t.Fatal(err)
			}
			fallback := filepath.Join(root, "fallback")
			if _, _, err := prepareZeroConfig(home, fallback); err == nil {
				t.Fatalf("accepted symlink %s", target)
			}
			if _, err := os.Stat(fallback); !os.IsNotExist(err) {
				t.Fatalf("unsafe state silently relocated: %v", err)
			}
			info, err := os.Stat(outside)
			if err != nil {
				t.Fatal(err)
			}
			if isFile {
				body, err := os.ReadFile(outside)
				if err != nil || string(body) != "outside-unchanged" || info.Mode().Perm() != 0644 {
					t.Fatalf("altered symlink target: %q %v %v", body, info, err)
				}
			} else if info.Mode().Perm() != 0755 {
				t.Fatalf("chmod followed directory symlink: %v", info.Mode())
			}
		})
	}
}

func TestZeroConfigRejectsDamagedMasterKey(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(filepath.Join(home, ".seata-agent"), 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(home, ".seata-agent", "master.key")
	if err := os.WriteFile(keyPath, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepareZeroConfig(home, filepath.Join(root, "fallback")); err == nil {
		t.Fatal("silently replaced damaged encryption identity")
	}
	body, err := os.ReadFile(keyPath)
	if err != nil || string(body) != "invalid" {
		t.Fatalf("invalid key changed: %q %v", body, err)
	}
}

func TestZeroConfigConcurrentInitializationUsesSameKey(t *testing.T) {
	home := t.TempDir()
	fallback := filepath.Join(t.TempDir(), "unused")
	var workers sync.WaitGroup
	keys := make(chan []byte, 12)
	failures := make(chan error, 12)
	for i := 0; i < 12; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			c, _, err := prepareZeroConfig(home, fallback)
			if err != nil {
				failures <- err
				return
			}
			key, err := os.ReadFile(c.MasterKeyPath)
			if err != nil {
				failures <- err
				return
			}
			keys <- key
		}()
	}
	workers.Wait()
	close(keys)
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	var first []byte
	count := 0
	for key := range keys {
		if first == nil {
			first = key
		}
		if !bytes.Equal(first, key) {
			t.Fatal("concurrent processes created different master keys")
		}
		count++
	}
	if count != 12 {
		t.Fatalf("completed only %d starts", count)
	}
}

func TestConfigurationDefaultsAndLoadDoNotInitializeFilesystem(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	c := Default()
	if _, err := Load(""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(c.MasterKeyPath)); !os.IsNotExist(err) {
		t.Fatalf("pure configuration API created state: %v", err)
	}
}

func TestZeroConfigRejectsHardlinkedPrivateFiles(t *testing.T) {
	for _, name := range []string{"master.key", ".master-key.init.lock", "data/seata_agent.db", "data/business.sqlite", "logs/daemon.log"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home")
			base := filepath.Join(home, ".seata-agent")
			if err := os.MkdirAll(filepath.Dir(filepath.Join(base, name)), 0700); err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(root, "outside")
			if err := os.WriteFile(outside, []byte("outside-unchanged"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(outside, filepath.Join(base, name)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := prepareZeroConfig(home, filepath.Join(root, "unused")); err == nil {
				t.Fatal("accepted hardlinked private state")
			}
			body, err := os.ReadFile(outside)
			if err != nil || string(body) != "outside-unchanged" {
				t.Fatalf("changed hardlink target: %q %v", body, err)
			}
			info, err := os.Stat(outside)
			if err != nil || info.Mode().Perm() != 0644 {
				t.Fatalf("chmod changed hardlink target: %v %v", info, err)
			}
		})
	}
}

func TestZeroConfigKeyProcessHelper(t *testing.T) {
	home := os.Getenv("SEATA_ZERO_CONFIG_TEST_HOME")
	if home == "" {
		return
	}
	c, _, err := prepareZeroConfig(home, filepath.Join(home, "unused-fallback"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(c.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("key-fingerprint=%x\n", sha256.Sum256(key))
}

func TestZeroConfigCrossProcessKeyInitialization(t *testing.T) {
	home := t.TempDir()
	const processes = 8
	var workers sync.WaitGroup
	outputs := make(chan string, processes)
	for i := 0; i < processes; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			command := exec.Command(os.Args[0], "-test.run=^TestZeroConfigKeyProcessHelper$")
			command.Env = append(os.Environ(), "SEATA_ZERO_CONFIG_TEST_HOME="+home, "GORACE=atexit_sleep_ms=0")
			output, err := command.CombinedOutput()
			if err != nil {
				t.Errorf("concurrent process: %s %v", output, err)
				return
			}
			outputs <- string(output)
		}()
	}
	workers.Wait()
	close(outputs)
	key, err := os.ReadFile(filepath.Join(home, ".seata-agent", "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	expected := fmt.Sprintf("key-fingerprint=%x\n", sha256.Sum256(key))
	count := 0
	for output := range outputs {
		if !strings.Contains(output, expected) {
			t.Fatalf("process observed another key: %q", output)
		}
		count++
	}
	if count != processes {
		t.Fatalf("only %d processes completed", count)
	}
}
