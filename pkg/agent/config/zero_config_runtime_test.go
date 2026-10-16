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
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDaemonLockProcessHelper(t *testing.T) {
	if os.Getenv("SEATA_DAEMON_LOCK_HELPER") != "1" {
		return
	}
	lock, err := AcquireDaemonLock(os.Getenv("SEATA_DAEMON_LOCK_PATH"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("LOCKED")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	if err = lock.Close(); err != nil {
		t.Fatal(err)
	}
}

func startDaemonLockHolder(t *testing.T, path string) (*exec.Cmd, func()) {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestDaemonLockProcessHelper$")
	command.Env = append(os.Environ(), "SEATA_DAEMON_LOCK_HELPER=1", "SEATA_DAEMON_LOCK_PATH="+path)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = command.Process.Kill()
	})
	ready := make(chan string, 1)
	go func() {
		line, readErr := bufio.NewReader(stdout).ReadString('\n')
		if readErr != nil {
			line += readErr.Error()
		}
		ready <- line
	}()
	select {
	case line := <-ready:
		if line != "LOCKED\n" {
			t.Fatalf("child did not acquire PID lock: %q", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("child PID-lock acquisition timed out")
	}
	return command, func() {
		_ = stdin.Close()
		if err := command.Wait(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDaemonLockCrossProcessExclusionAndStableInode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.pid")
	command, stop := startDaemonLockHolder(t, path)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	pidBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(pidBytes) != strconv.Itoa(command.Process.Pid)+"\n" || before.Mode().Perm() != 0600 {
		t.Fatalf("incorrect PID or permissions: %q %v", pidBytes, before.Mode())
	}
	if _, err = AcquireDaemonLock(path); !errors.Is(err, ErrDaemonAlreadyRunning) {
		t.Fatalf("second process lock acquisition = %v", err)
	}
	unchanged, err := os.ReadFile(path)
	if err != nil || string(unchanged) != string(pidBytes) {
		t.Fatalf("failed contender altered owner's PID: %q %v", unchanged, err)
	}
	stop()
	lock, err := AcquireDaemonLock(path)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("reacquisition replaced the lock inode: %v", err)
	}
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if err := lock.Close(); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if _, err = os.Stat(path); err != nil {
		t.Fatalf("Close removed stable lock inode: %v", err)
	}
	if err = (*DaemonLock)(nil).Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDaemonLockKernelReleasesAfterProcessDeath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.pid")
	command, _ := startDaemonLockHolder(t, path)
	if err := command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("SIGKILL child unexpectedly exited successfully")
	}
	lock, err := AcquireDaemonLock(path)
	if err != nil {
		t.Fatalf("stale PID prevented kernel-released lock acquisition: %v", err)
	}
	defer lock.Close()
}

func TestRuntimeFilesRejectUnsafeTargets(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "unsafe")
			target := filepath.Join(dir, "protected")
			if err := os.WriteFile(target, []byte("DO NOT CHANGE"), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(target, path)
			case "hardlink":
				err = os.Link(target, path)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if lock, err := AcquireDaemonLock(path); err == nil {
				_ = lock.Close()
				t.Fatal("unsafe lock target was accepted")
			}
			metadata := RuntimeMetadata{PID: os.Getpid()}
			if err := WriteRuntimeMetadata(path, metadata); err == nil {
				t.Fatal("unsafe metadata target was accepted")
			}
			if err := RemoveRuntimeMetadata(path, os.Getpid()); err == nil {
				t.Fatal("unsafe metadata cleanup target was accepted")
			}
			if content, err := os.ReadFile(target); err != nil || string(content) != "DO NOT CHANGE" {
				t.Fatalf("unsafe target modified protected file: %q %v", content, err)
			}
		})
	}
}

func TestRuntimeFilesRejectUnsafeDirectories(t *testing.T) {
	for _, kind := range []string{"writable-by-others", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if kind == "symlink" {
				alias := filepath.Join(t.TempDir(), "run")
				if err := os.Symlink(dir, alias); err != nil {
					t.Fatal(err)
				}
				dir = alias
			} else if err := os.Chmod(dir, 0777); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "runtime")
			if lock, err := AcquireDaemonLock(path); err == nil {
				_ = lock.Close()
				t.Fatal("unsafe runtime directory accepted")
			}
			if err := WriteRuntimeMetadata(path, RuntimeMetadata{PID: 1}); err == nil {
				t.Fatal("unsafe metadata directory accepted")
			}
		})
	}
}

func TestRuntimeMetadataRoundTripPermissionsAndConditionalCleanup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "daemon.json")
	metadata := RuntimeMetadata{
		PID: os.Getpid(), UDSSocket: filepath.Join(dir, "daemon.sock"),
		TCWireAddress: "127.0.0.1:54321", HTTPConsoleAddress: "127.0.0.1:54322",
		StartedAt: time.Now().UTC().Round(0),
	}
	if err := WriteRuntimeMetadata(path, metadata); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("metadata permissions: %v %v", info, err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var actual RuntimeMetadata
	if err = json.Unmarshal(content, &actual); err != nil || !reflect.DeepEqual(actual, metadata) {
		t.Fatalf("metadata did not round trip: %#v %v", actual, err)
	}
	for _, field := range []string{"pid", "uds_socket", "tc_wire_addr", "http_console_addr", "started_at"} {
		if !strings.Contains(string(content), `"`+field+`"`) {
			t.Fatalf("missing runtime JSON field %q: %s", field, content)
		}
	}
	if err = RemoveRuntimeMetadata(path, metadata.PID+1); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatalf("old daemon removed replacement metadata: %v", err)
	}
	if err = RemoveRuntimeMetadata(path, metadata.PID); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("matching owner metadata was not removed: %v", err)
	}
	if err = RemoveRuntimeMetadata(path, metadata.PID); err != nil {
		t.Fatalf("repeated cleanup must be idempotent: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("left temporary runtime metadata: %s", entry.Name())
		}
	}
}

func TestRuntimeMetadataConcurrentPublicationIsAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	initial := RuntimeMetadata{PID: 100, TCWireAddress: "127.0.0.1:10000"}
	if err := WriteRuntimeMetadata(path, initial); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			select {
			case <-done:
				return
			default:
			}
			content, err := os.ReadFile(path)
			var metadata RuntimeMetadata
			if err != nil {
				t.Error(err)
				return
			}
			if err = json.Unmarshal(content, &metadata); err != nil || metadata.PID < 100 || metadata.TCWireAddress == "" {
				t.Errorf("reader saw partial metadata: %q %v", content, err)
				return
			}
		}
	}()
	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func(writer int) {
			defer group.Done()
			for j := 0; j < 5; j++ {
				metadata := RuntimeMetadata{PID: 101 + writer*5 + j, TCWireAddress: "127.0.0.1:54321"}
				if err := WriteRuntimeMetadata(path, metadata); err != nil {
					t.Error(err)
				}
				// Cleanup from a different daemon must never delete the latest
				// complete publication, even when it races another writer.
				if err := RemoveRuntimeMetadata(path, 99); err != nil {
					t.Error(err)
				}
			}
		}(i)
	}
	group.Wait()
	close(done)
	<-readerDone
}

func TestRuntimeMetadataRejectsInvalidPIDAndMalformedCleanup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	if err := WriteRuntimeMetadata(path, RuntimeMetadata{}); err == nil {
		t.Fatal("invalid runtime PID accepted")
	}
	if err := RemoveRuntimeMetadata(path, 0); err == nil {
		t.Fatal("invalid cleanup PID accepted")
	}
	for _, content := range []string{`{"pid":1`, `{"pid":1} {"pid":2}`, `{"pid":1}` + strings.Repeat(" ", 64<<10)} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := RemoveRuntimeMetadata(path, 1); err == nil {
			t.Fatalf("cleanup accepted malformed metadata %q", content)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("malformed metadata was removed: %v", err)
		}
	}
}
