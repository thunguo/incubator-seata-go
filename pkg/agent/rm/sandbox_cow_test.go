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

package rm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

func sandboxWrite(t *testing.T, path string, data []byte, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}
func sandboxRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func sandboxGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = gitEnvironment(filepath.Join(dir, ".git"), filepath.Join(dir, ".git", "index"), dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}
func sandboxTreeDigest(t *testing.T, root string) string {
	t.Helper()
	hash := sha256.New()
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(hash, "%s:%o:", rel, info.Mode())
		if !e.IsDir() {
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			hash.Write(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", hash.Sum(nil))
}

func TestSandboxSnapshotRestoresBytesAndPreservesUserGit(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	shadow := filepath.Join(t.TempDir(), "private", "shadow")
	h := NewSandboxCoWHandler(shadow)
	sandboxGit(t, workspace, "init", "--quiet")
	tracked := filepath.Join(workspace, "tracked.txt")
	sandboxWrite(t, tracked, []byte("staged version\n"), 0644)
	sandboxGit(t, workspace, "add", "tracked.txt")
	sandboxWrite(t, tracked, []byte("unstaged original\n"), 0644)
	sandboxWrite(t, filepath.Join(workspace, "existing.tmp"), []byte("untracked original"), 0640)
	sandboxWrite(t, filepath.Join(workspace, "script.sh"), []byte("#!/bin/sh\nprintf original\n"), 0755)
	sandboxWrite(t, filepath.Join(workspace, "nested", "data"), []byte{0, 1, 2, 255, 13, 10}, 0644)
	if err := os.MkdirAll(filepath.Join(workspace, "empty", "deeper"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("existing.tmp", filepath.Join(workspace, "original-link")); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "nested-repo", ".git", "config"), []byte("private nested git"), 0600)
	sandboxWrite(t, filepath.Join(workspace, "nested-repo", "source.txt"), []byte("nested original"), 0644)
	beforeGit := sandboxTreeDigest(t, filepath.Join(workspace, ".git"))
	beforeIndex := sandboxRead(t, filepath.Join(workspace, ".git", "index"))
	started := time.Now()
	tree, files, err := h.CaptureSnapshot(ctx, "session-a", 1, workspace)
	if err != nil {
		t.Fatal(err)
	}
	captureElapsed := time.Since(started)
	started = time.Now()
	warmTree, _, err := h.CaptureSnapshot(ctx, "session-a", 2, workspace)
	if err != nil || warmTree != tree {
		t.Fatalf("warm snapshot: %v", err)
	}
	warmCaptureElapsed := time.Since(started)
	sandboxWrite(t, tracked, []byte("corrupted"), 0644)
	if err := os.Remove(filepath.Join(workspace, "existing.tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(workspace, "nested")); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "new", "temporary.txt"), []byte("remove me"), 0644)
	if err := os.RemoveAll(filepath.Join(workspace, "empty")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(workspace, "script.sh"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(workspace, "original-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("wrong", filepath.Join(workspace, "original-link")); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "nested-repo", "source.txt"), []byte("nested changed"), 0644)
	started = time.Now()
	if err := h.RestoreSnapshot(ctx, "session-a", 1, workspace, tree, files); err != nil {
		t.Fatal(err)
	}
	t.Logf("cold snapshot %s; warm snapshot %s; restore %s; files %d", captureElapsed, warmCaptureElapsed, time.Since(started), len(files))
	if string(sandboxRead(t, tracked)) != "unstaged original\n" {
		t.Fatal("tracked worktree was not restored")
	}
	if string(sandboxRead(t, filepath.Join(workspace, "existing.tmp"))) != "untracked original" {
		t.Fatal("original untracked file lost")
	}
	if !bytes.Equal(sandboxRead(t, filepath.Join(workspace, "nested", "data")), []byte{0, 1, 2, 255, 13, 10}) {
		t.Fatal("binary contents changed")
	}
	if _, err := os.Lstat(filepath.Join(workspace, "new")); !os.IsNotExist(err) {
		t.Fatal("new directory not cleaned", err)
	}
	if _, err := os.Stat(filepath.Join(workspace, "empty", "deeper")); err != nil {
		t.Fatal("empty directories lost", err)
	}
	target, err := os.Readlink(filepath.Join(workspace, "original-link"))
	if err != nil || target != "existing.tmp" {
		t.Fatalf("symlink: %s %v", target, err)
	}
	info, err := os.Stat(filepath.Join(workspace, "script.sh"))
	if err != nil || info.Mode().Perm()&0111 == 0 {
		t.Fatal("executable bit lost", err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "nested-repo", "source.txt"))) != "nested original" {
		t.Fatal("nested repo working tree not captured")
	}
	if beforeGit != sandboxTreeDigest(t, filepath.Join(workspace, ".git")) {
		t.Fatal("user .git changed")
	}
	if !bytes.Equal(beforeIndex, sandboxRead(t, filepath.Join(workspace, ".git", "index"))) {
		t.Fatal("user staged index changed")
	}
	if string(sandboxRead(t, filepath.Join(workspace, "nested-repo", ".git", "config"))) != "private nested git" {
		t.Fatal("nested .git changed")
	}
}
func TestSandboxSymlinkPostStateCannotEscape(t *testing.T) {
	ctx := context.Background()
	workspace := t.TempDir()
	outside := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	sandboxWrite(t, filepath.Join(workspace, "directory", "file"), []byte("original"), 0644)
	sandboxWrite(t, filepath.Join(outside, "file"), []byte("outside sentinel"), 0644)
	hash, files, err := h.CaptureSnapshot(ctx, "../../untrusted-session", 0, workspace)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(workspace, "directory")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace, "directory")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace, "new-escape")); err != nil {
		t.Fatal(err)
	}
	if err := h.RestoreSnapshot(ctx, "../../untrusted-session", 0, workspace, hash, files); err != nil {
		t.Fatal(err)
	}
	if string(sandboxRead(t, filepath.Join(outside, "file"))) != "outside sentinel" {
		t.Fatal("restore wrote outside workspace")
	}
	info, err := os.Lstat(filepath.Join(workspace, "directory"))
	if err != nil || !info.IsDir() {
		t.Fatal("directory symlink not safely replaced", err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "directory", "file"))) != "original" {
		t.Fatal("original not restored")
	}
	if _, err := os.Lstat(filepath.Join(workspace, "new-escape")); !os.IsNotExist(err) {
		t.Fatal("new symlink not removed")
	}
}

func TestSandboxRestoreReplacesPostExecutionDirectoriesWithOriginalFiles(t *testing.T) {
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	sandboxWrite(t, filepath.Join(workspace, "note"), []byte("original"), 0640)
	if err := os.Symlink("note", filepath.Join(workspace, "link")); err != nil {
		t.Fatal(err)
	}
	hash, files, err := h.CaptureSnapshot(context.Background(), "session", 0, workspace)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"note", "link"} {
		if err := os.Remove(filepath.Join(workspace, name)); err != nil {
			t.Fatal(err)
		}
		sandboxWrite(t, filepath.Join(workspace, name, "new", "file"), []byte("remove"), 0644)
	}
	if err := h.RestoreSnapshot(context.Background(), "session", 0, workspace, hash, files); err != nil {
		t.Fatal(err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "note"))) != "original" {
		t.Fatal("original file was not restored after directory replacement")
	}
	if target, err := os.Readlink(filepath.Join(workspace, "link")); err != nil || target != "note" {
		t.Fatalf("original link was not restored: %s %v", target, err)
	}
}
func TestSandboxProtectedMetadataAndHostGitEnvironment(t *testing.T) {
	workspace := t.TempDir()
	shadow := filepath.Join(workspace, ".seata-agent", "shadow")
	h := NewSandboxCoWHandler(shadow)
	sandboxGit(t, workspace, "init", "--quiet")
	sandboxWrite(t, filepath.Join(workspace, ".gitattributes"), []byte("*.txt text eol=crlf filter=hostile\n"), 0644)
	sandboxWrite(t, filepath.Join(workspace, "raw.txt"), []byte("original\r\nbytes\r\n"), 0644)
	sandboxWrite(t, filepath.Join(workspace, ".seata-agent", "secret"), []byte("preserved metadata"), 0600)
	sandboxWrite(t, filepath.Join(workspace, "nested", ".git", "config"), []byte("do not snapshot"), 0600)
	evilConfig := filepath.Join(t.TempDir(), "evil.config")
	marker := filepath.Join(t.TempDir(), "executed")
	sandboxWrite(t, evilConfig, []byte("[filter \"hostile\"]\n clean = touch "+marker+"\n"), 0600)
	t.Setenv("GIT_CONFIG_GLOBAL", evilConfig)
	t.Setenv("GIT_DIR", filepath.Join(workspace, ".git"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(workspace, ".git", "index"))
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.worktree")
	t.Setenv("GIT_CONFIG_VALUE_0", t.TempDir())
	hash, files, err := h.CaptureSnapshot(context.Background(), "session", 2, workspace)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if protectedSandboxPath(path) {
			t.Fatal("protected metadata captured", path)
		}
	}
	sandboxWrite(t, filepath.Join(workspace, "raw.txt"), []byte("changed"), 0644)
	sandboxWrite(t, filepath.Join(workspace, "new-directory", ".git", "config"), []byte("must survive"), 0600)
	sandboxWrite(t, filepath.Join(workspace, ".seata-agent", "new-secret"), []byte("private state"), 0600)
	if err := h.RestoreSnapshot(context.Background(), "session", 2, workspace, hash, files); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sandboxRead(t, filepath.Join(workspace, "raw.txt")), []byte("original\r\nbytes\r\n")) {
		t.Fatal("Git attributes changed raw bytes")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("host Git filter ran")
	}
	if string(sandboxRead(t, filepath.Join(workspace, "new-directory", ".git", "config"))) != "must survive" {
		t.Fatal("new protected Git metadata removed")
	}
	if string(sandboxRead(t, filepath.Join(workspace, ".seata-agent", "new-secret"))) != "private state" {
		t.Fatal("agent metadata removed")
	}
}
func TestSandboxCaptureIdempotencyAndManifestValidation(t *testing.T) {
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	sandboxWrite(t, filepath.Join(workspace, "a"), []byte("before"), 0644)
	hash, files, err := h.CaptureSnapshot(context.Background(), "session", 1, workspace)
	if err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "a"), []byte("after"), 0644)
	hash2, files2, err := h.CaptureSnapshot(context.Background(), "session", 1, workspace)
	if err != nil || hash2 != hash || !reflect.DeepEqual(files, files2) {
		t.Fatal("repeated capture overwrote checkpoint", err)
	}
	if err := h.RestoreSnapshot(context.Background(), "session", 1, workspace, hash, append(files, "../escape")); err == nil {
		t.Fatal("tampered file list accepted")
	}
	if err := h.RestoreSnapshot(context.Background(), "session", 1, workspace, "../../tree", files); err == nil {
		t.Fatal("tampered hash accepted")
	}
	if string(sandboxRead(t, filepath.Join(workspace, "a"))) != "after" {
		t.Fatal("invalid restore mutated workspace")
	}
	if err := h.RestoreSnapshot(context.Background(), "session", 1, workspace, hash, files); err != nil {
		t.Fatal(err)
	}
}
func TestSandboxLargeFilesAndUnusualNames(t *testing.T) {
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	large := bytes.Repeat([]byte{0, 1, 2, 255, 10, 13}, 400000)
	names := []string{"large.bin", "space and tab\t.txt", "newline\nfile"}
	for _, name := range names {
		data := []byte(name)
		if name == "large.bin" {
			data = large
		}
		sandboxWrite(t, filepath.Join(workspace, name), data, 0644)
	}
	hash, files, err := h.CaptureSnapshot(context.Background(), "session", 1, workspace)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(files, names) {
		t.Fatalf("paths %q wanted %q", files, names)
	}
	for _, name := range names {
		if err := os.Remove(filepath.Join(workspace, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.RestoreSnapshot(context.Background(), "session", 1, workspace, hash, files); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sandboxRead(t, filepath.Join(workspace, "large.bin")), large) {
		t.Fatal("large file changed")
	}
	for _, name := range names {
		if name != "large.bin" && string(sandboxRead(t, filepath.Join(workspace, name))) != name {
			t.Fatal("unusual filename damaged", name)
		}
	}
}
func TestSandboxPreparePersistsSnapshot(t *testing.T) {
	workspace := t.TempDir()
	s, err := store.Open(filepath.Join(t.TempDir(), "agent.db"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	h.SetStore(s)
	sandboxWrite(t, filepath.Join(workspace, "a"), []byte("original"), 0644)
	req := &agenttxpb.ToolPreExecuteRequest{Xid: "xid", SessionId: "session", StepIndex: 1, ToolName: "edit", Level: agenttxpb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW, IdempotencyKey: "edit-1", WorkspaceDir: workspace}
	result, err := s.PrepareBranchExecution(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Prepare(context.Background(), result.Record); err != nil {
		t.Fatal(err)
	}
	record, err := s.GetBranch("xid", "edit-1")
	if err != nil {
		t.Fatal(err)
	}
	if record.SnapshotHash == "" || len(record.PreExistingFiles) != 1 {
		t.Fatalf("snapshot not durable %+v", record)
	}
	sandboxWrite(t, filepath.Join(workspace, "a"), []byte("changed"), 0644)
	if err := h.Restore(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "a"))) != "original" {
		t.Fatal("prepare/restore failed")
	}
}

func TestSandboxNativeObjectsAndIndexMatchGit(t *testing.T) {
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	for _, name := range []string{"a.b", "a/z", "a0", "z/space and tab\t.txt", "newline\nfile"} {
		sandboxWrite(t, filepath.Join(workspace, name), []byte(name), 0644)
	}
	if err := os.Symlink("a.b", filepath.Join(workspace, "symlink")); err != nil {
		t.Fatal(err)
	}
	hash, files, err := h.CaptureSnapshot(context.Background(), "session", 1, workspace)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := canonicalWorkspace(workspace)
	if err != nil {
		t.Fatal(err)
	}
	repo, index, _, err := h.paths("session", 1, canonical)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := runSandboxGit(context.Background(), repo, index, canonical, nil, "write-tree")
	if err != nil {
		t.Fatal("native index not readable by Git", err)
	}
	if strings.TrimSpace(string(tree)) != hash {
		t.Fatalf("native tree differs from git write-tree: %s vs %s", hash, tree)
	}
	listed, err := runSandboxGit(context.Background(), repo, index, canonical, nil, "ls-files", "-z")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, name := range bytes.Split(listed, []byte{0}) {
		if len(name) > 0 {
			paths = append(paths, string(name))
		}
	}
	sort.Strings(paths)
	if !reflect.DeepEqual(paths, files) {
		t.Fatalf("native index filenames differ: %q vs %q", paths, files)
	}
	raw, err := runSandboxGit(context.Background(), repo, index, canonical, nil, "ls-tree", "-r", "-z", hash)
	if err != nil {
		t.Fatal(err)
	}
	gitEntries, err := parseSnapshotEntries(raw)
	if err != nil {
		t.Fatal(err)
	}
	nativeEntries, err := readSandboxTree(repo, hash)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gitEntries, nativeEntries) {
		t.Fatalf("native tree differs from Git: %+v %+v", gitEntries, nativeEntries)
	}
	if _, err := runSandboxGit(context.Background(), repo, index, canonical, nil, "fsck", "--no-reflogs", "--no-dangling"); err != nil {
		t.Fatal("native repository failed Git integrity validation", err)
	}
}

func TestSandboxNativeInitializationDoesNotRequireGitProcess(t *testing.T) {
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	data := []byte("a durable snapshot without executable startup\n")
	sandboxWrite(t, filepath.Join(workspace, "note"), data, 0640)
	// A private snapshot uses native objects and index encoding, so an empty
	// executable search path must not prevent initial capture or later restore.
	t.Setenv("PATH", t.TempDir())
	hash, files, err := h.CaptureSnapshot(context.Background(), "session", 0, workspace)
	if err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "note"), []byte("changed"), 0640)
	if err := h.RestoreSnapshot(context.Background(), "session", 0, workspace, hash, files); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sandboxRead(t, filepath.Join(workspace, "note")), data) {
		t.Fatal("native repository did not restore the captured bytes")
	}
}

func TestSandboxNativeInitializationRepairsInterruptedLayout(t *testing.T) {
	for _, missing := range []string{"HEAD", "objects", "refs"} {
		t.Run(missing, func(t *testing.T) {
			repo, err := canonicalWorkspace(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := ensureShadowRepo(context.Background(), repo); err != nil {
				t.Fatal(err)
			}
			// Simulate the older interrupted initialization order: config is
			// present, but a required directory or the HEAD rename was lost.
			if err := os.Remove(filepath.Join(repo, missing)); err != nil {
				t.Fatal(err)
			}
			if err := ensureShadowRepo(context.Background(), repo); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"objects", "refs"} {
				info, err := os.Lstat(filepath.Join(repo, name))
				if err != nil || !info.IsDir() {
					t.Fatalf("required physical directory %s was not repaired: %v", name, err)
				}
			}
			if string(sandboxRead(t, filepath.Join(repo, "HEAD"))) != "ref: refs/heads/main\n" {
				t.Fatal("HEAD was not repaired")
			}
			if _, err := runSandboxGit(context.Background(), repo, filepath.Join(repo, "index"), t.TempDir(), nil, "fsck", "--no-reflogs"); err != nil {
				t.Fatal("repaired initialization is not a valid Git repository", err)
			}
		})
	}
}

func TestSandboxNativeInitializationRejectsSymlinkLayout(t *testing.T) {
	for _, name := range []string{"HEAD", "objects", "refs"} {
		t.Run(name, func(t *testing.T) {
			repo, err := canonicalWorkspace(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := ensureShadowRepo(context.Background(), repo); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(repo, name)); err != nil {
				t.Fatal(err)
			}
			outside := t.TempDir()
			sandboxWrite(t, filepath.Join(outside, "sentinel"), []byte("outside"), 0600)
			if err := os.Symlink(outside, filepath.Join(repo, name)); err != nil {
				t.Fatal(err)
			}
			if err := ensureShadowRepo(context.Background(), repo); err == nil {
				t.Fatal("symlink in shadow repository layout accepted")
			}
			if string(sandboxRead(t, filepath.Join(outside, "sentinel"))) != "outside" {
				t.Fatal("initialization changed the symlink target")
			}
		})
	}
}

func TestSandboxConcurrentWorkspaceCompressionIsolation(t *testing.T) {
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	for worker := 0; worker < 4; worker++ {
		worker := worker
		t.Run(fmt.Sprintf("workspace-%d", worker), func(t *testing.T) {
			t.Parallel()
			workspace := t.TempDir()
			originals := map[string][]byte{}
			for file := 0; file < 3; file++ {
				name := fmt.Sprintf("file-%d", file)
				originals[name] = bytes.Repeat([]byte{byte(worker), byte(file), 0, 255}, 2048)
				sandboxWrite(t, filepath.Join(workspace, name), originals[name], 0644)
			}
			hash, files, err := h.CaptureSnapshot(context.Background(), "session", 0, workspace)
			if err != nil {
				t.Fatal(err)
			}
			for name := range originals {
				sandboxWrite(t, filepath.Join(workspace, name), []byte("changed"), 0644)
			}
			if err := h.RestoreSnapshot(context.Background(), "session", 0, workspace, hash, files); err != nil {
				t.Fatal(err)
			}
			for name, data := range originals {
				if !bytes.Equal(sandboxRead(t, filepath.Join(workspace, name)), data) {
					t.Fatal("compressed bytes leaked between workspace snapshots", name)
				}
			}
		})
	}
}

// BenchmarkSandboxSnapshot measures a complete durable checkpoint rather than
// an idempotent lookup. Cold uses a new object database; Warm reuses verified
// immutable objects but creates a new index, ref, and manifest on every step.
func BenchmarkSandboxSnapshot(b *testing.B) {
	for _, operation := range []string{"Cold", "Warm", "Restore"} {
		b.Run(operation, func(b *testing.B) {
			workspace := b.TempDir()
			h := NewSandboxCoWHandler(filepath.Join(b.TempDir(), "shadow"))
			const fileCount = 6
			const fileSize = 4096
			for i := 0; i < fileCount; i++ {
				name := filepath.Join(workspace, fmt.Sprintf("directory-%d", i/2), fmt.Sprintf("file-%d", i))
				if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
					b.Fatal(err)
				}
				data := bytes.Repeat([]byte{byte(i), 0, '\n', 255}, fileSize/4)
				if err := os.WriteFile(name, data, 0644); err != nil {
					b.Fatal(err)
				}
			}
			ctx := context.Background()
			var hash string
			var files []string
			if operation != "Cold" {
				var err error
				hash, files, err = h.CaptureSnapshot(ctx, "benchmark", 0, workspace)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			b.SetBytes(fileCount * fileSize)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if operation == "Restore" {
					b.StopTimer()
					for _, relative := range files {
						if err := os.WriteFile(filepath.Join(workspace, relative), []byte("changed"), 0644); err != nil {
							b.Fatal(err)
						}
					}
					b.StartTimer()
					if err := h.RestoreSnapshot(ctx, "benchmark", 0, workspace, hash, files); err != nil {
						b.Fatal(err)
					}
					continue
				}
				session := "benchmark"
				if operation == "Cold" {
					session = fmt.Sprintf("cold-%d", i)
				}
				if _, _, err := h.CaptureSnapshot(ctx, session, int32(i+1), workspace); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
