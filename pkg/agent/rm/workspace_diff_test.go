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
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

func workspaceBranch(t *testing.T, s *store.Store, xid, key, workspace string, step int32) *store.BranchControlRecord {
	t.Helper()
	result, err := s.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: xid, SessionId: "diff-session", StepIndex: step, ToolName: "edit_file", IdempotencyKey: key, Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SANDBOX_COW, WorkspaceDir: workspace, ForwardArgsJson: `{}`})
	if err != nil {
		t.Fatal(err)
	}
	return result.Record
}
func workspaceStatus(t *testing.T, s *store.Store, record *store.BranchControlRecord, status taxonomy.BranchPhaseStatus) {
	t.Helper()
	if err := s.UpdateBranch(record.XID, record.IdempotencyKey, func(b *store.BranchControlRecord) error { b.Status = status; return nil }); err != nil {
		t.Fatal(err)
	}
}
func applyWorkspacePatch(t *testing.T, workspace, patch string, check bool) {
	t.Helper()
	args := []string{"apply"}
	if check {
		args = append(args, "--check")
	}
	args = append(args, "-")
	command := exec.Command("git", args...)
	command.Dir = workspace
	command.Env = gitEnvironment(filepath.Join(workspace, ".git"), filepath.Join(workspace, ".git", "index"), workspace)
	command.Stdin = strings.NewReader(patch)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("real git apply %v: %v\n%s\nPATCH:\n%s", args, err, output, patch)
	}
}

func TestWorkspaceDiffNativeU3PatchAppliesWithGit(t *testing.T) {
	ctx := context.Background()
	s := handlerStore(t)
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	h.SetStore(s)
	sandboxGit(t, workspace, "init", "--quiet")
	sandboxWrite(t, filepath.Join(workspace, "file.txt"), []byte("one\ntwo\nthree\nfour\nfive\nsix\nseven\n"), 0644)
	sandboxWrite(t, filepath.Join(workspace, "no-newline"), []byte("old"), 0644)
	sandboxWrite(t, filepath.Join(workspace, "delete.txt"), []byte("remove me\n"), 0644)
	sandboxWrite(t, filepath.Join(workspace, "script.sh"), []byte("#!/bin/sh\nexit 0\n"), 0644)
	if err := os.Symlink("file.txt", filepath.Join(workspace, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file.txt", filepath.Join(workspace, "type-change")); err != nil {
		t.Fatal(err)
	}
	record := workspaceBranch(t, s, "diff", "edit", workspace, 0)
	if err := h.Prepare(ctx, record); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "file.txt"), []byte("one\nTWO\nthree\nfour\nfive\nsix\nseven\n"), 0644)
	sandboxWrite(t, filepath.Join(workspace, "no-newline"), []byte("new"), 0644)
	added := "new space \" résumé.txt"
	sandboxWrite(t, filepath.Join(workspace, added), []byte("added\n"), 0644)
	if err := os.Remove(filepath.Join(workspace, "delete.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(workspace, "script.sh"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(workspace, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing-target", filepath.Join(workspace, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(workspace, "type-change")); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "type-change"), []byte("now regular\n"), 0644)
	if err := h.Finalize(ctx, record); err != nil {
		t.Fatal(err)
	}
	diff, err := h.ComputeWorkspaceDiff(ctx, record)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Truncated || !reflect.DeepEqual(diff.AddedFiles, []string{added}) || !reflect.DeepEqual(diff.DeletedFiles, []string{"delete.txt"}) || len(diff.ModifiedFiles) != 5 {
		t.Fatalf("wrong audit: %+v", diff)
	}
	if !strings.Contains(diff.UnifiedDiff, "old mode 100644\nnew mode 100755") || !strings.Contains(diff.UnifiedDiff, `\ No newline at end of file`) {
		t.Fatalf("missing modes/newline markers:\n%s", diff.UnifiedDiff)
	}
	if err := h.Restore(ctx, record); err != nil {
		t.Fatal(err)
	}
	applyWorkspacePatch(t, workspace, diff.UnifiedDiff, true)
	applyWorkspacePatch(t, workspace, diff.UnifiedDiff, false)
	if string(sandboxRead(t, filepath.Join(workspace, "file.txt"))) != "one\nTWO\nthree\nfour\nfive\nsix\nseven\n" || string(sandboxRead(t, filepath.Join(workspace, "no-newline"))) != "new" {
		t.Fatal("applied text differs")
	}
	if target, err := os.Readlink(filepath.Join(workspace, "link")); err != nil || target != "missing-target" {
		t.Fatalf("symlink patch: %s %v", target, err)
	}
	if info, err := os.Stat(filepath.Join(workspace, "script.sh")); err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("mode patch: %v %v", info, err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "type-change"))) != "now regular\n" {
		t.Fatal("type change patch failed")
	}
	originalAudit := record.WorkspaceDiffJSON
	originalAfter := record.AfterTreeHash
	sandboxWrite(t, filepath.Join(workspace, "file.txt"), []byte("later unrelated change"), 0644)
	if err := h.Finalize(ctx, record); err != nil || record.WorkspaceDiffJSON != originalAudit || record.AfterTreeHash != originalAfter {
		t.Fatalf("duplicate post rewrote observed outcome: %v", err)
	}
	escapedAdded, _ := json.Marshal([]string{added})
	if !strings.Contains(FormatWorkspaceRollbackSummary(record), "removed untracked: "+string(escapedAdded)) {
		t.Fatal("rewind summary lost changed files")
	}
}

func TestWorkspaceDiffSameStepLIFORestartAndTerminalGC(t *testing.T) {
	ctx := context.Background()
	s := handlerStore(t)
	workspace := t.TempDir()
	shadow := filepath.Join(t.TempDir(), "shadow")
	h := NewSandboxCoWHandler(shadow)
	h.SetStore(s)
	sandboxWrite(t, filepath.Join(workspace, "value"), []byte("zero"), 0644)
	first := workspaceBranch(t, s, "same-tx", "first", workspace, 0)
	if err := h.Prepare(ctx, first); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "value"), []byte("one"), 0644)
	if err := h.Finalize(ctx, first); err != nil {
		t.Fatal(err)
	}
	workspaceStatus(t, s, first, taxonomy.StatusTried)
	second := workspaceBranch(t, s, "same-tx", "second", workspace, 0)
	if err := h.Prepare(ctx, second); err != nil {
		t.Fatal(err)
	}
	if first.SnapshotIdentity == second.SnapshotIdentity || first.SnapshotHash == second.SnapshotHash {
		t.Fatal("same-step branch checkpoint collided")
	}
	sandboxWrite(t, filepath.Join(workspace, "value"), []byte("two"), 0644)
	if err := h.Finalize(ctx, second); err != nil {
		t.Fatal(err)
	}
	if err := h.CleanupBranchArtifacts(ctx, second); err == nil {
		t.Fatal("cleaned nonterminal snapshot")
	}
	workspaceStatus(t, s, second, taxonomy.StatusRollbacking)
	if err := h.Restore(ctx, second); err != nil {
		t.Fatal(err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "value"))) != "one" {
		t.Fatal("LIFO second branch restored wrong checkpoint")
	}
	workspaceStatus(t, s, second, taxonomy.StatusRollbacked)
	if err := h.CleanupBranchArtifacts(ctx, second); err != nil {
		t.Fatal(err)
	}
	physical, err := canonicalWorkspace(workspace)
	if err != nil {
		t.Fatal(err)
	}
	repo, _, _, err := h.paths(first.SessionID, first.StepIndex, physical)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readSandboxTree(repo, first.SnapshotHash); err != nil {
		t.Fatalf("GC deleted live earlier checkpoint: %v", err)
	}
	path := s.DB().Path()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path, bytes.Repeat([]byte{12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	h = NewSandboxCoWHandler(shadow)
	h.SetStore(reopened)
	recovered, err := reopened.GetBranch(first.XID, first.IdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	workspaceStatus(t, reopened, recovered, taxonomy.StatusRollbacking)
	if err := h.Restore(ctx, recovered); err != nil {
		t.Fatal(err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "value"))) != "zero" {
		t.Fatal("restart lost earlier LIFO checkpoint")
	}
	workspaceStatus(t, reopened, recovered, taxonomy.StatusRollbacked)
	if err := h.CleanupBranchArtifacts(ctx, recovered); err != nil {
		t.Fatal(err)
	}
	if err := h.CleanupBranchArtifacts(ctx, recovered); err != nil {
		t.Fatalf("terminal cleanup is not idempotent: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(repo, "objects"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("unreferenced shadow objects retained: %v %v", entries, err)
	}
	entries, err = os.ReadDir(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "index_branch_") || strings.HasPrefix(entry.Name(), "snapshot_branch_") {
			t.Fatalf("terminal temporary artifact retained: %s", entry.Name())
		}
	}
	diff, err := h.ComputeWorkspaceDiff(ctx, recovered)
	if err != nil || diff.BeforeTreeHash != first.SnapshotHash {
		t.Fatalf("GC erased persistent audit: %+v %v", diff, err)
	}
}

func TestWorkspaceDiffBinaryBoundsAndNoGitDependency(t *testing.T) {
	ctx := context.Background()
	s := handlerStore(t)
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	h.SetStore(s)
	sandboxWrite(t, filepath.Join(workspace, "binary"), []byte{0, 1, 2, 3}, 0644)
	sandboxWrite(t, filepath.Join(workspace, "large.txt"), []byte("before\n"), 0644)
	record := workspaceBranch(t, s, "limits", "known-failed-tool", workspace, 4)
	t.Setenv("PATH", t.TempDir())
	if err := h.Prepare(ctx, record); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "binary"), []byte{0, 5, 6, 7}, 0644)
	var large strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&large, "new content row %04d %s\n", i, strings.Repeat("x", 32))
	}
	sandboxWrite(t, filepath.Join(workspace, "large.txt"), []byte(large.String()), 0644)
	if err := h.Finalize(ctx, record); err != nil {
		t.Fatal(err)
	}
	diff, err := h.ComputeWorkspaceDiff(ctx, record)
	if err != nil {
		t.Fatal(err)
	}
	if !diff.Truncated || len(diff.UnifiedDiff) > maxWorkspaceDiffBytes || !strings.Contains(diff.UnifiedDiff, "SEATA_DIFF_TRUNCATED") || !reflect.DeepEqual(diff.BinaryFiles, []string{"binary"}) {
		t.Fatalf("binary/bounded diff evidence: bytes=%d %+v", len(diff.UnifiedDiff), diff)
	}
	if err := h.Restore(ctx, record); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sandboxRead(t, filepath.Join(workspace, "binary")), []byte{0, 1, 2, 3}) || string(sandboxRead(t, filepath.Join(workspace, "large.txt"))) != "before\n" {
		t.Fatal("audit truncation weakened full restore")
	}
}

func TestWorkspaceDiffLegacyCheckpointStillRestores(t *testing.T) {
	ctx := context.Background()
	s := handlerStore(t)
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	h.SetStore(s)
	sandboxWrite(t, filepath.Join(workspace, "file"), []byte("before"), 0755)
	record := workspaceBranch(t, s, "legacy", "checkpoint", workspace, 1)
	hash, files, err := h.CaptureSnapshot(ctx, record.SessionID, record.StepIndex, workspace)
	if err != nil {
		t.Fatal(err)
	}
	record.SnapshotHash = hash
	record.PreExistingFiles = files
	if err := s.UpdateBranch(record.XID, record.IdempotencyKey, func(b *store.BranchControlRecord) error {
		b.SnapshotHash = hash
		b.PreExistingFiles = files
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "file"), []byte("after"), 0755)
	if err := h.Finalize(ctx, record); err != nil {
		t.Fatal(err)
	}
	if err := h.Restore(ctx, record); err != nil {
		t.Fatal(err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "file"))) != "before" {
		t.Fatal("legacy manifest fallback lost compatibility")
	}
	var summary WorkspaceDiffSummary
	if err := json.Unmarshal([]byte(record.WorkspaceDiffJSON), &summary); err != nil || len(summary.ModifiedFiles) != 1 {
		t.Fatalf("legacy diff failed: %+v %v", summary, err)
	}
}

func TestWorkspaceDiffCrossTransactionSameStepCleanupKeepsLiveSnapshot(t *testing.T) {
	ctx := context.Background()
	s := handlerStore(t)
	workspace := t.TempDir()
	h := NewSandboxCoWHandler(filepath.Join(t.TempDir(), "shadow"))
	h.SetStore(s)
	sandboxWrite(t, filepath.Join(workspace, "value"), []byte("initial"), 0644)
	first := workspaceBranch(t, s, "first-xid", "edit", workspace, 0)
	if err := h.Prepare(ctx, first); err != nil {
		t.Fatal(err)
	}
	sandboxWrite(t, filepath.Join(workspace, "value"), []byte("first committed"), 0644)
	if err := h.Finalize(ctx, first); err != nil {
		t.Fatal(err)
	}
	workspaceStatus(t, s, first, taxonomy.StatusTried)
	workspaceStatus(t, s, first, taxonomy.StatusCommitting)
	workspaceStatus(t, s, first, taxonomy.StatusCommitted)
	// Simulate the recoverable window after terminal persistence but before
	// cleanup, while the same session starts a new transaction at step zero.
	second := workspaceBranch(t, s, "second-xid", "edit", workspace, 0)
	if err := h.Prepare(ctx, second); err != nil {
		t.Fatal(err)
	}
	if second.SnapshotIdentity == first.SnapshotIdentity || second.SnapshotHash != first.AfterTreeHash {
		t.Fatal("cross-transaction checkpoint reused stale step identity")
	}
	sandboxWrite(t, filepath.Join(workspace, "value"), []byte("second changed"), 0644)
	if err := h.CleanupBranchArtifacts(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := h.Restore(ctx, second); err != nil {
		t.Fatalf("old transaction cleanup erased new checkpoint: %v", err)
	}
	if string(sandboxRead(t, filepath.Join(workspace, "value"))) != "first committed" {
		t.Fatal("restored the previous transaction's original state")
	}
}
