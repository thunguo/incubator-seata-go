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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/pmezard/go-difflib/difflib"
	"golang.org/x/sys/unix"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

const maxWorkspaceDiffBytes = 64 << 10
const maxWorkspaceTextBytes = 2 << 20
const maxWorkspaceDiffLines = 4096

type WorkspaceDiffSummary struct {
	BeforeTreeHash   string   `json:"before_tree_hash"`
	AfterTreeHash    string   `json:"after_tree_hash"`
	ModifiedFiles    []string `json:"modified_files"`
	AddedFiles       []string `json:"added_files"`
	DeletedFiles     []string `json:"deleted_files"`
	BinaryFiles      []string `json:"binary_files,omitempty"`
	UnifiedDiff      string   `json:"unified_diff"`
	Truncated        bool     `json:"truncated"`
	TruncationReason string   `json:"truncation_reason,omitempty"`
}

func validSnapshotIdentity(identity string) bool {
	if identity == "" || len(identity) > 128 {
		return false
	}
	for _, c := range identity {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func branchSnapshotIdentity(record *store.BranchControlRecord) (string, error) {
	if record == nil || record.XID == "" || record.BranchID <= 0 {
		return "", errors.New("snapshot requires durable XID and branch ID")
	}
	encoded, _ := json.Marshal([]any{record.XID, record.BranchID})
	return fmt.Sprintf("branch_%x", sha256.Sum256(encoded)), nil
}

func recordSnapshotPhase(record *store.BranchControlRecord, phase string) (string, error) {
	if record.SnapshotIdentity == "" {
		return "", nil
	}
	expected, err := branchSnapshotIdentity(record)
	if err != nil {
		return "", err
	}
	if record.SnapshotIdentity != expected {
		return "", errors.New("snapshot branch identity mismatch")
	}
	return expected + "_" + phase, nil
}

func (h *SandboxCoWHandler) snapshotPaths(session string, step int32, workspace, identity string) (string, string, string, error) {
	repo, index, manifest, err := h.paths(session, step, workspace)
	if err != nil || identity == "" {
		return repo, index, manifest, err
	}
	if !validSnapshotIdentity(identity) {
		return "", "", "", errors.New("invalid snapshot identity")
	}
	return repo, filepath.Join(repo, "index_"+identity), filepath.Join(repo, "snapshot_"+identity+".json"), nil
}

// All captures, restores, diffs and pruning share this stable repository inode,
// including independent handler instances and cooperating daemon processes.
func lockSandboxRepository(repo string) (func(), error) {
	path := filepath.Join(repo, ".snapshot.lock")
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		file.Close()
		return nil, errors.New("snapshot lock must be an owned regular file with a single link")
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		file.Close()
		return nil, err
	}
	return func() { _ = unix.Flock(fd, unix.LOCK_UN); _ = file.Close() }, nil
}

func (h *SandboxCoWHandler) snapshotStore() *store.Store {
	h.storeMu.RLock()
	defer h.storeMu.RUnlock()
	return h.store
}

// Finalize preserves the observed post-execution tree for a known physical
// outcome, whether the tool succeeded or failed. Cached audit data is immutable.
func (h *SandboxCoWHandler) Finalize(ctx context.Context, record *store.BranchControlRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if record == nil || record.Request == nil {
		return errors.New("workspace finalization requires branch request")
	}
	s := h.snapshotStore()
	if s == nil {
		return errors.New("workspace finalization requires store")
	}
	current, err := s.GetBranch(record.XID, record.IdempotencyKey)
	if err != nil {
		return err
	}
	if current.BranchID != record.BranchID || current.Level != taxonomy.L2SandboxCoW || current.Request == nil {
		return errors.New("workspace finalization branch mismatch")
	}
	if current.AfterTreeHash != "" && current.WorkspaceDiffJSON != "" {
		record.AfterTreeHash = current.AfterTreeHash
		record.WorkspaceDiffJSON = current.WorkspaceDiffJSON
		return nil
	}
	if current.Status != taxonomy.StatusTrying && current.Status != taxonomy.StatusTried && current.Status != taxonomy.StatusTryFailed {
		return errors.New("cannot capture a workspace after rollback or commit has started")
	}
	identity, err := branchSnapshotIdentity(current)
	if err != nil {
		return err
	}
	after, _, err := h.captureNamedSnapshot(ctx, current.SessionID, current.StepIndex, current.Request.WorkspaceDir, identity+"_after")
	if err != nil {
		return err
	}
	current.AfterTreeHash = after
	diff, err := h.ComputeWorkspaceDiff(ctx, current)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(diff)
	if err != nil {
		return err
	}
	if err := s.UpdateBranch(current.XID, current.IdempotencyKey, func(stored *store.BranchControlRecord) error {
		if stored.WorkspaceDiffJSON != "" {
			if stored.AfterTreeHash != after || stored.WorkspaceDiffJSON != string(encoded) {
				return errors.New("workspace finalization conflicts with immutable audit data")
			}
			return nil
		}
		if stored.Status != taxonomy.StatusTrying && stored.Status != taxonomy.StatusTried && stored.Status != taxonomy.StatusTryFailed {
			return errors.New("workspace outcome became terminal during finalization")
		}
		stored.AfterTreeHash = after
		stored.WorkspaceDiffJSON = string(encoded)
		return nil
	}); err != nil {
		return err
	}
	record.AfterTreeHash = after
	record.WorkspaceDiffJSON = string(encoded)
	return nil
}

// ComputeWorkspaceDiff renders native immutable Git trees without requiring a
// Git executable. Persisted summaries remain readable after terminal object GC.
func (h *SandboxCoWHandler) ComputeWorkspaceDiff(ctx context.Context, record *store.BranchControlRecord) (*WorkspaceDiffSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if record == nil || record.Request == nil {
		return nil, errors.New("workspace diff requires branch request")
	}
	if record.WorkspaceDiffJSON != "" {
		var cached WorkspaceDiffSummary
		if err := json.Unmarshal([]byte(record.WorkspaceDiffJSON), &cached); err != nil {
			return nil, err
		}
		if cached.BeforeTreeHash != record.SnapshotHash || cached.AfterTreeHash != record.AfterTreeHash {
			return nil, errors.New("workspace audit tree identity mismatch")
		}
		return &cached, nil
	}
	workspace, err := canonicalWorkspace(record.Request.WorkspaceDir)
	if err != nil {
		return nil, err
	}
	unlock := h.lock(workspace)
	defer unlock()
	identity, err := recordSnapshotPhase(record, "before")
	if err != nil {
		return nil, err
	}
	repo, _, manifestPath, err := h.snapshotPaths(record.SessionID, record.StepIndex, workspace, identity)
	if err != nil {
		return nil, err
	}
	release, err := lockSandboxRepository(repo)
	if err != nil {
		return nil, err
	}
	defer release()
	manifest, err := readSandboxManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	if err := validateSandboxManifest(manifest, workspace, record.SnapshotHash, record.PreExistingFiles); err != nil {
		return nil, err
	}
	before, err := readSandboxTree(repo, record.SnapshotHash)
	if err != nil {
		return nil, err
	}
	after, err := readSandboxTree(repo, record.AfterTreeHash)
	if err != nil {
		return nil, err
	}
	previous := make(map[string]snapshotEntry)
	next := make(map[string]snapshotEntry)
	names := make(map[string]bool)
	for _, entry := range before {
		previous[entry.path] = entry
		names[entry.path] = true
	}
	for _, entry := range after {
		next[entry.path] = entry
		names[entry.path] = true
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	summary := &WorkspaceDiffSummary{BeforeTreeHash: record.SnapshotHash, AfterTreeHash: record.AfterTreeHash, ModifiedFiles: []string{}, AddedFiles: []string{}, DeletedFiles: []string{}}
	var patch strings.Builder
	for _, name := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		old, hadOld := previous[name]
		fresh, hasNew := next[name]
		if hadOld && hasNew && old.object == fresh.object && old.mode == fresh.mode {
			continue
		}
		switch {
		case !hadOld:
			summary.AddedFiles = append(summary.AddedFiles, name)
		case !hasNew:
			summary.DeletedFiles = append(summary.DeletedFiles, name)
		default:
			summary.ModifiedFiles = append(summary.ModifiedFiles, name)
		}
		if patch.Len() >= maxWorkspaceDiffBytes-128 {
			summary.Truncated = true
			summary.TruncationReason = "Unified diff exceeds 64 KiB audit limit"
			continue
		}
		changes := [][2]snapshotEntry{{old, fresh}}
		if hadOld && hasNew && (old.mode == "120000") != (fresh.mode == "120000") {
			changes = [][2]snapshotEntry{{old, {}}, {{}, fresh}}
		}
		for _, change := range changes {
			text, binary, omitted, err := renderWorkspaceFileDiff(repo, name, change[0], change[1])
			if err != nil {
				return nil, err
			}
			if binary {
				summary.BinaryFiles = append(summary.BinaryFiles, name)
			}
			if omitted {
				summary.Truncated = true
				summary.TruncationReason = "Text diff omitted for file exceeding bounded text or line limits"
			}
			available := maxWorkspaceDiffBytes - 128 - patch.Len()
			if len(text) > available {
				text = text[:available]
				for !utf8.ValidString(text) {
					text = text[:len(text)-1]
				}
				summary.Truncated = true
				summary.TruncationReason = "Unified diff exceeds 64 KiB audit limit"
			}
			patch.WriteString(text)
		}
	}
	if summary.Truncated {
		patch.WriteString("\n[SEATA_DIFF_TRUNCATED: " + summary.TruncationReason + "]\n")
	}
	summary.UnifiedDiff = patch.String()
	return summary, nil
}

func quotedGitPath(path string) string {
	var result strings.Builder
	result.WriteByte('"')
	for _, c := range []byte(path) {
		switch c {
		case '\\', '"':
			result.WriteByte('\\')
			result.WriteByte(c)
		case '\n':
			result.WriteString(`\n`)
		case '\r':
			result.WriteString(`\r`)
		case '\t':
			result.WriteString(`\t`)
		default:
			if c < 32 || c >= 127 {
				fmt.Fprintf(&result, "\\%03o", c)
			} else {
				result.WriteByte(c)
			}
		}
	}
	result.WriteByte('"')
	return result.String()
}

func patchLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	lines := strings.SplitAfter(string(data), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
func patchRange(start, end int) string {
	count := end - start
	if count == 0 {
		return fmt.Sprintf("%d,0", start)
	}
	if count == 1 {
		return strconv.Itoa(start + 1)
	}
	return fmt.Sprintf("%d,%d", start+1, count)
}

func renderWorkspaceFileDiff(repo, name string, old, next snapshotEntry) (string, bool, bool, error) {
	var before, after []byte
	var err error
	if old.object != "" {
		before, err = readSandboxObject(repo, "blob", old.object)
		if err != nil {
			return "", false, false, err
		}
	}
	if next.object != "" {
		after, err = readSandboxObject(repo, "blob", next.object)
		if err != nil {
			return "", false, false, err
		}
	}
	from, to := quotedGitPath("a/"+filepath.ToSlash(name)), quotedGitPath("b/"+filepath.ToSlash(name))
	var patch strings.Builder
	fmt.Fprintf(&patch, "diff --git %s %s\n", from, to)
	switch {
	case old.object == "":
		fmt.Fprintf(&patch, "new file mode %s\n", next.mode)
	case next.object == "":
		fmt.Fprintf(&patch, "deleted file mode %s\n", old.mode)
	case old.mode != next.mode:
		fmt.Fprintf(&patch, "old mode %s\nnew mode %s\n", old.mode, next.mode)
	}
	oldID, newID := old.object, next.object
	if oldID == "" {
		oldID = strings.Repeat("0", 40)
	}
	if newID == "" {
		newID = strings.Repeat("0", 40)
	}
	fmt.Fprintf(&patch, "index %s..%s", oldID, newID)
	if old.mode != "" && old.mode == next.mode {
		fmt.Fprintf(&patch, " %s", old.mode)
	}
	patch.WriteByte('\n')
	if bytes.IndexByte(before, 0) >= 0 || bytes.IndexByte(after, 0) >= 0 || !utf8.Valid(before) || !utf8.Valid(after) {
		fmt.Fprintf(&patch, "Binary files %s and %s differ\n", from, to)
		return patch.String(), true, false, nil
	}
	if bytes.Equal(before, after) {
		return patch.String(), false, false, nil
	}
	a, b := patchLines(before), patchLines(after)
	if len(before) > maxWorkspaceTextBytes || len(after) > maxWorkspaceTextBytes || len(a)+len(b) > maxWorkspaceDiffLines {
		patch.WriteString("[SEATA_TEXT_DIFF_OMITTED: file exceeds text comparison limits]\n")
		return patch.String(), false, true, nil
	}
	if old.object == "" {
		from = "/dev/null"
	}
	if next.object == "" {
		to = "/dev/null"
	}
	fmt.Fprintf(&patch, "--- %s\n+++ %s\n", from, to)
	line := func(prefix byte, text string) {
		patch.WriteByte(prefix)
		patch.WriteString(text)
		if !strings.HasSuffix(text, "\n") {
			patch.WriteString("\n\\ No newline at end of file\n")
		}
	}
	for _, group := range difflib.NewMatcher(a, b).GetGroupedOpCodes(3) {
		first, last := group[0], group[len(group)-1]
		fmt.Fprintf(&patch, "@@ -%s +%s @@\n", patchRange(first.I1, last.I2), patchRange(first.J1, last.J2))
		for _, opcode := range group {
			switch opcode.Tag {
			case 'e':
				for _, text := range a[opcode.I1:opcode.I2] {
					line(' ', text)
				}
			case 'r', 'd':
				for _, text := range a[opcode.I1:opcode.I2] {
					line('-', text)
				}
			}
			if opcode.Tag == 'r' || opcode.Tag == 'i' {
				for _, text := range b[opcode.J1:opcode.J2] {
					line('+', text)
				}
			}
		}
	}
	return patch.String(), false, false, nil
}

// FormatWorkspaceRollbackSummary reports only changes actually reversed by a
// successful native restore; it keeps XML memory concise while audit keeps U3.
func FormatWorkspaceRollbackSummary(record *store.BranchControlRecord) string {
	if record == nil {
		return "Restored workspace checkpoint."
	}
	var diff WorkspaceDiffSummary
	if json.Unmarshal([]byte(record.WorkspaceDiffJSON), &diff) != nil {
		return fmt.Sprintf("Restored workspace to Git tree %s.", record.SnapshotHash)
	}
	bounded := func(names []string) string {
		shown := make([]string, 0, 7)
		for i, name := range names {
			if i == 6 {
				shown = append(shown, fmt.Sprintf("... %d additional paths omitted", len(names)-i))
				break
			}
			if len(name) > 64 {
				name = name[:64]
				for !utf8.ValidString(name) {
					name = name[:len(name)-1]
				}
				name += "..."
			}
			shown = append(shown, name)
		}
		encoded, _ := json.Marshal(shown)
		return string(encoded)
	}
	return fmt.Sprintf("Restored modified: %s; restored deleted: %s; removed untracked: %s.", bounded(diff.ModifiedFiles), bounded(diff.DeletedFiles), bounded(diff.AddedFiles))
}

// CleanupBranchArtifacts runs only after branch terminal state is durable.
// Shared immutable objects are pruned only with no live records or pinned refs.
func (h *SandboxCoWHandler) CleanupBranchArtifacts(ctx context.Context, record *store.BranchControlRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if record == nil || record.Request == nil {
		return errors.New("snapshot cleanup requires branch request")
	}
	s := h.snapshotStore()
	if s == nil {
		return errors.New("snapshot cleanup requires store")
	}
	current, err := s.GetBranch(record.XID, record.IdempotencyKey)
	if err != nil {
		return err
	}
	if current.Level != taxonomy.L2SandboxCoW || current.BranchID != record.BranchID || current.Request == nil {
		return errors.New("snapshot cleanup branch identity mismatch")
	}
	if current.Status != taxonomy.StatusCommitted && current.Status != taxonomy.StatusRollbacked && current.Status != taxonomy.StatusSuspendedTombstone {
		return errors.New("snapshot cleanup requires durable terminal branch")
	}
	workspace, err := canonicalWorkspace(current.Request.WorkspaceDir)
	if err != nil {
		return err
	}
	unlock := h.lock(workspace)
	defer unlock()
	repo, _, _, err := h.paths(current.SessionID, current.StepIndex, workspace)
	if err != nil {
		return err
	}
	release, err := lockSandboxRepository(repo)
	if err != nil {
		return err
	}
	defer release()
	records, err := s.ListBranches("")
	if err != nil {
		return err
	}
	live := false
	legacyShared := false
	for _, other := range records {
		if other.SessionID != current.SessionID || other.Level != taxonomy.L2SandboxCoW || other.Request == nil || other.Status.Terminal() {
			continue
		}
		physical, err := canonicalWorkspace(other.Request.WorkspaceDir)
		if err != nil {
			return err
		}
		if physical != workspace {
			continue
		}
		live = true
		if other.SnapshotIdentity == "" && other.StepIndex == current.StepIndex {
			legacyShared = true
		}
	}
	identity, err := branchSnapshotIdentity(current)
	if err != nil {
		return err
	}
	phases := []string{identity + "_after"}
	if current.SnapshotIdentity != "" {
		if _, err := recordSnapshotPhase(current, "before"); err != nil {
			return err
		}
		phases = append(phases, identity+"_before")
	} else if !legacyShared {
		phases = append(phases, "")
	}
	refDir := filepath.Join(repo, "refs", "seata-agent")
	for _, phase := range phases {
		_, index, manifest, err := h.snapshotPaths(current.SessionID, current.StepIndex, workspace, phase)
		if err != nil {
			return err
		}
		name := phase
		if name == "" {
			name = fmt.Sprintf("step_%d", current.StepIndex)
		}
		for _, path := range []string{index, manifest, filepath.Join(refDir, name)} {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	if info, err := os.Lstat(refDir); err == nil {
		if !info.IsDir() {
			return errors.New("snapshot refs directory is unsafe")
		}
		if err := syncSandboxDirectory(refDir); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := syncSandboxDirectory(repo); err != nil {
		return err
	}
	if live {
		return nil
	}
	refsExist := false
	if err := filepath.WalkDir(filepath.Join(repo, "refs"), func(_ string, entry os.DirEntry, walkErr error) error {
		if os.IsNotExist(walkErr) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			refsExist = true
		}
		return nil
	}); err != nil {
		return err
	}
	if refsExist {
		return nil
	}
	entries, err := os.ReadDir(repo)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "snapshot_") && strings.HasSuffix(entry.Name(), ".json") {
			return nil
		}
	}
	objects := filepath.Join(repo, "objects")
	info, err := os.Lstat(objects)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("snapshot objects directory is unsafe")
	}
	objectDirs, err := os.ReadDir(objects)
	if err != nil {
		return err
	}
	for _, entry := range objectDirs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.RemoveAll(filepath.Join(objects, entry.Name())); err != nil {
			return err
		}
	}
	return syncSandboxDirectory(objects)
}
