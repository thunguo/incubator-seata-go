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
	"compress/zlib"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

type SandboxCoWHandler struct {
	shadowBaseDir  string
	workspaceLocks sync.Map
	storeMu        sync.RWMutex
	store          *store.Store
}

type sandboxManifest struct {
	Workspace   string            `json:"workspace"`
	TreeHash    string            `json:"tree_hash"`
	Files       []string          `json:"files"`
	Directories map[string]uint32 `json:"directories"`
	Modes       map[string]uint32 `json:"modes"`
}

type snapshotEntry struct{ path, object, mode string }

func NewSandboxCoWHandler(shadowBaseDir string) *SandboxCoWHandler {
	return &SandboxCoWHandler{shadowBaseDir: shadowBaseDir}
}
func (h *SandboxCoWHandler) SetStore(s *store.Store) {
	h.storeMu.Lock()
	h.store = s
	h.storeMu.Unlock()
}
func (h *SandboxCoWHandler) lock(workspace string) func() {
	value, _ := h.workspaceLocks.LoadOrStore(workspace, &sync.Mutex{})
	mu := value.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}
func canonicalWorkspace(workspace string) (string, error) {
	if workspace == "" {
		return "", errors.New("sandbox workspace is required")
	}
	abs, err := filepath.Abs(workspace)
	if err != nil {
		return "", err
	}
	physical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(physical)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("sandbox workspace must be a directory")
	}
	return physical, nil
}
func safeDir(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	volume := filepath.VolumeName(abs)
	current := volume + string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(abs, current), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		created := false
		if os.IsNotExist(err) {
			if err = os.Mkdir(current, 0700); err != nil && !os.IsExist(err) {
				return err
			}
			created = true
			info, err = os.Lstat(current)
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("sandbox directory is not a physical directory: %s", current)
		}
		if created {
			// A later file sync cannot make its newly created parent directory
			// entry durable. Persist each mkdir before publishing descendants.
			if err := syncSandboxDirectory(filepath.Dir(current)); err != nil {
				return err
			}
		}
	}
	return nil
}
func (h *SandboxCoWHandler) paths(sessionID string, step int32, workspace string) (string, string, string, error) {
	if sessionID == "" || step < 0 || h.shadowBaseDir == "" {
		return "", "", "", errors.New("sandbox session, nonnegative step and shadow directory required")
	}
	base, err := filepath.Abs(h.shadowBaseDir)
	if err != nil {
		return "", "", "", err
	}
	// Resolve the nearest existing ancestor (including macOS /tmp aliases),
	// but reject a symlink at the configured private shadow directory itself.
	if info, err := os.Lstat(base); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", "", "", errors.New("shadow base must not be a symlink")
	}
	ancestor := filepath.Dir(base)
	missing := []string{filepath.Base(base)}
	for {
		if physical, err := filepath.EvalSymlinks(ancestor); err == nil {
			base = physical
			for i := len(missing) - 1; i >= 0; i-- {
				base = filepath.Join(base, missing[i])
			}
			break
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return "", "", "", errors.New("cannot resolve shadow base ancestor")
		}
		missing = append(missing, filepath.Base(ancestor))
		ancestor = parent
	}

	sessionHash := sha256.Sum256([]byte(sessionID))
	workspaceHash := sha256.Sum256([]byte(workspace))
	repo := filepath.Join(base, fmt.Sprintf("session_%x", sessionHash[:]), fmt.Sprintf("ws_%x", workspaceHash[:]))
	if err := safeDir(repo); err != nil {
		return "", "", "", err
	}
	index := filepath.Join(repo, fmt.Sprintf("index_step_%d", step))
	manifest := filepath.Join(repo, fmt.Sprintf("snapshot_step_%d.json", step))
	return repo, index, manifest, nil
}
func gitEnvironment(repo, index, workspace string) []string {
	env := make([]string, 0, len(os.Environ())+10)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "GIT_") {
			env = append(env, entry)
		}
	}
	return append(env, "GIT_DIR="+repo, "GIT_INDEX_FILE="+index, "GIT_WORK_TREE="+workspace, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_SYSTEM="+os.DevNull, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_ATTR_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_COUNT=0", "GIT_NO_REPLACE_OBJECTS=1", "LC_ALL=C")
}
func runSandboxGit(ctx context.Context, repo, index, workspace string, input []byte, args ...string) ([]byte, error) {
	prefix := []string{"-c", "core.hooksPath=" + os.DevNull, "-c", "core.attributesFile=" + os.DevNull, "-c", "core.autocrlf=false", "-c", "core.filemode=true", "-c", "core.symlinks=true", "-c", "core.quotePath=false", "-c", "init.templateDir="}
	cmd := exec.CommandContext(ctx, "git", append(prefix, args...)...)
	cmd.Dir = workspace
	cmd.Env = gitEnvironment(repo, index, workspace)
	if len(args) > 0 && args[0] == "init" {
		env := cmd.Env[:0]
		for _, entry := range cmd.Env {
			if !strings.HasPrefix(entry, "GIT_WORK_TREE=") {
				env = append(env, entry)
			}
		}
		cmd.Env = env
	}
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("shadow git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
func ensureShadowRepo(ctx context.Context, repo string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	initialized := false
	if info, err := os.Lstat(filepath.Join(repo, "config")); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("shadow repository config must be regular")
		}
		initialized = true
	} else if !os.IsNotExist(err) {
		return err
	}
	// The private repository only needs the documented bare layout. Initializing
	// it directly avoids a Git process and platform executable startup overhead;
	// objects, index, and trees already use their native Git formats below.
	// Validate even when config exists: a previous interrupted initialization
	// may have published it before the remaining layout became durable.
	repaired := false
	for _, name := range []string{"objects", "refs"} {
		path := filepath.Join(repo, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			if err := safeDir(path); err != nil {
				return err
			}
			repaired = true
		} else if err != nil {
			return err
		} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("shadow repository %s must be a physical directory", name)
		}
	}
	head := filepath.Join(repo, "HEAD")
	if info, err := os.Lstat(head); os.IsNotExist(err) {
		if err := writeRestoredFile(head, []byte("ref: refs/heads/main\n"), 0600); err != nil {
			return err
		}
		repaired = true
	} else if err != nil {
		return err
	} else if !info.Mode().IsRegular() {
		return errors.New("shadow repository HEAD must be regular")
	}
	if repaired || !initialized {
		// HEAD is already file-synced. Persist its rename and both directory
		// entries before config can act as the initialization marker.
		if err := syncSandboxDirectory(repo); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if initialized {
		return nil
	}
	config := []byte("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n")
	if err := writeRestoredFile(filepath.Join(repo, "config"), config, 0600); err != nil {
		return err
	}
	return syncSandboxDirectory(repo)
}

func syncSandboxDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
func protectedSandboxPath(relative string) bool {
	for _, part := range strings.Split(filepath.ToSlash(relative), "/") {
		if strings.EqualFold(part, ".git") || strings.EqualFold(part, ".seata-agent") {
			return true
		}
	}
	return false
}
func validSnapshotPath(relative string) bool {
	return relative != "" && relative != "." && !filepath.IsAbs(relative) && filepath.Clean(relative) == relative && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !protectedSandboxPath(relative)
}
func withinDir(parent, path string) bool {
	rel, err := filepath.Rel(parent, path)
	return err == nil && (rel == "." || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
func readSandboxManifest(path string) (*sandboxManifest, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("snapshot manifest must be a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m sandboxManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}
func writeSandboxManifest(path string, m *sandboxManifest) error {
	encoded, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".snapshot-*")
	if err != nil {
		return err
	}
	temporary := f.Name()
	defer os.Remove(temporary)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(encoded)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// CaptureSnapshot stores raw Git blobs through an isolated index. Encoding loose
// objects directly avoids per-file processes and .gitattributes transformations.
// Protected repository and agent metadata are excluded at every directory depth.
func (h *SandboxCoWHandler) CaptureSnapshot(ctx context.Context, sessionID string, step int32, workspaceDir string) (string, []string, error) {
	return h.captureNamedSnapshot(ctx, sessionID, step, workspaceDir, "")
}

func (h *SandboxCoWHandler) captureNamedSnapshot(ctx context.Context, sessionID string, step int32, workspaceDir, identity string) (string, []string, error) {
	workspace, err := canonicalWorkspace(workspaceDir)
	if err != nil {
		return "", nil, err
	}
	unlock := h.lock(workspace)
	defer unlock()
	repo, index, manifestPath, err := h.snapshotPaths(sessionID, step, workspace, identity)
	if err != nil {
		return "", nil, err
	}
	release, err := lockSandboxRepository(repo)
	if err != nil {
		return "", nil, err
	}
	defer release()
	if withinDir(filepath.Dir(filepath.Dir(repo)), workspace) {
		return "", nil, errors.New("sandbox workspace cannot contain the shadow repository as an ancestor")
	}
	if old, err := readSandboxManifest(manifestPath); err == nil {
		if old.Workspace != workspace {
			return "", nil, errors.New("snapshot workspace mismatch")
		}
		return old.TreeHash, append([]string(nil), old.Files...), nil
	} else if !os.IsNotExist(err) {
		return "", nil, err
	}
	if err := ensureShadowRepo(ctx, repo); err != nil {
		return "", nil, err
	}
	// A previous interrupted capture can leave an incomplete index. Every capture
	// builds a complete index anew; object blobs themselves remain immutable.
	if err := os.Remove(index); err != nil && !os.IsNotExist(err) {
		return "", nil, err
	}
	manifest := &sandboxManifest{Workspace: workspace, Directories: map[string]uint32{}, Modes: map[string]uint32{}}
	var snapshotEntries []snapshotEntry
	err = filepath.WalkDir(workspace, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		relative, err := filepath.Rel(workspace, path)
		if err != nil {
			return err
		}
		if relative != "." && (protectedSandboxPath(relative) || withinDir(filepath.Dir(filepath.Dir(repo)), path)) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			manifest.Directories[relative] = uint32(info.Mode().Perm())
			return nil
		}
		if !validSnapshotPath(relative) {
			return fmt.Errorf("unsafe snapshot path %q", relative)
		}
		var payload []byte
		mode := "100644"
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			payload = []byte(target)
			mode = "120000"
		} else if info.Mode().IsRegular() {
			payload, err = os.ReadFile(path)
			if err != nil {
				return err
			}
			if info.Mode().Perm()&0111 != 0 {
				mode = "100755"
			}
		} else {
			return fmt.Errorf("unsupported workspace file type: %s", relative)
		}
		object, err := writeSandboxObject(repo, "blob", payload)
		if err != nil {
			return err
		}
		snapshotEntries = append(snapshotEntries, snapshotEntry{path: relative, object: object, mode: mode})
		manifest.Files = append(manifest.Files, relative)
		manifest.Modes[relative] = uint32(info.Mode().Perm())
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	if err := writeSandboxIndex(index, snapshotEntries); err != nil {
		return "", nil, err
	}
	tree, err := writeSandboxTree(repo, snapshotEntries)
	if err != nil {
		return "", nil, err
	}
	manifest.TreeHash = tree
	refName := identity
	if refName == "" {
		refName = fmt.Sprintf("step_%d", step)
	}
	if err := pinNamedSandboxTree(repo, refName, tree); err != nil {
		return "", nil, err
	}

	sort.Strings(manifest.Files)
	if err := writeSandboxManifest(manifestPath, manifest); err != nil {
		return "", nil, err
	}
	return manifest.TreeHash, append([]string(nil), manifest.Files...), nil
}
func parseSnapshotEntries(data []byte) ([]snapshotEntry, error) {
	var entries []snapshotEntry
	for _, raw := range bytes.Split(data, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		metadata, path, ok := strings.Cut(string(raw), "\t")
		fields := strings.Fields(metadata)
		if !ok || len(fields) != 3 || fields[1] != "blob" {
			return nil, errors.New("invalid shadow tree entry")
		}
		relative := filepath.FromSlash(path)
		if !validSnapshotPath(relative) {
			return nil, fmt.Errorf("unsafe shadow tree path %q", path)
		}
		if fields[0] != "100644" && fields[0] != "100755" && fields[0] != "120000" {
			return nil, errors.New("unsupported shadow tree mode")
		}
		entries = append(entries, snapshotEntry{path: relative, object: fields[2], mode: fields[0]})
	}
	return entries, nil
}
func validateSandboxManifest(m *sandboxManifest, workspace, hash string, files []string) error {
	if m.Workspace != workspace || m.TreeHash != hash || len(hash) != 40 {
		return errors.New("snapshot identity mismatch")
	}
	if _, err := strconv.ParseUint(hash[:16], 16, 64); err != nil {
		return errors.New("invalid snapshot tree hash")
	}
	supplied := append([]string(nil), files...)
	sort.Strings(supplied)
	expected := append([]string(nil), m.Files...)
	sort.Strings(expected)
	if len(supplied) != len(expected) || len(expected) > 0 && !reflect.DeepEqual(supplied, expected) {
		return errors.New("snapshot file manifest mismatch")
	}
	for _, path := range m.Files {
		if !validSnapshotPath(path) {
			return errors.New("unsafe manifest file path")
		}
	}
	for path := range m.Directories {
		if path != "." && !validSnapshotPath(path) {
			return errors.New("unsafe manifest directory path")
		}
	}
	return nil
}
func ensureWorkspaceDirectories(workspace string, dirs []string) error {
	sort.Slice(dirs, func(i, j int) bool {
		return len(strings.Split(dirs[i], string(filepath.Separator))) < len(strings.Split(dirs[j], string(filepath.Separator)))
	})
	for _, relative := range dirs {
		if relative == "." {
			continue
		}
		path := filepath.Join(workspace, relative)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			if err := os.Mkdir(path, 0700); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe restore parent %s", relative)
		}
	}
	return nil
}
func writeRestoredFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".seata-restore-*")
	if err != nil {
		return err
	}
	temporary := f.Name()
	defer os.Remove(temporary)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

// RestoreSnapshot removes symlink obstacles before restoring directories, then
// writes immutable blobs individually. It never follows a post-execution symlink
// through checkout-index, and never removes protected Git or agent metadata.
func (h *SandboxCoWHandler) RestoreSnapshot(ctx context.Context, sessionID string, step int32, workspaceDir, hash string, preExistingFiles []string) error {
	return h.restoreNamedSnapshot(ctx, sessionID, step, workspaceDir, hash, preExistingFiles, "")
}

func (h *SandboxCoWHandler) restoreNamedSnapshot(ctx context.Context, sessionID string, step int32, workspaceDir, hash string, preExistingFiles []string, identity string) error {
	workspace, err := canonicalWorkspace(workspaceDir)
	if err != nil {
		return err
	}
	unlock := h.lock(workspace)
	defer unlock()
	repo, _, manifestPath, err := h.snapshotPaths(sessionID, step, workspace, identity)
	if err != nil {
		return err
	}
	release, err := lockSandboxRepository(repo)
	if err != nil {
		return err
	}
	defer release()
	manifest, err := readSandboxManifest(manifestPath)
	if err != nil {
		return err
	}
	if err := validateSandboxManifest(manifest, workspace, hash, preExistingFiles); err != nil {
		return err
	}
	entries, err := readSandboxTree(repo, hash)
	if err != nil {
		return err
	}

	desired := map[string]snapshotEntry{}
	for _, entry := range entries {
		desired[entry.path] = entry
	}
	if len(desired) != len(manifest.Files) {
		return errors.New("shadow tree disagrees with snapshot manifest")
	}
	for _, path := range manifest.Files {
		if _, ok := desired[path]; !ok {
			return errors.New("snapshot file missing from shadow tree")
		}
	}
	var currentDirectories []string
	err = filepath.WalkDir(workspace, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		relative, err := filepath.Rel(workspace, path)
		if err != nil {
			return err
		}
		if relative == "." {
			return nil
		}
		if protectedSandboxPath(relative) || withinDir(filepath.Dir(filepath.Dir(repo)), path) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			currentDirectories = append(currentDirectories, relative)
			return nil
		}
		target, exists := desired[relative]
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !exists || info.Mode()&os.ModeSymlink != 0 || target.mode == "120000" {
			return os.Remove(path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(currentDirectories, func(i, j int) bool { return len(currentDirectories[i]) > len(currentDirectories[j]) })
	for _, relative := range currentDirectories {
		if _, ok := manifest.Directories[relative]; ok {
			continue
		}
		if err := os.Remove(filepath.Join(workspace, relative)); err != nil {
			if _, mustRestoreFile := desired[relative]; mustRestoreFile {
				return fmt.Errorf("restore file blocked by protected or nonempty directory %s: %w", relative, err)
			}
			if !errors.Is(err, fs.ErrExist) && !strings.Contains(strings.ToLower(err.Error()), "not empty") {
				return err
			}
		}
	}
	dirs := make([]string, 0, len(manifest.Directories))
	for relative := range manifest.Directories {
		dirs = append(dirs, relative)
	}
	if err := ensureWorkspaceDirectories(workspace, dirs); err != nil {
		return err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := readSandboxObject(repo, "blob", entry.object)
		if err != nil {
			return err
		}
		path := filepath.Join(workspace, entry.path)
		// All ancestors were restored as physical directories. Check again before
		// writes to reject a directory replaced by a symlink during restoration.
		parent := filepath.Dir(entry.path)
		for parent != "." {
			info, err := os.Lstat(filepath.Join(workspace, parent))
			if err != nil {
				return err
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("restore ancestor is not a physical directory")
			}
			parent = filepath.Dir(parent)
		}
		if entry.mode == "120000" {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := os.Symlink(string(data), path); err != nil {
				return err
			}
		} else {
			mode := fs.FileMode(manifest.Modes[entry.path])
			if mode == 0 {
				mode = 0644
			}
			if err := writeRestoredFile(path, data, mode); err != nil {
				return err
			}
		}
	}
	// File syncs precede atomic renames above. Persist the containing directory
	// entries too, including deletions and recreated symlinks. Directories which
	// survive only to protect nested .git metadata may also have lost new files.
	touched := map[string]bool{".": true}
	for _, relative := range currentDirectories {
		restoredAsFile := false
		for parent := relative; parent != "."; parent = filepath.Dir(parent) {
			if _, restored := desired[parent]; restored {
				restoredAsFile = true
				break
			}
		}
		if !restoredAsFile {
			touched[relative] = true
		}
	}
	for _, relative := range dirs {
		touched[relative] = true
	}
	dirs = dirs[:0]
	for relative := range touched {
		dirs = append(dirs, relative)
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, relative := range dirs {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(workspace, relative)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			if _, required := manifest.Directories[relative]; !required && relative != "." {
				continue // Removed directories are persisted through their parent.
			}
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("restore sync target is not a physical directory")
		}
		directory, err := os.Open(path)
		if err != nil {
			return err
		}
		opened, statErr := directory.Stat()
		if statErr != nil || !os.SameFile(info, opened) {
			directory.Close()
			return errors.New("restore directory changed before sync")
		}
		if mode, restore := manifest.Directories[relative]; restore {
			// Open before applying possibly restrictive original permissions.
			err = directory.Chmod(fs.FileMode(mode))
		}
		if err == nil {
			err = directory.Sync()
		}
		closeErr := directory.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
func (h *SandboxCoWHandler) Prepare(ctx context.Context, record *store.BranchControlRecord) error {
	if record == nil || record.Request == nil {
		return errors.New("sandbox branch request is required")
	}
	h.storeMu.RLock()
	s := h.store
	h.storeMu.RUnlock()
	if s == nil {
		return errors.New("sandbox store is required")
	}
	identity, err := branchSnapshotIdentity(record)
	if err != nil {
		return err
	}
	if record.SnapshotHash != "" && record.SnapshotIdentity == "" {
		return nil
	} // Existing durable checkpoints retain their legacy paths.
	if err := s.UpdateBranch(record.XID, record.IdempotencyKey, func(current *store.BranchControlRecord) error {
		if current.SnapshotIdentity != "" && current.SnapshotIdentity != identity {
			return errors.New("sandbox branch identity changed")
		}
		current.SnapshotIdentity = identity
		return nil
	}); err != nil {
		return err
	}
	record.SnapshotIdentity = identity
	hash, files, err := h.captureNamedSnapshot(ctx, record.SessionID, record.StepIndex, record.Request.WorkspaceDir, identity+"_before")
	if err != nil {
		return err
	}
	if err := s.UpdateBranch(record.XID, record.IdempotencyKey, func(current *store.BranchControlRecord) error {
		current.SnapshotHash = hash
		current.PreExistingFiles = files
		return nil
	}); err != nil {
		return err
	}
	record.SnapshotHash = hash
	record.PreExistingFiles = files
	return nil
}
func (h *SandboxCoWHandler) Restore(ctx context.Context, record *store.BranchControlRecord) error {
	if record == nil || record.Request == nil {
		return errors.New("sandbox branch request is required")
	}
	identity, err := recordSnapshotPhase(record, "before")
	if err != nil {
		return err
	}
	return h.restoreNamedSnapshot(ctx, record.SessionID, record.StepIndex, record.Request.WorkspaceDir, record.SnapshotHash, record.PreExistingFiles, identity)
}

// Git loose objects are zlib streams containing "<kind> <size>\x00<payload>".
// Their SHA-1 is the hash of that complete uncompressed representation.
var sandboxCompressors = sync.Pool{New: func() any { return zlib.NewWriter(io.Discard) }}

func writeSandboxObject(repo, kind string, payload []byte) (string, error) {
	raw := append([]byte(fmt.Sprintf("%s %d%c", kind, len(payload), byte(0))), payload...)
	digest := sha1.Sum(raw)
	object := hex.EncodeToString(digest[:])
	dir := filepath.Join(repo, "objects", object[:2])
	if err := safeDir(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, object[2:])
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("shadow object must be a regular file")
		}
		if _, err := readSandboxObject(repo, kind, object); err != nil {
			return "", err
		}
		return object, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".object-*")
	if err != nil {
		return "", err
	}
	temporary := f.Name()
	defer os.Remove(temporary)
	// Reset reuses the compression tables across immutable objects without
	// changing the compression level, bytes hashed, or durability boundaries.
	compressor := sandboxCompressors.Get().(*zlib.Writer)
	compressor.Reset(f)
	_, err = compressor.Write(raw)
	closeErr := compressor.Close()
	compressor.Reset(io.Discard) // Never retain a closed file in the shared pool.
	sandboxCompressors.Put(compressor)
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr = f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if err := os.Rename(temporary, path); err != nil {
		return "", err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return "", err
	}
	return object, nil
}
func readSandboxObject(repo, kind, object string) ([]byte, error) {
	if len(object) != 40 {
		return nil, errors.New("invalid shadow object ID")
	}
	decoded, err := hex.DecodeString(object)
	if err != nil || len(decoded) != 20 {
		return nil, errors.New("invalid shadow object ID")
	}
	path := filepath.Join(repo, "objects", object[:2], object[2:])
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("shadow object must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	decompressor, err := zlib.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer decompressor.Close()
	raw, err := io.ReadAll(decompressor)
	if err != nil {
		return nil, err
	}
	digest := sha1.Sum(raw)
	if hex.EncodeToString(digest[:]) != object {
		return nil, errors.New("shadow object checksum mismatch")
	}
	prefix, payload, ok := bytes.Cut(raw, []byte{0})
	if !ok {
		return nil, errors.New("invalid shadow object header")
	}
	parts := strings.Fields(string(prefix))
	if len(parts) != 2 || parts[0] != kind {
		return nil, errors.New("unexpected shadow object type")
	}
	size, err := strconv.Atoi(parts[1])
	if err != nil || size != len(payload) {
		return nil, errors.New("shadow object size mismatch")
	}
	return payload, nil
}

// writeSandboxIndex emits the documented version-2 Git index format. The index
// has stage-zero entries, portable zero stat-cache fields, and a SHA-1 trailer.
// https://git-scm.com/docs/gitformat-index
func writeSandboxIndex(path string, entries []snapshotEntry) error {
	entries = append([]snapshotEntry(nil), entries...)
	sort.Slice(entries, func(i, j int) bool { return filepath.ToSlash(entries[i].path) < filepath.ToSlash(entries[j].path) })
	var out bytes.Buffer
	out.WriteString("DIRC")
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], 2)
	out.Write(word[:])
	binary.BigEndian.PutUint32(word[:], uint32(len(entries)))
	out.Write(word[:])
	for _, entry := range entries {
		name := []byte(filepath.ToSlash(entry.path))
		stat := make([]byte, 40)
		mode, err := strconv.ParseUint(entry.mode, 8, 32)
		if err != nil {
			return err
		}
		binary.BigEndian.PutUint32(stat[24:28], uint32(mode))
		out.Write(stat)
		object, err := hex.DecodeString(entry.object)
		if err != nil || len(object) != 20 {
			return errors.New("invalid index object ID")
		}
		out.Write(object)
		length := len(name)
		if length > 0xfff {
			length = 0xfff
		}
		var flags [2]byte
		binary.BigEndian.PutUint16(flags[:], uint16(length))
		out.Write(flags[:])
		out.Write(name)
		padding := 8 - (62+len(name))%8
		out.Write(make([]byte, padding))
	}
	checksum := sha1.Sum(out.Bytes())
	out.Write(checksum[:])
	return writeRestoredFile(path, out.Bytes(), 0600)
}

type sandboxTreeNode struct {
	files       map[string]snapshotEntry
	directories map[string]*sandboxTreeNode
}

func newSandboxTreeNode() *sandboxTreeNode {
	return &sandboxTreeNode{files: map[string]snapshotEntry{}, directories: map[string]*sandboxTreeNode{}}
}
func writeSandboxTree(repo string, entries []snapshotEntry) (string, error) {
	root := newSandboxTreeNode()
	for _, entry := range entries {
		components := strings.Split(filepath.ToSlash(entry.path), "/")
		node := root
		for _, component := range components[:len(components)-1] {
			next := node.directories[component]
			if next == nil {
				next = newSandboxTreeNode()
				node.directories[component] = next
			}
			node = next
		}
		node.files[components[len(components)-1]] = entry
	}
	var writeNode func(*sandboxTreeNode) (string, error)
	writeNode = func(node *sandboxTreeNode) (string, error) {
		type item struct {
			name, mode, object string
			directory          bool
		}
		items := make([]item, 0, len(node.files)+len(node.directories))
		for name, entry := range node.files {
			items = append(items, item{name: name, mode: entry.mode, object: entry.object})
		}
		for name, child := range node.directories {
			object, err := writeNode(child)
			if err != nil {
				return "", err
			}
			items = append(items, item{name: name, mode: "40000", object: object, directory: true})
		}
		// Git compares directory entries as if their names end in '/'.
		sort.Slice(items, func(i, j int) bool {
			a, b := items[i].name, items[j].name
			if items[i].directory {
				a += "/"
			}
			if items[j].directory {
				b += "/"
			}
			return a < b
		})
		var raw bytes.Buffer
		for _, entry := range items {
			raw.WriteString(entry.mode)
			raw.WriteByte(' ')
			raw.WriteString(entry.name)
			raw.WriteByte(0)
			object, err := hex.DecodeString(entry.object)
			if err != nil || len(object) != 20 {
				return "", errors.New("invalid tree object ID")
			}
			raw.Write(object)
		}
		return writeSandboxObject(repo, "tree", raw.Bytes())
	}
	return writeNode(root)
}
func readSandboxTree(repo, object string) ([]snapshotEntry, error) {
	var entries []snapshotEntry
	var walk func(string, string, int) error
	walk = func(tree, prefix string, depth int) error {
		if depth > 1024 {
			return errors.New("shadow tree exceeds maximum directory depth")
		}
		raw, err := readSandboxObject(repo, "tree", tree)
		if err != nil {
			return err
		}
		for len(raw) > 0 {
			mode, rest, ok := bytes.Cut(raw, []byte{' '})
			if !ok {
				return errors.New("invalid shadow tree mode")
			}
			name, rest, ok := bytes.Cut(rest, []byte{0})
			if !ok || len(rest) < 20 || len(name) == 0 || string(name) == "." || string(name) == ".." || bytes.ContainsAny(name, "/") {
				return errors.New("invalid shadow tree entry")
			}
			object := hex.EncodeToString(rest[:20])
			raw = rest[20:]
			relative := filepath.Join(prefix, string(name))
			if !validSnapshotPath(relative) {
				return errors.New("unsafe shadow tree path")
			}
			if string(mode) == "40000" {
				if err := walk(object, relative, depth+1); err != nil {
					return err
				}
				continue
			}
			if string(mode) != "100644" && string(mode) != "100755" && string(mode) != "120000" {
				return errors.New("unsupported shadow tree mode")
			}
			entries = append(entries, snapshotEntry{path: relative, mode: string(mode), object: object})
		}
		return nil
	}
	if err := walk(object, "", 0); err != nil {
		return nil, err
	}
	return entries, nil
}
func pinNamedSandboxTree(repo, refName, hash string) error {
	if !validSnapshotIdentity(refName) {
		return errors.New("invalid snapshot ref identity")
	}
	dir := filepath.Join(repo, "refs", "seata-agent")
	if err := safeDir(dir); err != nil {
		return err
	}
	if err := writeRestoredFile(filepath.Join(dir, refName), []byte(hash+"\n"), 0600); err != nil {
		return err
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
