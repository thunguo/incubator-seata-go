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

package policy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

var ErrApprovalIntegrity = errors.New("approval continuity verification failed")

type ApprovalSignature struct {
	StateDigest      string `json:"state_digest"`
	MAC              string `json:"mac"`
	ApprovedAtUnixMS int64  `json:"approved_at_unix_ms"`
}

type ApprovalCrypto struct{ store *store.Store }

func NewApprovalCrypto(s *store.Store) *ApprovalCrypto { return &ApprovalCrypto{store: s} }

// Sign binds approval to the original encrypted intent, current workspace bytes
// and modes, and every active claim in the worker session. It performs no writes
// and must be called outside a caller's bbolt write transaction.
func (a *ApprovalCrypto) Sign(ctx context.Context, xid string, branchID int64, approver string, approvedAtMS int64) (ApprovalSignature, error) {
	if a == nil || a.store == nil || xid == "" || branchID <= 0 || strings.TrimSpace(approver) == "" || approvedAtMS <= 0 {
		return ApprovalSignature{}, fmt.Errorf("%w: approval requires store, branch identity, approver and timestamp", ErrApprovalIntegrity)
	}
	var digest string
	err := a.store.View(func(tx *bolt.Tx) error {
		var staged store.StagedActionRecord
		if err := store.GetJSONTx(tx, store.BucketStagedActions, store.BranchIDKey(xid, branchID), &staged); err != nil {
			return err
		}
		if !staged.RequireHumanApproval || staged.Approved || staged.Rejected {
			return errors.New("approval has already been resolved or is not required")
		}
		var err error
		digest, err = a.stateDigest(ctx, tx, xid, branchID, &staged, true)
		return err
	})
	if err != nil {
		return ApprovalSignature{}, fmt.Errorf("%w: %w", ErrApprovalIntegrity, err)
	}
	mac := a.store.AuthenticationMAC(approvalMACMessage(digest, approver, approvedAtMS))
	return ApprovalSignature{StateDigest: digest, MAC: hex.EncodeToString(mac), ApprovedAtUnixMS: approvedAtMS}, nil
}

// Verify recomputes the state from durable metadata and the actual filesystem
// immediately before dispatch. Historical snapshot caches are never trusted.
func (a *ApprovalCrypto) Verify(ctx context.Context, xid string, branchID int64) error {
	if a == nil || a.store == nil || xid == "" || branchID <= 0 {
		return fmt.Errorf("%w: invalid approval identity", ErrApprovalIntegrity)
	}
	err := a.store.View(func(tx *bolt.Tx) error {
		var staged store.StagedActionRecord
		if err := store.GetJSONTx(tx, store.BucketStagedActions, store.BranchIDKey(xid, branchID), &staged); err != nil {
			return err
		}
		if !staged.RequireHumanApproval || !staged.Approved || staged.Rejected || strings.TrimSpace(staged.Approver) == "" || staged.ApprovedAtUnixMs <= 0 {
			return errors.New("missing active human approval")
		}
		mac, err := hex.DecodeString(staged.ApprovalMAC)
		if err != nil || len(mac) != sha256.Size {
			return errors.New("invalid approval MAC")
		}
		digestBytes, err := hex.DecodeString(staged.ApprovalStateDigest)
		if err != nil || len(digestBytes) != sha256.Size {
			return errors.New("invalid approval state digest")
		}
		expected := a.store.AuthenticationMAC(approvalMACMessage(staged.ApprovalStateDigest, staged.Approver, staged.ApprovedAtUnixMs))
		if !hmac.Equal(mac, expected) {
			return errors.New("approval MAC authentication failed")
		}
		digest, err := a.stateDigest(ctx, tx, xid, branchID, &staged, false)
		if err != nil {
			return err
		}
		current, _ := hex.DecodeString(digest)
		if !hmac.Equal(digestBytes, current) {
			return errors.New("approved arguments, workspace or claims have changed")
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrApprovalIntegrity, err)
	}
	return nil
}

func approvalMACMessage(digest, approver string, at int64) []byte {
	encoded, _ := json.Marshal(struct {
		Domain   string `json:"domain"`
		Digest   string `json:"digest"`
		Approver string `json:"approver"`
		At       int64  `json:"approved_at"`
	}{"seata-agent/approval/v1", digest, approver, at})
	return encoded
}

func (a *ApprovalCrypto) stateDigest(ctx context.Context, tx *bolt.Tx, xid string, branchID int64, staged *store.StagedActionRecord, signing bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	global, err := producerTx(tx, xid)
	if err != nil {
		return "", err
	}
	if global.rolledBack() || global.Decision != "" && global.Decision != "commit" {
		return "", errors.New("rollback invalidates approval authorization")
	}
	if signing && (global.Decision != "" || global.Status != "Begin" && global.Status != "AwaitingApproval") {
		return "", errors.New("approval can only be signed before the transaction decision")
	}
	if !signing && global.Status != "Begin" && global.Status != "AwaitingApproval" && global.Status != "Committing" && global.Status != "CommitRetrying" && global.Status != "Committed" && !(global.Status == "DLQ" && global.Decision == "commit") {
		return "", errors.New("transaction is not eligible to execute an approved action")
	}
	branch, err := branchTx(tx, xid, branchID)
	if err != nil {
		return "", err
	}
	if staged.XID != xid || staged.BranchID != branchID || staged.SessionID == "" || staged.SessionID != branch.SessionID || staged.ToolName != branch.ToolName || branch.Level != taxonomy.L3DeferredTCC {
		return "", errors.New("staged approval identity does not match branch")
	}
	args, err := a.store.DecryptPayload(staged.Ciphertext, staged.Nonce)
	if err != nil {
		return "", err
	}
	canonicalArgs, err := canonicalApprovalJSON(args)
	if err != nil {
		return "", err
	}
	argsHash := sha256.Sum256(canonicalArgs)
	requestBytes, err := json.Marshal(branch.Request)
	if err != nil {
		return "", err
	}
	requestHash := sha256.Sum256(requestBytes)
	payloadHash := sha256.New()
	_, _ = payloadHash.Write(staged.Nonce)
	_, _ = payloadHash.Write(staged.Ciphertext)
	type workspaceState struct {
		Path string `json:"path"`
		Hash string `json:"hash"`
	}
	type branchGeneration struct {
		ID         int64  `json:"id"`
		Generation uint64 `json:"generation"`
	}
	var generations []branchGeneration
	workspacePaths := make(map[string]bool)
	if err = tx.Bucket([]byte(store.BucketBranchControl)).ForEach(func(_, value []byte) error {
		var record store.BranchControlRecord
		if err := json.Unmarshal(value, &record); err != nil {
			return err
		}
		if record.XID != xid {
			return nil
		}
		if record.Status == taxonomy.StatusRollbacking || record.Status == taxonomy.StatusRollbacked || record.Status == taxonomy.StatusSuspendedTombstone {
			return errors.New("a rolled-back branch invalidates approval authorization")
		}
		generations = append(generations, branchGeneration{record.BranchID, record.ReplayGeneration})
		if record.Request != nil && record.Request.WorkspaceDir != "" && (record.Level == taxonomy.L2SandboxCoW || record.BranchID == branchID) {
			absolute, err := filepath.Abs(record.Request.WorkspaceDir)
			if err != nil {
				return err
			}
			workspacePaths[absolute] = true
		}
		return nil
	}); err != nil {
		return "", err
	}
	sort.Slice(generations, func(i, j int) bool { return generations[i].ID < generations[j].ID })
	paths := make([]string, 0, len(workspacePaths))
	for path := range workspacePaths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	workspaces := make([]workspaceState, 0, len(paths))
	for _, path := range paths {
		physical, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", err
		}
		hash, err := WorkspaceStateHash(ctx, path)
		if err != nil {
			return "", fmt.Errorf("approval workspace: %w", err)
		}
		workspaces = append(workspaces, workspaceState{physical, hash})
	}
	claims, err := approvalClaimStates(ctx, tx, staged.SessionID)
	if err != nil {
		return "", err
	}
	taints := []string{}
	var session store.AgentTxSession
	if err = store.GetJSONTx(tx, store.BucketAgentSessions, xid, &session); err == nil {
		if session.SessionID != staged.SessionID {
			return "", errors.New("approval session identity does not match staged branch")
		}
		// Only the canonical security-label set is bound. Ordinary graph-node
		// additions during FIFO commit do not invalidate a prior approval, but
		// newly discovered tainted input requires a fresh human review.
		taints = uniqueTags(session.Taints)
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	document := struct {
		Domain      string             `json:"domain"`
		XID         string             `json:"xid"`
		BranchID    int64              `json:"branch_id"`
		SessionID   string             `json:"session_id"`
		ToolName    string             `json:"tool_name"`
		ArgsHash    string             `json:"args_hash"`
		RequestHash string             `json:"request_hash"`
		PayloadHash string             `json:"encrypted_payload_hash"`
		Workspaces  []workspaceState   `json:"workspaces"`
		Claims      []approvalClaim    `json:"claims"`
		Taints      []string           `json:"session_taints"`
		Generations []branchGeneration `json:"branch_generations"`
	}{"seata-agent/approval-state/v1", xid, branchID, staged.SessionID, staged.ToolName, hex.EncodeToString(argsHash[:]), hex.EncodeToString(requestHash[:]), hex.EncodeToString(payloadHash.Sum(nil)), workspaces, claims, taints, generations}
	encoded, err := json.Marshal(document)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(encoded)
	return hex.EncodeToString(hash[:]), ctx.Err()
}

type approvalClaim struct {
	ClaimID        string            `json:"claim_id"`
	ClaimType      string            `json:"claim_type"`
	ProducerXID    string            `json:"producer_xid"`
	BranchID       int64             `json:"branch_id"`
	ArtifactHashes map[string]string `json:"artifact_hashes"`
	ArtifactModes  map[string]uint32 `json:"artifact_modes"`
}

func approvalClaimStates(ctx context.Context, tx *bolt.Tx, sessionID string) ([]approvalClaim, error) {
	claims := []approvalClaim{}
	err := tx.Bucket([]byte(store.BucketClaims)).ForEach(func(_, value []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var claim store.SecurityClaim
		if err := json.Unmarshal(value, &claim); err != nil {
			return err
		}
		if claim.SessionID != sessionID || claim.Invalidated {
			return nil
		}
		producer, err := producerTx(tx, claim.ProducedByXid)
		if err != nil || producer.rolledBack() {
			return errors.New("approval claim producer has rolled back or is missing")
		}
		if len(claim.ArtifactHashes) == 0 {
			return errors.New("approval claim has no bound artifacts")
		}
		actual := make(map[string]string, len(claim.ArtifactHashes))
		modes := make(map[string]uint32, len(claim.ArtifactHashes))
		for path, expected := range claim.ArtifactHashes {
			absolute, hash, err := hashRegularFile(ctx, path)
			if err != nil || hash != expected {
				return errors.New("approval claim artifact has changed")
			}
			actual[absolute] = hash
			info, err := inspectRegularPath(absolute)
			if err != nil {
				return err
			}
			modes[absolute] = uint32(info.Mode().Perm())
		}
		claims = append(claims, approvalClaim{claim.ClaimID, claim.ClaimType, claim.ProducedByXid, claim.BranchID, actual, modes})
		return nil
	})
	sort.Slice(claims, func(i, j int) bool { return claims[i].ClaimID < claims[j].ClaimID })
	return claims, err
}

func canonicalApprovalJSON(data []byte) ([]byte, error) {
	if len(data) == 0 {
		data = []byte("{}")
	}
	if len(data) > 8<<20 {
		return nil, errors.New("approval arguments exceed 8 MiB")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, errors.New("approval arguments are not valid JSON")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("approval arguments contain trailing JSON")
	}
	return json.Marshal(value)
}

// WorkspaceStateHash computes a SHA-256 Merkle tree directly from real bytes,
// filenames, permissions, symlink targets and empty directories. It uses the
// same raw-content semantics as Git snapshots, while also binding permission
// bits and empty directories that Git's index does not represent. User Git and
// Seata metadata are excluded; symlinks are hashed without following them.
func WorkspaceStateHash(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	physical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	fd, err := unix.Open(physical, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	directory := os.NewFile(uintptr(fd), physical)
	defer directory.Close()
	before, err := directory.Stat()
	if err != nil {
		return "", err
	}
	count := 0
	hash, err := hashApprovalDirectory(ctx, directory, 0, &count)
	if err != nil {
		return "", err
	}
	afterPath, err := filepath.EvalSymlinks(absolute)
	if err != nil || afterPath != physical {
		return "", errors.New("approval workspace root changed while hashing")
	}
	after, err := os.Stat(physical)
	if err != nil || !os.SameFile(before, after) {
		return "", errors.New("approval workspace root changed while hashing")
	}
	return hash, nil
}

type approvalTreeEntry struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Mode uint32 `json:"mode"`
	Hash string `json:"hash"`
}

func hashApprovalDirectory(ctx context.Context, directory *os.File, depth int, count *int) (string, error) {
	if depth > 128 {
		return "", errors.New("approval workspace depth exceeds 128")
	}
	before, err := directory.Stat()
	if err != nil {
		return "", err
	}
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return "", err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	tree := []approvalTreeEntry{}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		name := entry.Name()
		if strings.EqualFold(name, ".git") || strings.EqualFold(name, ".seata-agent") {
			continue
		}
		(*count)++
		if *count > 100000 {
			return "", errors.New("approval workspace exceeds 100000 entries")
		}
		var stat unix.Stat_t
		if err = unix.Fstatat(int(directory.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return "", err
		}
		record := approvalTreeEntry{Name: name, Mode: uint32(stat.Mode) & 07777}
		switch stat.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			target := make([]byte, 65536)
			n, err := unix.Readlinkat(int(directory.Fd()), name, target)
			if err != nil || n == len(target) {
				return "", errors.New("cannot read approval workspace symlink")
			}
			sum := sha256.Sum256(target[:n])
			record.Kind, record.Hash = "symlink", hex.EncodeToString(sum[:])
		case unix.S_IFREG, unix.S_IFDIR:
			flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
			if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
				flags |= unix.O_DIRECTORY
			}
			fd, err := unix.Openat(int(directory.Fd()), name, flags, 0)
			if err != nil {
				return "", err
			}
			file := os.NewFile(uintptr(fd), name)
			var opened unix.Stat_t
			err = unix.Fstat(fd, &opened)
			if err == nil && (opened.Dev != stat.Dev || opened.Ino != stat.Ino || opened.Mode != stat.Mode) {
				err = errors.New("approval workspace entry changed while opening")
			}
			if err == nil && stat.Mode&unix.S_IFMT == unix.S_IFDIR {
				record.Kind = "directory"
				record.Hash, err = hashApprovalDirectory(ctx, file, depth+1, count)
			} else if err == nil {
				record.Kind = "file"
				record.Hash, err = hashApprovalFile(ctx, file)
			}
			closeErr := file.Close()
			if err = errors.Join(err, closeErr); err != nil {
				return "", err
			}
		default:
			return "", errors.New("approval workspace contains an unsupported file type")
		}
		var current unix.Stat_t
		if err = unix.Fstatat(int(directory.Fd()), name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil || current.Dev != stat.Dev || current.Ino != stat.Ino || current.Mode != stat.Mode || current.Size != stat.Size || current.Mtim != stat.Mtim || current.Ctim != stat.Ctim {
			return "", errors.New("approval workspace entry changed while hashing")
		}
		tree = append(tree, record)
	}
	after, err := directory.Stat()
	if err != nil || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
		return "", errors.New("approval workspace directory changed while hashing")
	}
	encoded, err := json.Marshal(struct {
		Mode    uint32              `json:"mode"`
		Entries []approvalTreeEntry `json:"entries"`
	}{uint32(before.Mode().Perm()), tree})
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(encoded)
	return hex.EncodeToString(hash[:]), nil
}

func hashApprovalFile(ctx context.Context, file *os.File) (string, error) {
	before, err := file.Stat()
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	if _, err = io.Copy(hash, contextReader{ctx: ctx, reader: file}); err != nil {
		return "", err
	}
	after, err := file.Stat()
	if err != nil || before.Size() != after.Size() || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
		return "", errors.New("approval workspace file changed while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
