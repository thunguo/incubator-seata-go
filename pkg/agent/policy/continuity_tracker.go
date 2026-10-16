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

package policy

import (
	"context"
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
	"time"

	bolt "go.etcd.io/bbolt"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

const BucketReadArtifacts = "agent_read_artifacts"

// ReadArtifact records the fingerprint of one completed read without duplicating
// potentially confidential tool output in a separate audit bucket.
type ReadArtifact struct {
	XID             string   `json:"xid"`
	SessionID       string   `json:"session_id"`
	BranchID        int64    `json:"branch_id"`
	SHA256          string   `json:"sha256"`
	Taints          []string `json:"taints,omitempty"`
	CreatedAtUnixMs int64    `json:"created_at_unix_ms"`
}

type producingTransaction struct {
	Status   string `json:"status"`
	Decision string `json:"decision"`
}

func initializeReadArtifacts(s *store.Store) error {
	return s.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(BucketReadArtifacts))
		return err
	})
}

func producerTx(tx *bolt.Tx, xid string) (*producingTransaction, error) {
	var producer producingTransaction
	if err := store.GetJSONTx(tx, store.BucketGlobalSessions, xid, &producer); err != nil {
		return nil, fmt.Errorf("claim producer %q: %w", xid, err)
	}
	return &producer, nil
}

func (p *producingTransaction) rolledBack() bool {
	return p.Decision == "rollback" || strings.HasPrefix(p.Status, "Rollback") || p.Status == "DLQ" && p.Decision != "commit"
}

func branchTx(tx *bolt.Tx, xid string, branchID int64) (*store.BranchControlRecord, error) {
	var found *store.BranchControlRecord
	err := tx.Bucket([]byte(store.BucketBranchControl)).ForEach(func(_, value []byte) error {
		var record store.BranchControlRecord
		if err := json.Unmarshal(value, &record); err != nil {
			return err
		}
		if record.XID == xid && record.BranchID == branchID {
			if found != nil {
				return errors.New("duplicate producer branch identity")
			}
			found = &record
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, store.ErrNotFound
	}
	return found, nil
}

// RegisterClaim binds a successful check to the exact bytes of regular files.
// Paths are made absolute and must not traverse symlinks. Raw RPC callers should
// resolve platform aliases (for example macOS /var) before submitting a claim.
// Producer identity and state are checked again in the same transaction as the
// insert, so a concurrently recorded rollback cannot issue a fresh valid claim.
func (e *Engine) RegisterClaim(ctx context.Context, request *pb.RegisterClaimRequest) (*pb.RegisterClaimResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if request == nil || request.Xid == "" || request.SessionId == "" || request.BranchId <= 0 || request.ClaimId == "" || len(request.BoundFilePaths) == 0 {
		return nil, errors.New("claim requires xid, session, producer branch, claim ID and bound files")
	}
	hashes := make(map[string]string, len(request.BoundFilePaths))
	for _, path := range request.BoundFilePaths {
		absolute, hash, err := hashRegularFile(ctx, path)
		if err != nil {
			return nil, fmt.Errorf("bind claim artifact %q: %w", path, err)
		}
		hashes[absolute] = hash
	}
	claim := &store.SecurityClaim{
		ClaimID: request.ClaimId, ClaimType: request.ClaimType, SessionID: request.SessionId,
		BranchID: request.BranchId, ProducedByXid: request.Xid, ArtifactHashes: hashes,
		CreatedAtUnixMs: time.Now().UnixMilli(),
	}
	err := e.store.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var session store.AgentTxSession
		if err := store.GetJSONTx(tx, store.BucketAgentSessions, request.Xid, &session); err != nil {
			return err
		}
		if session.SessionID != request.SessionId {
			return errors.New("claim session does not own the producing transaction")
		}
		producer, err := producerTx(tx, request.Xid)
		if err != nil {
			return err
		}
		if producer.Decision != "" || producer.Status != "Begin" && producer.Status != "AwaitingApproval" {
			return errors.New("security claims can only be issued by an active transaction")
		}
		branch, err := branchTx(tx, request.Xid, request.BranchId)
		if err != nil {
			return err
		}
		if branch.SessionID != request.SessionId || branch.Status != taxonomy.StatusTried && branch.Status != taxonomy.StatusCommitted {
			return errors.New("claim producer must be a successful branch in the same session")
		}
		key := store.BranchKey(request.SessionId, request.ClaimId)
		if tx.Bucket([]byte(store.BucketClaims)).Get([]byte(key)) != nil {
			return store.ErrClaimExists
		}
		return store.PutJSONTx(tx, store.BucketClaims, key, claim)
	})
	if err != nil {
		return nil, err
	}
	return &pb.RegisterClaimResponse{Registered: true, CapturedArtifactHashes: hashes}, nil
}

// ValidateCommit checks every active claim in the agent session, including those
// issued by earlier transactions. Rollback revocations are persisted even when
// validation rejects this commit. The database write transaction serializes the
// check with claim issuance and the durable global rollback decision.
func (e *Engine) ValidateCommit(ctx context.Context, sessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if sessionID == "" {
		return errors.New("claim validation requires a session ID")
	}
	var validationErr error
	err := e.store.Update(func(tx *bolt.Tx) error {
		var claims []*store.SecurityClaim
		if err := tx.Bucket([]byte(store.BucketClaims)).ForEach(func(_, value []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			var claim store.SecurityClaim
			if err := json.Unmarshal(value, &claim); err != nil {
				return err
			}
			if claim.SessionID == sessionID && !claim.Invalidated {
				claims = append(claims, &claim)
			}
			return nil
		}); err != nil {
			return err
		}
		for _, claim := range claims {
			if err := ctx.Err(); err != nil {
				return err
			}
			producer, err := producerTx(tx, claim.ProducedByXid)
			if err != nil {
				if validationErr == nil {
					validationErr = fmt.Errorf("%w: claim %q has no valid producer: %v", ErrContinuityViolation, claim.ClaimID, err)
				}
				continue
			}
			if producer.rolledBack() {
				claim.Invalidated = true
				if err := store.PutJSONTx(tx, store.BucketClaims, store.BranchKey(claim.SessionID, claim.ClaimID), claim); err != nil {
					return err
				}
				if validationErr == nil {
					validationErr = fmt.Errorf("%w: claim %q was revoked because its producer rolled back", ErrContinuityViolation, claim.ClaimID)
				}
				continue
			}
			if len(claim.ArtifactHashes) == 0 {
				if validationErr == nil {
					validationErr = fmt.Errorf("%w: claim %q has no bound artifacts", ErrContinuityViolation, claim.ClaimID)
				}
				continue
			}
			paths := make([]string, 0, len(claim.ArtifactHashes))
			for path := range claim.ArtifactHashes {
				paths = append(paths, path)
			}
			sort.Strings(paths)
			for _, path := range paths {
				_, actual, err := hashRegularFile(ctx, path)
				if err != nil || actual != claim.ArtifactHashes[path] {
					if validationErr == nil {
						detail := "SHA-256 mismatch"
						if err != nil {
							detail = err.Error()
						}
						validationErr = fmt.Errorf("%w: claim %q artifact %q: %s", ErrContinuityViolation, claim.ClaimID, path, detail)
					}
				}
			}
		}
		return ctx.Err()
	})
	if err != nil {
		return err
	}
	return validationErr
}

func (e *Engine) Invalidate(xid string) ([]string, error) {
	if xid == "" {
		return nil, errors.New("claim revocation requires an xid")
	}
	return e.store.InvalidateClaims(xid)
}

// RecordReadResult atomically stores an immutable read fingerprint and merges its
// taints into the transaction. A retry cannot replace an existing read artifact.
func (e *Engine) RecordReadResult(ctx context.Context, xid string, branchID int64, resultJSON string, taints []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if xid == "" || branchID <= 0 || !json.Valid([]byte(resultJSON)) {
		return errors.New("read result requires an xid, branch ID and valid JSON output")
	}
	sum := sha256.Sum256([]byte(resultJSON))
	hash := hex.EncodeToString(sum[:])
	return e.store.Update(func(tx *bolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var session store.AgentTxSession
		if err := store.GetJSONTx(tx, store.BucketAgentSessions, xid, &session); err != nil {
			return err
		}
		producer, err := producerTx(tx, xid)
		if err != nil {
			return err
		}
		if producer.rolledBack() || producer.Decision == "commit" || producer.Status != "Begin" && producer.Status != "AwaitingApproval" {
			return errors.New("cannot record a read after the transaction decision")
		}
		branch, err := branchTx(tx, xid, branchID)
		if err != nil {
			return err
		}
		if branch.Level != taxonomy.L0ReadOnly || branch.SessionID != session.SessionID || branch.Status != taxonomy.StatusTrying && branch.Status != taxonomy.StatusTried {
			return errors.New("read artifact requires an executing or successful L0 branch in the same session")
		}
		key := store.BranchIDKey(xid, branchID)
		artifact := ReadArtifact{XID: xid, SessionID: session.SessionID, BranchID: branchID, SHA256: hash, Taints: uniqueTags(taints), CreatedAtUnixMs: time.Now().UnixMilli()}
		var existing ReadArtifact
		err = store.GetJSONTx(tx, BucketReadArtifacts, key, &existing)
		if err == nil {
			if existing.SHA256 != hash || !sameTags(existing.Taints, artifact.Taints) {
				return errors.New("read artifact conflicts with the previously recorded result")
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		} else if err := store.PutJSONTx(tx, BucketReadArtifacts, key, &artifact); err != nil {
			return err
		}
		session.Taints = uniqueTags(append(session.Taints, artifact.Taints...))
		session.UpdatedAtUnixMs = time.Now().UnixMilli()
		return store.PutJSONTx(tx, store.BucketAgentSessions, xid, &session)
	})
}

func (e *Engine) GetReadArtifact(xid string, branchID int64) (*ReadArtifact, error) {
	var artifact ReadArtifact
	if err := e.store.GetJSON(BucketReadArtifacts, store.BranchIDKey(xid, branchID), &artifact); err != nil {
		return nil, err
	}
	return &artifact, nil
}

func uniqueTags(tags []string) []string {
	seen := make(map[string]bool, len(tags))
	result := make([]string, 0, len(tags))
	for _, tag := range tags {
		if tag != "" && !seen[tag] {
			seen[tag] = true
			result = append(result, tag)
		}
	}
	sort.Strings(result)
	return result
}

func sameTags(a, b []string) bool {
	a, b = uniqueTags(a), uniqueTags(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// inspectRegularPath rejects symlinks in any path component, including a parent
// directory. Keeping absolute paths prevents a later working-directory change
// from retargeting a previously issued claim.
func inspectRegularPath(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("claim artifact must be a regular file without symlinks")
	}
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		ancestor, err := os.Lstat(parent)
		if err != nil {
			return nil, err
		}
		if !ancestor.IsDir() || ancestor.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("claim artifact path must not traverse symlinks")
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	return info, nil
}

func hashRegularFile(ctx context.Context, path string) (string, string, error) {
	if path == "" {
		return "", "", errors.New("claim artifact path is empty")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	before, err := inspectRegularPath(absolute)
	if err != nil {
		return "", "", err
	}
	file, err := os.Open(absolute)
	if err != nil {
		return "", "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return "", "", err
	}
	if !os.SameFile(before, opened) || !opened.Mode().IsRegular() {
		return "", "", errors.New("claim artifact changed while opening")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, contextReader{ctx: ctx, reader: file}); err != nil {
		return "", "", err
	}
	after, err := file.Stat()
	if err != nil {
		return "", "", err
	}
	current, err := inspectRegularPath(absolute)
	if err != nil {
		return "", "", err
	}
	if !os.SameFile(opened, current) || opened.Size() != after.Size() || !opened.ModTime().Equal(after.ModTime()) || opened.Size() != current.Size() || !opened.ModTime().Equal(current.ModTime()) {
		return "", "", errors.New("claim artifact changed while hashing")
	}
	return absolute, hex.EncodeToString(hash.Sum(nil)), nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}
