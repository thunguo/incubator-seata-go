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

package store

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

var (
	ErrNotFound            = errors.New("agent store record not found")
	ErrExecutionInProgress = errors.New("branch phase one execution already in progress")
	ErrInvalidTransition   = errors.New("invalid branch state transition")
	ErrClaimExists         = errors.New("security claim ID has already been issued")
	ErrIdempotencyConflict = errors.New("idempotency key was already used for a different request")
)

type Store struct {
	db     *bolt.DB
	cipher *PayloadCipher
}

func Open(path string, key []byte) (*Store, error) {
	if path == "" {
		return nil, errors.New("agent database path is required")
	}
	crypt, err := NewPayloadCipher(key)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if info, statErr := os.Lstat(path); statErr == nil && !info.Mode().IsRegular() {
		return nil, errors.New("agent database must be a regular file")
	} else if statErr != nil && !os.IsNotExist(statErr) {
		return nil, statErr
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("open agent database: %w", err)
	}
	if err = os.Chmod(path, 0600); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, cipher: crypt}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, bucket := range []string{BucketSequences, BucketGlobalSessions, BucketBranchSessions, BucketGlobalLocks, BucketAgentSessions, BucketBranchControl, BucketStagedActions, BucketDLQ, BucketClaims} {
			if _, err := tx.CreateBucketIfNotExists([]byte(bucket)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) DB() *bolt.DB                         { return s.db }
func (s *Store) Close() error                         { return s.db.Close() }
func (s *Store) View(fn func(*bolt.Tx) error) error   { return s.db.View(fn) }
func (s *Store) Update(fn func(*bolt.Tx) error) error { return s.db.Update(fn) }

func GetJSONTx(tx *bolt.Tx, bucket, key string, out any) error {
	b := tx.Bucket([]byte(bucket))
	if b == nil {
		return fmt.Errorf("bucket %q: %w", bucket, ErrNotFound)
	}
	value := b.Get([]byte(key))
	if value == nil {
		return ErrNotFound
	}
	return json.Unmarshal(value, out)
}

func PutJSONTx(tx *bolt.Tx, bucket, key string, value any) error {
	b := tx.Bucket([]byte(bucket))
	if b == nil {
		return fmt.Errorf("bucket %q: %w", bucket, ErrNotFound)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return b.Put([]byte(key), encoded)
}

func (s *Store) GetJSON(bucket, key string, out any) error {
	return s.db.View(func(tx *bolt.Tx) error { return GetJSONTx(tx, bucket, key, out) })
}

func (s *Store) PutJSON(bucket, key string, value any) error {
	return s.db.Update(func(tx *bolt.Tx) error { return PutJSONTx(tx, bucket, key, value) })
}

func (s *Store) Delete(bucket, key string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return ErrNotFound
		}
		return b.Delete([]byte(key))
	})
}

func (s *Store) ListJSON(bucket string) ([]json.RawMessage, error) {
	var values []json.RawMessage
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return ErrNotFound
		}
		return b.ForEach(func(_, v []byte) error {
			if v != nil {
				values = append(values, append(json.RawMessage(nil), v...))
			}
			return nil
		})
	})
	return values, err
}

func NextSequenceTx(tx *bolt.Tx, name string) (int64, error) {
	b := tx.Bucket([]byte(BucketSequences))
	if b == nil {
		return 0, ErrNotFound
	}
	var seq uint64
	if value := b.Get([]byte(name)); value != nil {
		if len(value) != 8 {
			return 0, errors.New("corrupt sequence value")
		}
		seq = binary.BigEndian.Uint64(value)
	}
	if seq >= math.MaxInt64 {
		return 0, errors.New("agent sequence exhausted")
	}
	seq++
	value := make([]byte, 8)
	binary.BigEndian.PutUint64(value, seq)
	return int64(seq), b.Put([]byte(name), value)
}

func (s *Store) NextSequence(name string) (int64, error) {
	var value int64
	err := s.db.Update(func(tx *bolt.Tx) error { var err error; value, err = NextSequenceTx(tx, name); return err })
	return value, err
}

func (s *Store) PrepareBranchExecution(req *agenttxpb.ToolPreExecuteRequest) (*PreExecuteCheckResult, error) {
	if req == nil || req.Xid == "" || req.IdempotencyKey == "" || req.ToolName == "" || !taxonomy.SideEffectLevel(req.Level).Valid() {
		return nil, errors.New("branch requires xid, tool name, idempotency key and valid level")
	}
	if req.ForwardArgsJson != "" && !json.Valid([]byte(req.ForwardArgsJson)) {
		return nil, errors.New("forward_args_json is not valid JSON")
	}
	if req.CustomMockReceiptJson != "" && !json.Valid([]byte(req.CustomMockReceiptJson)) {
		return nil, errors.New("custom_mock_receipt_json is not valid JSON")
	}
	request := proto.Clone(req).(*agenttxpb.ToolPreExecuteRequest)
	encodedRequest, err := (proto.MarshalOptions{Deterministic: true}).Marshal(req)
	if err != nil {
		return nil, err
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(encodedRequest))
	var ciphertext, nonce []byte
	if taxonomy.SideEffectLevel(req.Level) == taxonomy.L3DeferredTCC {
		var err error
		ciphertext, nonce, err = s.EncryptPayload([]byte(req.ForwardArgsJson))
		if err != nil {
			return nil, err
		}
		request.ForwardArgsJson = ""
	}
	result := &PreExecuteCheckResult{}
	err = s.db.Update(func(tx *bolt.Tx) error {
		key := BranchKey(req.Xid, req.IdempotencyKey)
		var previous BranchControlRecord
		err := GetJSONTx(tx, BucketBranchControl, key, &previous)
		if err == nil {
			result.Record = &previous
			switch previous.Status {
			case taxonomy.StatusSuspendedTombstone, taxonomy.StatusRollbacking, taxonomy.StatusRollbacked, taxonomy.StatusDLQExhausted:
				result.Decision = agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED
				result.DenyReason = "transaction branch has been rolled back or suspended"
			case taxonomy.StatusTried, taxonomy.StatusStaged, taxonomy.StatusAwaitingApproval, taxonomy.StatusCommitted:
				if previous.RequestFingerprint != fingerprint {
					return ErrIdempotencyConflict
				}
				result.Decision = agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT
				result.CachedResultJSON = previous.ForwardResultJSON
				if previous.Level == taxonomy.L3DeferredTCC {
					result.CachedResultJSON = previous.MockReceiptJSON
				}
			default:
				if previous.RequestFingerprint != fingerprint {
					return ErrIdempotencyConflict
				}
				return ErrExecutionInProgress
			}
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		branchID, err := NextSequenceTx(tx, "seq_branch_id")
		if err != nil {
			return err
		}
		now := time.Now().UnixMilli()
		record := &BranchControlRecord{XID: req.Xid, SessionID: req.SessionId, BranchID: branchID, StepIndex: req.StepIndex, ToolName: req.ToolName, Level: taxonomy.SideEffectLevel(req.Level), IdempotencyKey: req.IdempotencyKey, RequestFingerprint: fingerprint, Status: taxonomy.StatusTrying, Request: request, ForwardArgsJSON: request.ForwardArgsJson, CreatedAtUnixMs: now, UpdatedAtUnixMs: now}
		result.Decision = agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED
		if record.Level == taxonomy.L3DeferredTCC {
			record.Status = taxonomy.StatusStaged
			record.MockReceiptJSON = strings.ReplaceAll(req.CustomMockReceiptJson, "{{branch_id}}", strconv.FormatInt(branchID, 10))
			if record.MockReceiptJSON == "" {
				receipt, err := json.Marshal(map[string]any{"_seata_staged": true, "status": "STAGED", "receipt": fmt.Sprintf("__seata_ref://branch_%d/$.receipt", branchID), "branch_id": branchID, "tool_name": req.ToolName, "id": fmt.Sprintf("__seata_ref://branch_%d/$.id", branchID), "transfer_id": fmt.Sprintf("__seata_ref://branch_%d/$.transfer_id", branchID), "receipt_id": fmt.Sprintf("__seata_ref://branch_%d/$.receipt_id", branchID)})
				if err != nil {
					return err
				}
				record.MockReceiptJSON = string(receipt)
			}
			staged := &StagedActionRecord{XID: req.Xid, BranchID: branchID, SessionID: req.SessionId, ToolName: req.ToolName, Ciphertext: ciphertext, Nonce: nonce, RequireHumanApproval: req.RequireHumanApproval, CreatedAtUnixMs: now}
			if err := PutJSONTx(tx, BucketStagedActions, BranchIDKey(req.Xid, branchID), staged); err != nil {
				return err
			}
			result.Decision = agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK
			result.CachedResultJSON = record.MockReceiptJSON
		}
		if err := PutJSONTx(tx, BucketBranchControl, key, record); err != nil {
			return err
		}
		var session AgentTxSession
		if err := GetJSONTx(tx, BucketAgentSessions, req.Xid, &session); err == nil {
			session.BranchKeys = append(session.BranchKeys, key)
			session.UpdatedAtUnixMs = now
			if err := PutJSONTx(tx, BucketAgentSessions, req.Xid, &session); err != nil {
				return err
			}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		result.Record = record
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) GetBranch(xid, key string) (*BranchControlRecord, error) {
	var record BranchControlRecord
	if err := s.GetJSON(BucketBranchControl, BranchKey(xid, key), &record); err != nil {
		return nil, err
	}
	return &record, nil
}

func (s *Store) GetBranchByID(xid string, branchID int64) (*BranchControlRecord, error) {
	records, err := s.ListBranches(xid)
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if record.BranchID == branchID {
			return record, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) ListBranches(xid string) ([]*BranchControlRecord, error) {
	values, err := s.ListJSON(BucketBranchControl)
	if err != nil {
		return nil, err
	}
	var records []*BranchControlRecord
	for _, value := range values {
		var record BranchControlRecord
		if err := json.Unmarshal(value, &record); err != nil {
			return nil, err
		}
		if xid == "" || record.XID == xid {
			records = append(records, &record)
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].BranchID < records[j].BranchID })
	return records, nil
}

func (s *Store) UpdateBranch(xid, key string, fn func(*BranchControlRecord) error) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		var record BranchControlRecord
		stateKey := BranchKey(xid, key)
		if err := GetJSONTx(tx, BucketBranchControl, stateKey, &record); err != nil {
			return err
		}
		previous := record.Status
		if err := fn(&record); err != nil {
			return err
		}
		if !taxonomy.CanTransition(previous, record.Status) {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, previous, record.Status)
		}
		if record.XID != xid || record.IdempotencyKey != key {
			return errors.New("branch identity cannot change")
		}
		if record.Level == taxonomy.L3DeferredTCC {
			record.ForwardArgsJSON = ""
			if record.Request != nil {
				record.Request.ForwardArgsJson = ""
			}
		}
		record.UpdatedAtUnixMs = time.Now().UnixMilli()
		return PutJSONTx(tx, BucketBranchControl, stateKey, &record)
	})
}

func (s *Store) CASBranch(xid, key string, expected, next taxonomy.BranchPhaseStatus) (bool, error) {
	changed := false
	err := s.UpdateBranch(xid, key, func(record *BranchControlRecord) error {
		if record.Status == expected {
			record.Status = next
			changed = true
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}

func (s *Store) TryBeginBranchRollback(xid, key string) (bool, *BranchControlRecord, error) {
	if xid == "" || key == "" {
		return false, nil, errors.New("rollback requires xid and idempotency key")
	}
	shouldRun := false
	var record BranchControlRecord
	err := s.db.Update(func(tx *bolt.Tx) error {
		stateKey := BranchKey(xid, key)
		err := GetJSONTx(tx, BucketBranchControl, stateKey, &record)
		if errors.Is(err, ErrNotFound) {
			now := time.Now().UnixMilli()
			record = BranchControlRecord{XID: xid, IdempotencyKey: key, Status: taxonomy.StatusSuspendedTombstone, CreatedAtUnixMs: now, UpdatedAtUnixMs: now}
			return PutJSONTx(tx, BucketBranchControl, stateKey, &record)
		}
		if err != nil {
			return err
		}
		if record.Status == taxonomy.StatusRollbacked || record.Status == taxonomy.StatusSuspendedTombstone {
			return nil
		}
		if record.Status == taxonomy.StatusCommitted || record.Status == taxonomy.StatusCommitting {
			return fmt.Errorf("%w: cannot roll back committing or committed branch", ErrInvalidTransition)
		}
		record.Status = taxonomy.StatusRollbacking
		record.RollbackRetryCount++
		record.UpdatedAtUnixMs = time.Now().UnixMilli()
		shouldRun = true
		return PutJSONTx(tx, BucketBranchControl, stateKey, &record)
	})
	if err != nil {
		return false, nil, err
	}
	return shouldRun, &record, nil
}

func (s *Store) PutSession(session *AgentTxSession) error {
	if session == nil || session.XID == "" {
		return errors.New("session xid is required")
	}
	return s.PutJSON(BucketAgentSessions, session.XID, session)
}
func (s *Store) GetSession(xid string) (*AgentTxSession, error) {
	var session AgentTxSession
	if err := s.GetJSON(BucketAgentSessions, xid, &session); err != nil {
		return nil, err
	}
	return &session, nil
}
func (s *Store) UpdateSession(xid string, fn func(*AgentTxSession) error) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		var session AgentTxSession
		if err := GetJSONTx(tx, BucketAgentSessions, xid, &session); err != nil {
			return err
		}
		if err := fn(&session); err != nil {
			return err
		}
		session.UpdatedAtUnixMs = time.Now().UnixMilli()
		return PutJSONTx(tx, BucketAgentSessions, xid, &session)
	})
}

func (s *Store) AddSessionTaints(xid string, taints []string) error {
	return s.UpdateSession(xid, func(session *AgentTxSession) error {
		seen := make(map[string]bool, len(session.Taints))
		for _, tag := range session.Taints {
			seen[tag] = true
		}
		for _, tag := range taints {
			if tag != "" && !seen[tag] {
				session.Taints = append(session.Taints, tag)
				seen[tag] = true
			}
		}
		return nil
	})
}

func (s *Store) PutStaged(action *StagedActionRecord) error {
	if action == nil || action.XID == "" || action.BranchID <= 0 {
		return errors.New("staged action identity is required")
	}
	if _, err := s.DecryptPayload(action.Ciphertext, action.Nonce); err != nil {
		return err
	}
	return s.PutJSON(BucketStagedActions, BranchIDKey(action.XID, action.BranchID), action)
}
func (s *Store) GetStaged(xid string, branchID int64) (*StagedActionRecord, error) {
	var action StagedActionRecord
	if err := s.GetJSON(BucketStagedActions, BranchIDKey(xid, branchID), &action); err != nil {
		return nil, err
	}
	return &action, nil
}
func (s *Store) DeleteStaged(xid string, branchID int64) error {
	return s.Delete(BucketStagedActions, BranchIDKey(xid, branchID))
}
func (s *Store) UpdateStaged(xid string, branchID int64, fn func(*StagedActionRecord) error) error {
	return s.Update(func(tx *bolt.Tx) error {
		var action StagedActionRecord
		key := BranchIDKey(xid, branchID)
		if err := GetJSONTx(tx, BucketStagedActions, key, &action); err != nil {
			return err
		}
		if err := fn(&action); err != nil {
			return err
		}
		return PutJSONTx(tx, BucketStagedActions, key, &action)
	})
}

func (s *Store) PutDLQ(record *DLQRecord) error {
	if record == nil || record.XID == "" || record.BranchID <= 0 {
		return errors.New("DLQ record identity is required")
	}
	return s.PutJSON(BucketDLQ, BranchIDKey(record.XID, record.BranchID), record)
}
func (s *Store) GetDLQ(xid string, branchID int64) (*DLQRecord, error) {
	var record DLQRecord
	if err := s.GetJSON(BucketDLQ, BranchIDKey(xid, branchID), &record); err != nil {
		return nil, err
	}
	return &record, nil
}
func (s *Store) DeleteDLQ(xid string, branchID int64) error {
	return s.Delete(BucketDLQ, BranchIDKey(xid, branchID))
}
func (s *Store) ListDLQ() ([]*DLQRecord, error) {
	values, err := s.ListJSON(BucketDLQ)
	if err != nil {
		return nil, err
	}
	var records []*DLQRecord
	for _, value := range values {
		var r DLQRecord
		if err := json.Unmarshal(value, &r); err != nil {
			return nil, err
		}
		records = append(records, &r)
	}
	return records, nil
}

func (s *Store) PutClaim(claim *SecurityClaim) error {
	if claim == nil || claim.ClaimID == "" || claim.SessionID == "" || claim.ProducedByXid == "" {
		return errors.New("claim ID, session ID and producing xid are required")
	}
	return s.Update(func(tx *bolt.Tx) error {
		key := BranchKey(claim.SessionID, claim.ClaimID)
		if tx.Bucket([]byte(BucketClaims)).Get([]byte(key)) != nil {
			return ErrClaimExists
		}
		return PutJSONTx(tx, BucketClaims, key, claim)
	})
}
func (s *Store) ListClaims(sessionID string) ([]*SecurityClaim, error) {
	values, err := s.ListJSON(BucketClaims)
	if err != nil {
		return nil, err
	}
	var claims []*SecurityClaim
	for _, value := range values {
		var claim SecurityClaim
		if err := json.Unmarshal(value, &claim); err != nil {
			return nil, err
		}
		if sessionID == "" || claim.SessionID == sessionID {
			claims = append(claims, &claim)
		}
	}
	return claims, nil
}
func (s *Store) InvalidateClaims(xid string) ([]string, error) {
	var ids []string
	err := s.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(BucketClaims))
		var updates []*SecurityClaim
		if err := b.ForEach(func(_, value []byte) error {
			var claim SecurityClaim
			if err := json.Unmarshal(value, &claim); err != nil {
				return err
			}
			if claim.ProducedByXid == xid {
				claim.Invalidated = true
				updates = append(updates, &claim)
				ids = append(ids, claim.ClaimID)
			}
			return nil
		}); err != nil {
			return err
		}
		for _, claim := range updates {
			if err := PutJSONTx(tx, BucketClaims, BranchKey(claim.SessionID, claim.ClaimID), claim); err != nil {
				return err
			}
		}
		return nil
	})
	return ids, err
}
