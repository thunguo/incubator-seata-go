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
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "agent.db"), bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func testRequest() *agenttxpb.ToolPreExecuteRequest {
	return &agenttxpb.ToolPreExecuteRequest{Xid: "127.0.0.1:18091:1", SessionId: "session", ToolName: "create_resource", IdempotencyKey: "once", Level: agenttxpb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API, ForwardArgsJson: `{"name":"resource"}`}
}

func TestIdempotencyAndPayloadConflict(t *testing.T) {
	s := testStore(t)
	req := testRequest()
	first, err := s.PrepareBranchExecution(req)
	if err != nil {
		t.Fatal(err)
	}
	if first.Decision != agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED || first.Record.BranchID <= 0 {
		t.Fatalf("unexpected prepare: %+v", first)
	}
	if _, err = s.PrepareBranchExecution(req); !errors.Is(err, ErrExecutionInProgress) {
		t.Fatalf("duplicate running execution: %v", err)
	}
	err = s.UpdateBranch(req.Xid, req.IdempotencyKey, func(r *BranchControlRecord) error {
		r.Status = taxonomy.StatusTried
		r.ForwardResultJSON = `{"id":"res_101"}`
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cached, err := s.PrepareBranchExecution(req)
	if err != nil {
		t.Fatal(err)
	}
	if cached.Decision != agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT || cached.CachedResultJSON != `{"id":"res_101"}` || cached.Record.BranchID != first.Record.BranchID {
		t.Fatalf("cached mismatch: %+v", cached)
	}
	req.ForwardArgsJson = `{"name":"different-resource"}`
	if _, err = s.PrepareBranchExecution(req); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("idempotency conflict not rejected: %v", err)
	}
}

func TestEmptyRollbackTombstoneAndLateRequest(t *testing.T) {
	s := testStore(t)
	req := testRequest()
	for i := 0; i < 2; i++ {
		run, record, err := s.TryBeginBranchRollback(req.Xid, req.IdempotencyKey)
		if err != nil || run || record.Status != taxonomy.StatusSuspendedTombstone {
			t.Fatalf("empty rollback: %v %+v %v", run, record, err)
		}
	}
	result, err := s.PrepareBranchExecution(req)
	if err != nil || result.Decision != agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED {
		t.Fatalf("late request: %+v %v", result, err)
	}
}

func TestRollbackStateAndLatePostCannotResurrect(t *testing.T) {
	s := testStore(t)
	req := testRequest()
	if _, err := s.PrepareBranchExecution(req); err != nil {
		t.Fatal(err)
	}
	run, record, err := s.TryBeginBranchRollback(req.Xid, req.IdempotencyKey)
	if err != nil || !run || record.RollbackRetryCount != 1 {
		t.Fatalf("rollback: %v %+v %v", run, record, err)
	}
	if err = s.UpdateBranch(req.Xid, req.IdempotencyKey, func(r *BranchControlRecord) error { r.Status = taxonomy.StatusTried; return nil }); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("late success resurrected: %v", err)
	}
	if err = s.UpdateBranch(req.Xid, req.IdempotencyKey, func(r *BranchControlRecord) error { r.Status = taxonomy.StatusRollbacked; return nil }); err != nil {
		t.Fatal(err)
	}
	run, _, err = s.TryBeginBranchRollback(req.Xid, req.IdempotencyKey)
	if err != nil || run {
		t.Fatalf("rollback not idempotent: %v %v", run, err)
	}
	result, err := s.PrepareBranchExecution(req)
	if err != nil || result.Decision != agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED {
		t.Fatalf("late request accepted: %+v %v", result, err)
	}
	req.ForwardArgsJson = `{"name":"late-and-changed"}`
	result, err = s.PrepareBranchExecution(req)
	if err != nil || result.Decision != agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED {
		t.Fatalf("changed late request must still be suspended: %+v %v", result, err)
	}
}

func TestConcurrentPrepareAndCAS(t *testing.T) {
	s := testStore(t)
	req := testRequest()
	var proceeds atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := s.PrepareBranchExecution(req)
			if errors.Is(err, ErrExecutionInProgress) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			if result.Decision == agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED {
				proceeds.Add(1)
			}
		}()
	}
	wg.Wait()
	if proceeds.Load() != 1 {
		t.Fatalf("physical execution admitted %d times", proceeds.Load())
	}
	var winners atomic.Int32
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			changed, err := s.CASBranch(req.Xid, req.IdempotencyKey, taxonomy.StatusTrying, taxonomy.StatusTried)
			if err != nil {
				t.Error(err)
			}
			if changed {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("CAS admitted %d winners", winners.Load())
	}
}

func TestEncryptedStageSurvivesReopenAndContainsNoPlaintext(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent.db")
	key := bytes.Repeat([]byte{17}, 32)
	s, err := Open(dbPath, key)
	if err != nil {
		t.Fatal(err)
	}
	req := testRequest()
	req.Level = agenttxpb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC
	req.ForwardArgsJson = `{"email":"sensitive-private-recipient@example.org","body":"payroll-secret"}`
	result, err := s.PrepareBranchExecution(req)
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK || result.Record.ForwardArgsJSON != "" || result.Record.Request.ForwardArgsJson != "" {
		t.Fatalf("L3 payload leaked into branch: %+v", result)
	}
	staged, err := s.GetStaged(req.Xid, result.Record.BranchID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("payroll-secret")) || bytes.Contains(data, []byte("sensitive-private-recipient")) {
		t.Fatal("L3 plaintext persisted in database")
	}
	s, err = Open(dbPath, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	plaintext, err := s.DecryptPayload(staged.Ciphertext, staged.Nonce)
	if err != nil || string(plaintext) != req.ForwardArgsJson {
		t.Fatalf("decrypt after restart: %q %v", plaintext, err)
	}
	second, err := s.PrepareBranchExecution(req)
	if err != nil || second.Decision != agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT || second.CachedResultJSON != result.CachedResultJSON {
		t.Fatalf("staged replay: %+v %v", second, err)
	}
	staged.Ciphertext[0] ^= 1
	if _, err = s.DecryptPayload(staged.Ciphertext, staged.Nonce); err == nil {
		t.Fatal("tampered payload authenticated")
	}
	if _, err = s.DecryptPayload(staged.Ciphertext, []byte{1}); err == nil {
		t.Fatal("invalid nonce accepted")
	}
}

func TestDurableSessionsClaimsSequencesAndDLQ(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent.db")
	key := bytes.Repeat([]byte{8}, 32)
	s, err := Open(dbPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.PutSession(&AgentTxSession{XID: "x", SessionID: "s", ContextMessageIndex: 4}); err != nil {
		t.Fatal(err)
	}
	if err = s.AddSessionTaints("x", []string{"CONFIDENTIAL_DATA", "CONFIDENTIAL_DATA"}); err != nil {
		t.Fatal(err)
	}
	claim := &SecurityClaim{ClaimID: "scan", SessionID: "s", ProducedByXid: "x", ArtifactHashes: map[string]string{"config": "hash"}}
	if err = s.PutClaim(claim); err != nil {
		t.Fatal(err)
	}
	if err = s.PutClaim(claim); !errors.Is(err, ErrClaimExists) {
		t.Fatalf("one-use claim replay: %v", err)
	}
	if _, err = s.InvalidateClaims("x"); err != nil {
		t.Fatal(err)
	}
	if err = s.PutDLQ(&DLQRecord{XID: "x", BranchID: 7, LastError: "temporary unavailable"}); err != nil {
		t.Fatal(err)
	}
	if value, err := s.NextSequence("seq_tx_id"); err != nil || value != 1 {
		t.Fatalf("first sequence: %d %v", value, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dbPath, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	session, err := s.GetSession("x")
	if err != nil || len(session.Taints) != 1 || session.ContextMessageIndex != 4 {
		t.Fatalf("session recovery: %+v %v", session, err)
	}
	claims, err := s.ListClaims("s")
	if err != nil || len(claims) != 1 || !claims[0].Invalidated {
		t.Fatalf("claim revocation recovery: %+v %v", claims, err)
	}
	if value, err := s.NextSequence("seq_tx_id"); err != nil || value != 2 {
		t.Fatalf("recovered sequence: %d %v", value, err)
	}
	if records, err := s.ListDLQ(); err != nil || len(records) != 1 || records[0].BranchID != 7 {
		t.Fatalf("DLQ recovery: %+v %v", records, err)
	}
	info, err := os.Stat(dbPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("database permissions: %v %v", info, err)
	}
}

func TestMasterKeyConcurrentCreationAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "master.key")
	keys := make(chan []byte, 20)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key, err := LoadOrCreateMasterKey(path)
			if err != nil {
				t.Error(err)
				return
			}
			keys <- key
		}()
	}
	wg.Wait()
	close(keys)
	var expected []byte
	for key := range keys {
		if expected == nil {
			expected = key
		}
		if len(key) != 32 || !bytes.Equal(expected, key) {
			t.Fatal("concurrent creation produced different keys")
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateMasterKey(path); err == nil {
		t.Fatal("insecure key permissions accepted")
	}
	if _, err := NewPayloadCipher([]byte("short")); err == nil {
		t.Fatal("short AES key accepted")
	}
}
