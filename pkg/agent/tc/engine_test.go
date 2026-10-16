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

package tc

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

func testEngine(t *testing.T, opts Options) (*Engine, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "tc.db"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if opts.RecoveryInterval == 0 {
		opts.RecoveryInterval = time.Hour
	}
	e, err := NewEngine(s, opts)
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(); _ = s.Close() })
	return e, s
}
func agentData(t *testing.T, key string) string {
	t.Helper()
	a := taxonomy.ApplicationData{SessionID: "test", IdempotencyKey: key, Level: taxonomy.L2SagaAPI}
	v, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func begin(t *testing.T, e *Engine, timeout time.Duration) *GlobalSession {
	t.Helper()
	g, err := e.Begin(context.Background(), t.Name(), timeout)
	if err != nil {
		t.Fatal(err)
	}
	return g
}
func register(t *testing.T, e *Engine, g *GlobalSession, id int64, key string) *BranchSession {
	t.Helper()
	b := &BranchSession{XID: g.XID, BranchID: id, ResourceID: "service", BranchType: branch.BranchTypeSAGA, ApplicationData: agentData(t, fmt.Sprintf("%d", id)), LockKey: key}
	if _, err := e.Register(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	return b
}
func waitStatus(t *testing.T, e *Engine, xid, status string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		g, err := e.Get(context.Background(), xid)
		if err == nil && g.Status == status {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	g, err := e.Get(context.Background(), xid)
	t.Fatalf("wanted %s, got %+v (%v)", status, g, err)
}

func TestFIFOCommitLIFORollbackAndDurableLocks(t *testing.T) {
	e, _ := testEngine(t, Options{})
	ctx := context.Background()
	var order []int64
	var mu sync.Mutex
	e.SetHandler(HandlerFuncs{CommitFunc: func(_ context.Context, b *BranchSession) error {
		mu.Lock()
		order = append(order, b.BranchID)
		mu.Unlock()
		return nil
	}, RollbackFunc: func(_ context.Context, b *BranchSession) error {
		mu.Lock()
		order = append(order, b.BranchID)
		mu.Unlock()
		return nil
	}})
	committed := begin(t, e, time.Minute)
	for _, id := range []int64{101, 102, 103} {
		register(t, e, committed, id, "users:1,2;orders:9")
	}
	lockable, err := e.Lockable(ctx, "other", "service", "users:2")
	if err != nil || lockable {
		t.Fatalf("lock not held: %v %v", lockable, err)
	}
	if err := e.Commit(ctx, committed.XID); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []int64{101, 102, 103}) {
		t.Fatal(order)
	}
	if err := e.Commit(ctx, committed.XID); err != nil {
		t.Fatal(err)
	}
	if len(order) != 3 {
		t.Fatal("commit was not idempotent")
	}
	lockable, err = e.Lockable(ctx, "other", "service", "users:2")
	if err != nil || !lockable {
		t.Fatalf("completed locks not released: %v %v", lockable, err)
	}
	order = nil
	rolled := begin(t, e, time.Minute)
	for _, id := range []int64{201, 202, 203} {
		register(t, e, rolled, id, "agent_lock:workspace:a")
	}
	if err := e.Rollback(ctx, rolled.XID); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []int64{203, 202, 201}) {
		t.Fatal(order)
	}
	if err := e.Rollback(ctx, rolled.XID); err != nil {
		t.Fatal(err)
	}
	if len(order) != 3 {
		t.Fatal("rollback was not idempotent")
	}
}
func TestAtomicLockConflictAndSameXIDReentry(t *testing.T) {
	e, _ := testEngine(t, Options{})
	ctx := context.Background()
	g := begin(t, e, time.Minute)
	register(t, e, g, 10, "users:1,2")
	register(t, e, g, 11, "users:2;agent_lock:workspace:x")
	other := begin(t, e, time.Minute)
	b := &BranchSession{XID: other.XID, ResourceID: "service", LockKey: "users:3,2", BranchType: branch.BranchTypeAT}
	if _, err := e.Register(ctx, b); !errors.Is(err, ErrLockConflict) {
		t.Fatalf("wanted conflict, got %v", err)
	}
	g2, err := e.Get(ctx, other.XID)
	if err != nil || len(g2.BranchIDs) != 0 {
		t.Fatalf("failed registration mutated session: %+v %v", g2, err)
	}
	lockable, err := e.Lockable(ctx, other.XID, "service", "users:3")
	if err != nil || !lockable {
		t.Fatal("partial lock acquisition escaped transaction")
	}
	e.SetHandler(HandlerFuncs{RollbackFunc: func(_ context.Context, b *BranchSession) error {
		if b.BranchID == 10 {
			ok, err := e.Lockable(ctx, "other", "service", "users:2")
			if err != nil || ok {
				return errors.New("reentrant lock released too early")
			}
		}
		return nil
	}})
	if err := e.Rollback(ctx, g.XID); err != nil {
		t.Fatal(err)
	}
}
func TestConcurrentRegisterIsolation(t *testing.T) {
	e, _ := testEngine(t, Options{})
	ctx := context.Background()
	const n = 12
	var wg sync.WaitGroup
	var successes atomic.Int32
	for i := 0; i < n; i++ {
		g := begin(t, e, time.Minute)
		wg.Add(1)
		go func(g *GlobalSession) {
			defer wg.Done()
			_, err := e.Register(ctx, &BranchSession{XID: g.XID, BranchType: branch.BranchTypeAT, ResourceID: "db", LockKey: "accounts:1"})
			if err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrLockConflict) {
				t.Error(err)
			}
		}(g)
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("%d winners", successes.Load())
	}
}
func TestTimeoutRecoveryAndLease(t *testing.T) {
	e, _ := testEngine(t, Options{RecoveryInterval: 5 * time.Millisecond})
	var calls atomic.Int32
	e.SetHandler(HandlerFuncs{RollbackFunc: func(context.Context, *BranchSession) error { calls.Add(1); return nil }})
	g := begin(t, e, 2*time.Second)
	register(t, e, g, 1, "")
	if _, err := e.Renew(context.Background(), g.XID, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	current, _ := e.Get(context.Background(), g.XID)
	if current.Status != StatusBegin {
		t.Fatal(current.Status)
	}
	waitStatus(t, e, g.XID, StatusRollbacked)
	if calls.Load() != 1 {
		t.Fatalf("rollback calls %d", calls.Load())
	}
	if _, err := e.Renew(context.Background(), g.XID, time.Minute); !errors.Is(err, ErrInvalidState) {
		t.Fatal(err)
	}
}
func TestCrashReopenResumesLIFOAndRetainsLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recover.db")
	s, err := store.Open(path, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(s, Options{RecoveryInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	g := begin(t, e, time.Minute)
	for _, id := range []int64{1, 2, 3} {
		register(t, e, g, id, "users:1")
	}
	var before []int64
	e.SetHandler(HandlerFuncs{RollbackFunc: func(_ context.Context, b *BranchSession) error {
		before = append(before, b.BranchID)
		if b.BranchID == 2 {
			return errors.New("process interrupted")
		}
		return nil
	}})
	if err := e.Rollback(context.Background(), g.XID); err == nil {
		t.Fatal("expected interruption")
	}
	if !reflect.DeepEqual(before, []int64{3, 2}) {
		t.Fatal(before)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.Open(path, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	e, err = NewEngine(s, Options{RecoveryInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(); _ = s.Close() })
	lockable, err := e.Lockable(context.Background(), "other", "service", "users:1")
	if err != nil || lockable {
		t.Fatal("recovery lost held locks")
	}
	var after []int64
	var mu sync.Mutex
	e.SetHandler(HandlerFuncs{RollbackFunc: func(_ context.Context, b *BranchSession) error {
		mu.Lock()
		defer mu.Unlock()
		after = append(after, b.BranchID)
		return nil
	}})
	waitStatus(t, e, g.XID, StatusRollbacked)
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(after, []int64{2, 1}) {
		t.Fatal(after)
	}
}

type approvalHandler struct {
	approved atomic.Bool
	calls    atomic.Int32
}

func (h *approvalHandler) ValidateCommit(context.Context, []*BranchSession) error {
	if !h.approved.Load() {
		return ErrAwaitingApproval
	}
	return nil
}
func (h *approvalHandler) Commit(context.Context, *BranchSession) error   { h.calls.Add(1); return nil }
func (h *approvalHandler) Rollback(context.Context, *BranchSession) error { return nil }
func TestApprovalBeforeDurableCommitDecision(t *testing.T) {
	e, _ := testEngine(t, Options{MaxRetries: 1})
	h := &approvalHandler{}
	e.SetHandler(h)
	g := begin(t, e, time.Minute)
	b := register(t, e, g, 1, "")
	for i := 0; i < 3; i++ {
		if err := e.Commit(context.Background(), g.XID); !errors.Is(err, ErrAwaitingApproval) {
			t.Fatal(err)
		}
	}
	stored, _ := e.Get(context.Background(), g.XID)
	branchState, _ := e.GetBranch(context.Background(), g.XID, b.BranchID)
	if stored.Decision != "" || stored.Status != StatusAwaitingApproval || branchState.RetryCount != 0 || h.calls.Load() != 0 {
		t.Fatalf("approval mutated decision or executed: %+v %+v", stored, branchState)
	}
	if err := e.Rollback(context.Background(), g.XID); err != nil {
		t.Fatal("approval rejection cannot rollback", err)
	}
	g = begin(t, e, time.Minute)
	register(t, e, g, 2, "")
	h.approved.Store(true)
	if err := e.Commit(context.Background(), g.XID); err != nil {
		t.Fatal(err)
	}
	if err := e.Rollback(context.Background(), g.XID); !errors.Is(err, ErrInvalidState) {
		t.Fatal("committed transaction rolled back")
	}
}
func TestPhaseOneReportCannotForgeCompletion(t *testing.T) {
	e, _ := testEngine(t, Options{})
	g := begin(t, e, time.Minute)
	register(t, e, g, 1, "users:1")
	if err := e.Report(context.Background(), g.XID, 1, branch.BranchStatusPhasetwoCommitted); err == nil {
		t.Fatal("forged completion accepted")
	}
	ok, err := e.Lockable(context.Background(), "other", "service", "users:1")
	if err != nil || ok {
		t.Fatal("forged report released lock")
	}
}
func TestPendingDoesNotExhaustRetryBudget(t *testing.T) {
	e, _ := testEngine(t, Options{MaxRetries: 1})
	g := begin(t, e, time.Minute)
	register(t, e, g, 1, "")
	e.SetHandler(HandlerFuncs{RollbackFunc: func(context.Context, *BranchSession) error { return ErrPending }})
	for i := 0; i < 3; i++ {
		if err := e.Rollback(context.Background(), g.XID); !errors.Is(err, ErrPending) {
			t.Fatal(err)
		}
	}
	b, _ := e.GetBranch(context.Background(), g.XID, 1)
	if b.RetryCount != 0 {
		t.Fatal(b.RetryCount)
	}
}
func TestDLQExhaustionAndReplay(t *testing.T) {
	e, s := testEngine(t, Options{MaxRetries: 2})
	g := begin(t, e, time.Minute)
	register(t, e, g, 1, "users:1")
	var fail atomic.Bool
	fail.Store(true)
	e.SetHandler(HandlerFuncs{RollbackFunc: func(context.Context, *BranchSession) error {
		if fail.Load() {
			return errors.New("service unavailable")
		}
		return nil
	}})
	for i := 0; i < 2; i++ {
		if err := e.Rollback(context.Background(), g.XID); err == nil {
			t.Fatal("failure ignored")
		}
	}
	current, _ := e.Get(context.Background(), g.XID)
	if current.Status != StatusDLQ {
		t.Fatal(current.Status)
	}
	if _, err := s.GetDLQ(g.XID, 1); err != nil {
		t.Fatal(err)
	}
	fail.Store(false)
	if err := e.Replay(context.Background(), g.XID, 1); err != nil {
		t.Fatal(err)
	}
	current, _ = e.Get(context.Background(), g.XID)
	if current.Status != StatusRollbacked {
		t.Fatal(current.Status)
	}
}
func TestLockNamespacesCannotCollide(t *testing.T) {
	a, err := NormalizeLockKeys("a:b", "c:d")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NormalizeLockKeys("a", "b:c:d")
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(a, b) {
		t.Fatal("resource/table namespace collision")
	}
	if _, err := NormalizeLockKeys("db", "users:"); err == nil {
		t.Fatal("malformed lock accepted")
	}
}
