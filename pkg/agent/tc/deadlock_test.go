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

package tc

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

func phase11Engine(t *testing.T, wait time.Duration) *Engine {
	t.Helper()
	e, _ := testEngine(t, Options{LockWaitTimeout: wait, CallbackTimeout: time.Second})
	phase11Handlers(e)
	return e
}

func phase11Handlers(e *Engine) {
	// These branches represent semantic locks only. Completing phase two
	// changes the actual durable lock table; no external resource is mocked.
	e.SetHandler(HandlerFuncs{
		CommitFunc:   func(context.Context, *BranchSession) error { return nil },
		RollbackFunc: func(context.Context, *BranchSession) error { return nil },
	})
}

func phase11Branch(xid, key string) *BranchSession {
	return &BranchSession{XID: xid, ResourceID: "service", LockKey: key, BranchType: branch.BranchTypeAT}
}

func phase11Register(t *testing.T, e *Engine, xid, key string) *BranchSession {
	t.Helper()
	b := phase11Branch(xid, key)
	if _, err := e.Register(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	return b
}

func phase11AsyncRegister(ctx context.Context, e *Engine, xid, key string) <-chan error {
	result := make(chan error, 1)
	go func() { _, err := e.Register(ctx, phase11Branch(xid, key)); result <- err }()
	return result
}

func phase11Result(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("registration did not finish within bound")
		return nil
	}
}

func phase11WaitGraph(t *testing.T, e *Engine, from, to, kind string) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		graph, err := e.WaitForGraphSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		for _, edge := range graph {
			if edge.FromXID == from && edge.ToXID == to && edge.Kind == kind {
				return
			}
		}
		select {
		case <-deadline.C:
			t.Fatalf("wait-for edge %s -> %s (%s) never appeared: %+v", from, to, kind, graph)
		case <-tick.C:
		}
	}
}

func phase11AssertNoWaiters(t *testing.T, e *Engine) {
	t.Helper()
	graph, err := e.WaitForGraphSnapshot()
	if err != nil || len(graph) != 0 {
		t.Fatalf("terminal registration retained wait-for edges: %+v, %v", graph, err)
	}
	e.locks.mu.Lock()
	defer e.locks.mu.Unlock()
	if len(e.locks.waiters) != 0 {
		t.Fatalf("terminal registration retained %d queue entries", len(e.locks.waiters))
	}
}

func TestPhase11FairFIFOQueuePreventsBargingAndPreservesReentry(t *testing.T) {
	e := phase11Engine(t, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	holder := begin(t, e, time.Minute)
	phase11Register(t, e, holder.XID, "agent_lock:fair")
	first, second, barger := begin(t, e, time.Minute), begin(t, e, time.Minute), begin(t, e, time.Minute)
	firstResult := phase11AsyncRegister(ctx, e, first.XID, "agent_lock:fair")
	phase11WaitGraph(t, e, first.XID, holder.XID, "holder")
	secondResult := phase11AsyncRegister(ctx, e, second.XID, "agent_lock:fair")
	phase11WaitGraph(t, e, second.XID, first.XID, "queue")
	// The current owner must not deadlock behind its own waiting successor.
	phase11Register(t, e, holder.XID, "agent_lock:fair")
	if err := e.Rollback(ctx, holder.XID); err != nil {
		t.Fatal(err)
	}
	// This newcomer races the awakened head. FIFO is enforced atomically
	// with durable acquisition even if the scheduler runs the newcomer first.
	bargerResult := phase11AsyncRegister(ctx, e, barger.XID, "agent_lock:fair")
	if err := phase11Result(t, firstResult); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-secondResult:
		t.Fatalf("second waiter acquired before first owner released: %v", err)
	case err := <-bargerResult:
		t.Fatalf("newcomer bypassed FIFO queue: %v", err)
	default:
	}
	if err := e.Commit(ctx, first.XID); err != nil {
		t.Fatal(err)
	}
	if err := phase11Result(t, secondResult); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-bargerResult:
		t.Fatalf("newcomer passed the second waiter: %v", err)
	default:
	}
	if err := e.Commit(ctx, second.XID); err != nil {
		t.Fatal(err)
	}
	if err := phase11Result(t, bargerResult); err != nil {
		t.Fatal(err)
	}
	if err := e.Commit(ctx, barger.XID); err != nil {
		t.Fatal(err)
	}
	phase11AssertNoWaiters(t, e)
}

func TestPhase11WaitingCancellationTimeoutAndUnrelatedWrites(t *testing.T) {
	for _, mode := range []string{"cancel", "context-deadline", "lock-timeout"} {
		t.Run(mode, func(t *testing.T) {
			wait := 3 * time.Second
			if mode == "lock-timeout" {
				wait = 500 * time.Millisecond
			}
			e := phase11Engine(t, wait)
			holder := begin(t, e, time.Minute)
			phase11Register(t, e, holder.XID, "accounts:1")
			waiting := begin(t, e, time.Minute)
			ctx, cancel := context.WithCancel(context.Background())
			if mode == "context-deadline" {
				ctx, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
			}
			defer cancel()
			result := phase11AsyncRegister(ctx, e, waiting.XID, "accounts:1")
			phase11WaitGraph(t, e, waiting.XID, holder.XID, "holder")
			// bbolt writes and lease renewal must remain possible while another
			// registration is queued: neither write TX nor XID mutex is retained.
			other := begin(t, e, time.Minute)
			phase11Register(t, e, other.XID, "accounts:2")
			if _, err := e.Renew(context.Background(), waiting.XID, time.Minute); err != nil {
				t.Fatalf("queued registration retained its transaction mutex: %v", err)
			}
			if mode == "cancel" {
				cancel()
			}
			err := phase11Result(t, result)
			switch mode {
			case "cancel":
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case "context-deadline":
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			case "lock-timeout":
				if !errors.Is(err, ErrLockWaitTimeout) || !errors.Is(err, ErrLockConflict) {
					t.Fatal(err)
				}
			}
			phase11AssertNoWaiters(t, e)
			if err := e.Rollback(context.Background(), holder.XID); err != nil {
				t.Fatal(err)
			}
			phase11Register(t, e, waiting.XID, "accounts:1")
		})
	}
}

func TestPhase11TwoAndThreeTransactionDeadlocksRollbackLastRequester(t *testing.T) {
	for _, size := range []int{2, 3} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			e := phase11Engine(t, 5*time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			transactions := make([]*GlobalSession, size)
			for index := range transactions {
				transactions[index] = begin(t, e, time.Minute)
				phase11Register(t, e, transactions[index].XID, fmt.Sprintf("agent_lock:cycle-%d", index))
			}
			results := make([]<-chan error, size-1)
			for index := 0; index < size-1; index++ {
				results[index] = phase11AsyncRegister(ctx, e, transactions[index].XID, fmt.Sprintf("agent_lock:cycle-%d", index+1))
				phase11WaitGraph(t, e, transactions[index].XID, transactions[index+1].XID, "holder")
			}
			victim := transactions[size-1]
			_, err := e.Register(ctx, phase11Branch(victim.XID, "agent_lock:cycle-0"))
			var cycle *DeadlockCycleError
			if !errors.As(err, &cycle) || !errors.Is(err, ErrLockConflict) || cycle.VictimXID != victim.XID || len(cycle.Cycle) != size || !strings.Contains(err.Error(), "lock:") {
				t.Fatalf("wrong cycle or victim: %+v, %v", cycle, err)
			}
			state, err := e.Get(ctx, victim.XID)
			if err != nil || state.Status != StatusRollbacked || state.Decision != "rollback" || len(state.BranchIDs) != 1 {
				t.Fatalf("deadlock victim did not release its real durable locks: %+v, %v", state, err)
			}
			for index := size - 2; index >= 0; index-- {
				if err := phase11Result(t, results[index]); err != nil {
					t.Fatal(err)
				}
				state, err := e.Get(ctx, transactions[index].XID)
				if err != nil || state.Status != StatusBegin || state.Decision != "" {
					t.Fatalf("nonvictim was automatically aborted: %+v, %v", state, err)
				}
				if err := e.Commit(ctx, transactions[index].XID); err != nil {
					t.Fatal(err)
				}
			}
			phase11AssertNoWaiters(t, e)
		})
	}
}

func TestPhase11QueuePredecessorCycleCannotBypassMultiKeyFIFO(t *testing.T) {
	e := phase11Engine(t, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first, second := begin(t, e, time.Minute), begin(t, e, time.Minute)
	phase11Register(t, e, first.XID, "accounts:1")
	queued := phase11AsyncRegister(ctx, e, second.XID, "accounts:1,2")
	phase11WaitGraph(t, e, second.XID, first.XID, "holder")
	_, err := e.Register(ctx, phase11Branch(first.XID, "accounts:2"))
	var cycle *DeadlockCycleError
	if !errors.As(err, &cycle) || cycle.VictimXID != first.XID {
		t.Fatalf("free second key bypassed older atomic multi-key waiter: %v", err)
	}
	queueEdge := false
	for _, edge := range cycle.Cycle {
		queueEdge = queueEdge || edge.Kind == "queue"
	}
	if !queueEdge {
		t.Fatalf("cycle diagnosis omitted FIFO predecessor dependency: %+v", cycle.Cycle)
	}
	if err := phase11Result(t, queued); err != nil {
		t.Fatal(err)
	}
	if err := e.Commit(ctx, second.XID); err != nil {
		t.Fatal(err)
	}
	phase11AssertNoWaiters(t, e)
}

func TestPhase11ConcurrentCommitAndDeadlockVictimPreserveDurableDecision(t *testing.T) {
	e := phase11Engine(t, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first, last := begin(t, e, time.Minute), begin(t, e, time.Minute)
	phase11Register(t, e, first.XID, "agent_lock:decision-a")
	phase11Register(t, e, last.XID, "agent_lock:decision-b")
	firstResult := phase11AsyncRegister(ctx, e, first.XID, "agent_lock:decision-b")
	phase11WaitGraph(t, e, first.XID, last.XID, "holder")
	start := make(chan struct{})
	registerResult, commitResult := make(chan error, 1), make(chan error, 1)
	go func() {
		<-start
		_, err := e.Register(ctx, phase11Branch(last.XID, "agent_lock:decision-a"))
		registerResult <- err
	}()
	go func() {
		<-start
		commitResult <- e.Commit(ctx, last.XID)
	}()
	close(start)
	registerErr := phase11Result(t, registerResult)
	commitErr := phase11Result(t, commitResult)
	if !errors.Is(registerErr, ErrLockConflict) && !errors.Is(registerErr, ErrInvalidState) {
		t.Fatalf("unexpected registration result during concurrent decision: %v", registerErr)
	}
	state, err := e.Get(ctx, last.XID)
	if err != nil {
		t.Fatal(err)
	}
	if commitErr == nil {
		if state.Decision != "commit" || state.Status != StatusCommitted {
			t.Fatalf("victim cleanup contradicted an accepted commit: %+v", state)
		}
	} else if !errors.Is(commitErr, ErrInvalidState) || state.Decision != "rollback" || state.Status != StatusRollbacked {
		t.Fatalf("concurrent decisions were not exclusive: %+v, commit=%v", state, commitErr)
	}
	if err := phase11Result(t, firstResult); err != nil {
		t.Fatal(err)
	}
	if err := e.Commit(ctx, first.XID); err != nil {
		t.Fatal(err)
	}
	phase11AssertNoWaiters(t, e)
}

func TestPhase11QueuedWaitDoesNotBlockLeaseExpirationRecovery(t *testing.T) {
	e, _ := testEngine(t, Options{LockWaitTimeout: 3 * time.Second, RecoveryInterval: 5 * time.Millisecond})
	phase11Handlers(e)
	holder := begin(t, e, 500*time.Millisecond)
	phase11Register(t, e, holder.XID, "agent_lock:lease-expiry")
	waiting := begin(t, e, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := phase11AsyncRegister(ctx, e, waiting.XID, "agent_lock:lease-expiry")
	phase11WaitGraph(t, e, waiting.XID, holder.XID, "holder")
	if err := phase11Result(t, result); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, e, holder.XID, StatusRollbacked)
	state, err := e.Get(ctx, holder.XID)
	if err != nil || state.Status != StatusRollbacked {
		t.Fatalf("waiting registration blocked TC deadline recovery: %+v, %v", state, err)
	}
	phase11AssertNoWaiters(t, e)
}

func TestPhase11CloseCancelsWaitersAndRestartRetainsDurableOwners(t *testing.T) {
	path := filepath.Join(t.TempDir(), "waiter-restart.db")
	s, err := store.Open(path, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(s, Options{LockWaitTimeout: 5 * time.Second, RecoveryInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(); _ = s.Close() })
	phase11Handlers(e)
	holder, waiting := begin(t, e, time.Minute), begin(t, e, time.Minute)
	phase11Register(t, e, holder.XID, "agent_lock:restart")
	result := phase11AsyncRegister(context.Background(), e, waiting.XID, "agent_lock:restart")
	phase11WaitGraph(t, e, waiting.XID, holder.XID, "holder")
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := phase11Result(t, result); !errors.Is(err, ErrClosed) {
		t.Fatalf("close did not wake queued registration: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.Open(path, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	e, err = NewEngine(s, Options{LockWaitTimeout: 5 * time.Second, RecoveryInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	phase11Handlers(e)
	phase11AssertNoWaiters(t, e)
	if lockable, err := e.Lockable(context.Background(), waiting.XID, "service", "agent_lock:restart"); err != nil || lockable {
		t.Fatalf("restart lost persisted owner: lockable=%t, error=%v", lockable, err)
	}
	result = phase11AsyncRegister(context.Background(), e, waiting.XID, "agent_lock:restart")
	phase11WaitGraph(t, e, waiting.XID, holder.XID, "holder")
	if err := e.Rollback(context.Background(), holder.XID); err != nil {
		t.Fatal(err)
	}
	if err := phase11Result(t, result); err != nil {
		t.Fatal(err)
	}
	phase11AssertNoWaiters(t, e)
}

func TestPhase11DeadlockDFSDeterministicAndDoesNotMutateGraph(t *testing.T) {
	graph := []WaitForEdge{
		{FromXID: "C", ToXID: "A", LockKey: "file-a", Kind: "holder"},
		{FromXID: "A", ToXID: "B", LockKey: "file-b", Kind: "holder"},
		{FromXID: "B", ToXID: "C", LockKey: "file-c", Kind: "queue"},
	}
	before := append([]WaitForEdge(nil), graph...)
	cycle := DetectDeadlockCycle(graph, "A")
	if len(cycle) != 3 || cycle[0].FromXID != "A" || cycle[2].ToXID != "A" || !reflect.DeepEqual(graph, before) {
		t.Fatalf("invalid or mutating DFS: %+v, %+v", cycle, graph)
	}
	if cycle := DetectDeadlockCycle(graph[:2], "A"); cycle != nil {
		t.Fatalf("acyclic graph reported a cycle: %+v", cycle)
	}
	if cycle := DetectDeadlockCycle(graph, "unrelated"); cycle != nil {
		t.Fatalf("an unrelated cycle selected a nonparticipant: %+v", cycle)
	}
}

func BenchmarkDeadlockCycleDFS(b *testing.B) {
	graph := []WaitForEdge{
		{FromXID: "A", ToXID: "B", LockKey: "file-b", Kind: "holder"},
		{FromXID: "B", ToXID: "C", LockKey: "file-c", Kind: "holder"},
		{FromXID: "C", ToXID: "A", LockKey: "file-a", Kind: "holder"},
	}
	b.ReportAllocs()
	for index := 0; index < b.N; index++ {
		if len(DetectDeadlockCycle(graph, "C")) != 3 {
			b.Fatal("missing cycle")
		}
	}
}
