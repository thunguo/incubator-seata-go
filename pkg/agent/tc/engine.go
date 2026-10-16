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
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

type Engine struct {
	store       *store.Store
	opts        Options
	address     atomic.Value
	locks       *StandaloneLockManager
	xidLocks    sync.Map
	handlersMu  sync.RWMutex
	commitGuard func(context.Context, string) error
	handler     BranchHandler
	network     BranchHandler
	remote      *remoteBackend
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
	wake        chan struct{}
	closeOnce   sync.Once
}

func NewEngine(s *store.Store, opts Options) (*Engine, error) {
	if s == nil {
		return nil, errors.New("TC store is required")
	}
	if opts.Mode == "" {
		opts.Mode = "standalone"
	}
	if opts.Mode != "standalone" && opts.Mode != "remote" {
		return nil, errors.New("TC mode must be standalone or remote")
	}
	if opts.Address == "" {
		opts.Address = "127.0.0.1:18091"
	}
	if opts.RecoveryInterval <= 0 {
		opts.RecoveryInterval = time.Second
	}
	if opts.CallbackTimeout <= 0 {
		opts.CallbackTimeout = 30 * time.Second
	}
	if opts.MaxRetries <= 0 {
		opts.MaxRetries = 10
	}
	if opts.LockWaitTimeout < 0 {
		return nil, errors.New("lock wait timeout must be nonnegative")
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{store: s, opts: opts, locks: NewLockManager(s), ctx: ctx, cancel: cancel, done: make(chan struct{}), wake: make(chan struct{}, 1)}
	e.address.Store(opts.Address)
	if opts.Mode == "remote" {
		if opts.RemoteAddress == "" {
			opts.RemoteAddress = opts.Address
		}
		e.remote = &remoteBackend{engine: e, address: opts.RemoteAddress}
		e.opts = opts
	}
	go e.recoveryLoop()
	return e, nil
}
func (e *Engine) Store() *store.Store { return e.store }
func (e *Engine) Mode() string        { return e.opts.Mode }
func (e *Engine) Address() string {
	if e.remote != nil {
		return e.remote.address
	}
	return e.address.Load().(string)
}
func (e *Engine) SetHandler(h BranchHandler) {
	e.handlersMu.Lock()
	e.handler = h
	e.handlersMu.Unlock()
	e.signal()
}
func (e *Engine) SetNativeHandler(h BranchHandler) {
	e.handlersMu.Lock()
	e.network = h
	e.handlersMu.Unlock()
	e.signal()
}

// SetCommitGuard installs the independent agent validation layer during
// bootstrap. Native wire and in-process commits then use the same safety gate.
func (e *Engine) SetCommitGuard(guard func(context.Context, string) error) {
	e.handlersMu.Lock()
	e.commitGuard = guard
	e.handlersMu.Unlock()
}
func (e *Engine) signal() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}
func (e *Engine) lock(xid string) func() {
	m, _ := e.xidLocks.LoadOrStore(xid, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}
func (e *Engine) active(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-e.ctx.Done():
		return ErrClosed
	default:
		return nil
	}
}
func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.cancel()
		e.locks.close()
		if e.remote != nil {
			e.remote.close()
		}
		<-e.done
	})
	return nil
}

func (e *Engine) Begin(ctx context.Context, name string, timeout time.Duration) (*GlobalSession, error) {
	if err := e.active(ctx); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		return nil, errors.New("positive transaction timeout required")
	}
	now := time.Now().UnixMilli()
	g := &GlobalSession{Name: name, Status: StatusBegin, StartedAtUnixMS: now, DeadlineUnixMS: now + timeout.Milliseconds()}
	if e.remote != nil {
		xid, err := e.remote.begin(ctx, name, timeout)
		if err != nil {
			return nil, err
		}
		g.XID = xid
	}
	err := e.store.Update(func(tx *bolt.Tx) error {
		if g.XID == "" {
			id, err := store.NextSequenceTx(tx, "seq_tx_id")
			if err != nil {
				return err
			}
			g.XID = fmt.Sprintf("%s:%d", e.Address(), id)
		}
		return store.PutJSONTx(tx, store.BucketGlobalSessions, g.XID, g)
	})
	if err != nil {
		return nil, err
	}
	return g, nil
}
func (e *Engine) Get(ctx context.Context, xid string) (*GlobalSession, error) {
	if err := e.active(ctx); err != nil {
		return nil, err
	}
	var g GlobalSession
	if err := e.store.GetJSON(store.BucketGlobalSessions, xid, &g); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &g, nil
}
func (e *Engine) List(ctx context.Context) ([]*GlobalSession, error) {
	if err := e.active(ctx); err != nil {
		return nil, err
	}
	values, err := e.store.ListJSON(store.BucketGlobalSessions)
	if err != nil {
		return nil, err
	}
	gs := make([]*GlobalSession, 0, len(values))
	for _, v := range values {
		var g GlobalSession
		if err := json.Unmarshal(v, &g); err != nil {
			return nil, err
		}
		gs = append(gs, &g)
	}
	sort.Slice(gs, func(i, j int) bool { return gs[i].StartedAtUnixMS < gs[j].StartedAtUnixMS })
	return gs, nil
}
func (e *Engine) GetBranch(ctx context.Context, xid string, id int64) (*BranchSession, error) {
	if err := e.active(ctx); err != nil {
		return nil, err
	}
	var b BranchSession
	if err := e.store.GetJSON(store.BucketBranchSessions, store.BranchIDKey(xid, id), &b); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &b, nil
}
func (e *Engine) Branches(ctx context.Context, xid string) ([]*BranchSession, error) {
	g, err := e.Get(ctx, xid)
	if err != nil {
		return nil, err
	}
	bs := make([]*BranchSession, 0, len(g.BranchIDs))
	for _, id := range g.BranchIDs {
		b, err := e.GetBranch(ctx, xid, id)
		if err != nil {
			return nil, err
		}
		bs = append(bs, b)
	}
	return bs, nil
}

func (e *Engine) Register(ctx context.Context, b *BranchSession) (int64, error) {
	if err := e.active(ctx); err != nil {
		return 0, err
	}
	if b == nil || b.XID == "" || b.ResourceID == "" || b.BranchID < 0 || b.BranchType < branch.BranchTypeAT || b.BranchType > branch.BranchTypeXA {
		return 0, errors.New("branch xid and resource ID required")
	}
	if e.remote != nil {
		unlock := e.lock(b.XID)
		defer unlock()
		return e.registerLocked(ctx, b, nil)
	}
	keys, err := NormalizeLockKeys(b.ResourceID, b.LockKey)
	if err != nil {
		return 0, err
	}
	var waiter *lockWaiter
	defer func() {
		e.locks.mu.Lock()
		e.locks.removeWaiterLocked(waiter)
		e.locks.mu.Unlock()
	}()
	expires := time.Now().Add(e.opts.LockWaitTimeout)
	for {
		if err := e.active(ctx); err != nil {
			return 0, err
		}
		if waiter != nil && !time.Now().Before(expires) {
			return 0, fmt.Errorf("%w: %w for %s", ErrLockConflict, ErrLockWaitTimeout, b.XID)
		}
		// Use the same XID -> lock-manager ordering as phase-two completion.
		// Both locks are released before waiting on a channel or timer.
		unlock := e.lock(b.XID)
		e.locks.mu.Lock()
		if e.locks.closed {
			e.locks.mu.Unlock()
			unlock()
			return 0, ErrClosed
		}
		id, err := e.registerLocked(ctx, b, waiter)
		if err == nil {
			e.locks.removeWaiterLocked(waiter)
			e.locks.notifyLocked()
			e.locks.mu.Unlock()
			unlock()
			return id, nil
		}
		var cycle *DeadlockCycleError
		if errors.As(err, &cycle) {
			e.locks.removeWaiterLocked(waiter)
			e.locks.mu.Unlock()
			unlock()
			e.rollbackDeadlockVictim(b.XID)
			return 0, err
		}
		if !errors.Is(err, ErrLockConflict) || e.opts.LockWaitTimeout == 0 {
			e.locks.mu.Unlock()
			unlock()
			return 0, err
		}
		if !time.Now().Before(expires) {
			e.locks.mu.Unlock()
			unlock()
			return 0, fmt.Errorf("%w: %w for %s", ErrLockConflict, ErrLockWaitTimeout, b.XID)
		}
		if waiter == nil {
			if len(e.locks.waiters) >= 4096 {
				e.locks.mu.Unlock()
				unlock()
				return 0, fmt.Errorf("%w: lock wait queue capacity exceeded", ErrLockConflict)
			}
			waiter = &lockWaiter{xid: b.XID, keys: keys}
			e.locks.waiters = append(e.locks.waiters, waiter)
		}
		var global GlobalSession
		var graph []WaitForEdge
		err = e.store.View(func(tx *bolt.Tx) error {
			if err := store.GetJSONTx(tx, store.BucketGlobalSessions, b.XID, &global); err != nil {
				return err
			}
			var err error
			graph, err = e.locks.waitForGraphTx(tx)
			return err
		})
		if err == nil {
			if path := DetectDeadlockCycle(graph, b.XID); len(path) > 0 {
				err = &DeadlockCycleError{VictimXID: b.XID, Cycle: path}
			}
		}
		if err != nil {
			e.locks.removeWaiterLocked(waiter)
			e.locks.mu.Unlock()
			unlock()
			if errors.As(err, &cycle) {
				e.rollbackDeadlockVictim(b.XID)
			}
			return 0, err
		}
		changed := e.locks.changed
		e.locks.mu.Unlock()
		unlock()
		deadline := expires
		if transactionDeadline := time.UnixMilli(global.DeadlineUnixMS); transactionDeadline.Before(deadline) {
			deadline = transactionDeadline
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		case <-e.ctx.Done():
			timer.Stop()
			return 0, ErrClosed
		case <-changed:
			timer.Stop()
		case <-timer.C:
			// Retry state checks: the transaction lease may have been renewed
			// since this timer was armed. Never extend the lock wait budget.
		}
	}
}

func (e *Engine) rollbackDeadlockVictim(xid string) {
	ctx, cancel := context.WithTimeout(e.ctx, e.opts.CallbackTimeout)
	defer cancel()
	// finish refuses to contradict a concurrent durable commit decision.
	_ = e.Rollback(ctx, xid)
}

// WaitForGraphSnapshot exposes current causal lock waits without mutable queues.
func (e *Engine) WaitForGraphSnapshot() ([]WaitForEdge, error) {
	return e.locks.WaitForGraphSnapshot()
}

// registerLocked runs while the XID mutex is held; standalone callers also
// hold the lock-manager mutex, which makes FIFO checks and acquisition atomic.
func (e *Engine) registerLocked(ctx context.Context, b *BranchSession, waiter *lockWaiter) (int64, error) {
	if err := e.active(ctx); err != nil {
		return 0, err
	}
	copyB := *b
	copyB.Status = branch.BranchStatusRegistered
	remoteAttempted := false

	err := e.store.Update(func(tx *bolt.Tx) error {
		var g GlobalSession
		if err := store.GetJSONTx(tx, store.BucketGlobalSessions, b.XID, &g); err != nil {
			return err
		}
		if g.Status != StatusBegin || g.DeadlineUnixMS <= time.Now().UnixMilli() {
			return fmt.Errorf("%w: branch registration after decision or deadline", ErrInvalidState)
		}
		if copyB.BranchID == 0 {
			id, err := store.NextSequenceTx(tx, "seq_branch_id")
			if err != nil {
				return err
			}
			copyB.BranchID = id
		}
		key := store.BranchIDKey(copyB.XID, copyB.BranchID)
		var old BranchSession
		if err := store.GetJSONTx(tx, store.BucketBranchSessions, key, &old); err == nil {
			if old.ResourceID != copyB.ResourceID || old.ApplicationData != copyB.ApplicationData || old.LockKey != copyB.LockKey || old.BranchType != copyB.BranchType {
				return errors.New("branch ID already registered with different data")
			}
			copyB = old
			remoteAttempted = old.RegistrationPending
			return nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if e.remote == nil {
			keys, err := NormalizeLockKeys(copyB.ResourceID, copyB.LockKey)
			if err != nil {
				return err
			}
			if err := e.locks.checkTurnTx(tx, copyB.XID, keys, waiter); err != nil {
				return err
			}
			if err := acquireLocksTx(tx, &copyB); err != nil {
				return err
			}
			graph, err := e.locks.waitForGraphTx(tx)
			if err != nil {
				return err
			}
			if path := DetectDeadlockCycle(graph, copyB.XID); len(path) > 0 {
				return &DeadlockCycleError{VictimXID: copyB.XID, Cycle: path}
			}
		}
		if e.remote != nil {
			copyB.RegistrationPending = true
		}
		if err := store.PutJSONTx(tx, store.BucketBranchSessions, key, &copyB); err != nil {
			return err
		}
		g.BranchIDs = append(g.BranchIDs, copyB.BranchID)
		return store.PutJSONTx(tx, store.BucketGlobalSessions, g.XID, &g)
	})
	if err != nil {
		return 0, err
	}
	if e.remote != nil && copyB.RemoteBranchID == 0 {
		if remoteAttempted {
			return 0, fmt.Errorf("%w: remote branch registration acknowledgement uncertain", ErrPending)
		}
		remoteID, err := e.remote.register(ctx, &copyB)
		if err != nil {
			return 0, err
		}
		if err := e.store.Update(func(tx *bolt.Tx) error {
			var current BranchSession
			key := store.BranchIDKey(copyB.XID, copyB.BranchID)
			if err := store.GetJSONTx(tx, store.BucketBranchSessions, key, &current); err != nil {
				return err
			}
			current.RemoteBranchID = remoteID
			current.RegistrationPending = false
			copyB = current
			return store.PutJSONTx(tx, store.BucketBranchSessions, key, &current)
		}); err != nil {
			return 0, err
		}
	}
	*b = copyB
	return copyB.BranchID, nil
}
func (e *Engine) Report(ctx context.Context, xid string, id int64, status branch.BranchStatus) error {
	if status < branch.BranchStatusRegistered || status > branch.BranchStatusPhaseoneTimeout {
		return errors.New("BranchReport accepts phase-one status only")
	}
	if err := e.active(ctx); err != nil {
		return err
	}
	unlock := e.lock(xid)
	defer unlock()
	b, err := e.GetBranch(ctx, xid, id)
	if err != nil {
		return err
	}
	if e.remote != nil {
		if err := e.remote.report(ctx, b, status); err != nil {
			return err
		}
	}
	return e.store.Update(func(tx *bolt.Tx) error {
		var current BranchSession
		if err := store.GetJSONTx(tx, store.BucketBranchSessions, store.BranchIDKey(xid, id), &current); err != nil {
			return err
		}
		if current.Status >= branch.BranchStatusPhasetwoCommitted {
			return ErrInvalidState
		}
		current.Status = status
		return store.PutJSONTx(tx, store.BucketBranchSessions, store.BranchIDKey(xid, id), &current)
	})
}
func (e *Engine) Lockable(ctx context.Context, xid, resourceID, lockKey string) (bool, error) {
	if err := e.active(ctx); err != nil {
		return false, err
	}
	if e.remote != nil {
		return e.remote.lockable(ctx, xid, resourceID, lockKey)
	}
	return e.locks.Lockable(xid, resourceID, lockKey)
}
func (e *Engine) Renew(ctx context.Context, xid string, extend time.Duration) (int64, error) {
	if err := e.active(ctx); err != nil {
		return 0, err
	}
	if extend <= 0 {
		return 0, errors.New("positive lease extension required")
	}
	if e.remote != nil {
		return 0, errors.New("native Seata protocol does not support lease extension")
	}
	unlock := e.lock(xid)
	defer unlock()
	var deadline int64
	err := e.store.Update(func(tx *bolt.Tx) error {
		var g GlobalSession
		if err := store.GetJSONTx(tx, store.BucketGlobalSessions, xid, &g); err != nil {
			return err
		}
		now := time.Now().UnixMilli()
		if (g.Status != StatusBegin && g.Status != StatusAwaitingApproval) || g.Decision != "" || g.DeadlineUnixMS <= now {
			return ErrInvalidState
		}
		g.DeadlineUnixMS = now + extend.Milliseconds()
		deadline = g.DeadlineUnixMS
		return store.PutJSONTx(tx, store.BucketGlobalSessions, xid, &g)
	})
	if err == nil {
		e.locks.notify()
	}
	return deadline, err
}

func (e *Engine) Commit(ctx context.Context, xid string) error   { return e.finish(ctx, xid, true) }
func (e *Engine) Rollback(ctx context.Context, xid string) error { return e.finish(ctx, xid, false) }
func (e *Engine) finish(ctx context.Context, xid string, commit bool) error {
	if err := e.active(ctx); err != nil {
		return err
	}
	unlock := e.lock(xid)
	defer unlock()
	g, err := e.Get(ctx, xid)
	if err != nil {
		return err
	}
	if commit && g.Status == StatusCommitted || !commit && g.Status == StatusRollbacked {
		return nil
	}
	if commit && g.Decision == "rollback" || !commit && g.Decision == "commit" {
		return fmt.Errorf("%w: durable %s decision", ErrInvalidState, g.Decision)
	}
	if g.Status == StatusDLQ {
		return errors.New("transaction has a dead letter branch; replay required")
	}
	if commit && g.Decision == "" && g.DeadlineUnixMS <= time.Now().UnixMilli() {
		return fmt.Errorf("%w: transaction expired", ErrInvalidState)
	}
	if commit && g.Decision == "" {
		e.handlersMu.RLock()
		h := e.handler
		e.handlersMu.RUnlock()
		if validator, ok := h.(CommitValidator); ok {
			bs, err := e.Branches(ctx, xid)
			if err != nil {
				return err
			}
			if err := validator.ValidateCommit(ctx, bs); err != nil {
				if errors.Is(err, ErrAwaitingApproval) {
					g.Status = StatusAwaitingApproval
					g.LastError = err.Error()
					if saveErr := e.store.PutJSON(store.BucketGlobalSessions, xid, g); saveErr != nil {
						return saveErr
					}
				}
				if errors.Is(err, ErrAwaitingApproval) || errors.Is(err, ErrPending) || errors.Is(err, ErrNoHandler) {
					return err
				}
				return fmt.Errorf("%w: %w", ErrValidationRejected, err)
			}
		}
		e.handlersMu.RLock()
		guard := e.commitGuard
		e.handlersMu.RUnlock()
		if guard != nil {
			if err := guard(ctx, xid); err != nil {
				return fmt.Errorf("%w: %w", ErrValidationRejected, err)
			}
		}
	}
	if e.remote != nil {
		return e.remote.finish(ctx, g, commit)
	}
	if commit {
		g.Status = StatusCommitting
		g.Decision = "commit"
	} else {
		g.Status = StatusRollbacking
		g.Decision = "rollback"
	}
	if err := e.store.PutJSON(store.BucketGlobalSessions, xid, g); err != nil {
		return err
	}
	e.locks.notify()
	ids := append([]int64(nil), g.BranchIDs...)
	if !commit {
		for i, j := 0, len(ids)-1; i < j; i, j = i+1, j-1 {
			ids[i], ids[j] = ids[j], ids[i]
		}
	}
	for _, id := range ids {
		b, err := e.GetBranch(ctx, xid, id)
		if err != nil {
			return err
		}
		if commit && b.Status == branch.BranchStatusPhasetwoCommitted || !commit && b.Status == branch.BranchStatusPhasetwoRollbacked {
			continue
		}
		if err := e.invoke(ctx, b, commit); err != nil {
			return e.failed(g, b, commit, err)
		}
		if err := e.completeBranch(b, commit); err != nil {
			return err
		}
	}
	if commit {
		g.Status = StatusCommitted
	} else {
		g.Status = StatusRollbacked
	}
	g.LastError = ""
	return e.store.PutJSON(store.BucketGlobalSessions, xid, g)
}
func (e *Engine) invoke(ctx context.Context, b *BranchSession, commit bool) error {
	e.handlersMu.RLock()
	h, n := e.handler, e.network
	e.handlersMu.RUnlock()
	if b.ExternalRM {
		h = n
	}
	if h == nil {
		return ErrNoHandler
	}
	cctx, cancel := context.WithTimeout(ctx, e.opts.CallbackTimeout)
	defer cancel()
	if commit {
		return h.Commit(cctx, b)
	}
	return h.Rollback(cctx, b)
}
func (e *Engine) completeBranch(b *BranchSession, commit bool) error {
	err := e.store.Update(func(tx *bolt.Tx) error {
		var current BranchSession
		key := store.BranchIDKey(b.XID, b.BranchID)
		if err := store.GetJSONTx(tx, store.BucketBranchSessions, key, &current); err != nil {
			return err
		}
		if commit {
			current.Status = branch.BranchStatusPhasetwoCommitted
		} else {
			current.Status = branch.BranchStatusPhasetwoRollbacked
		}
		current.LastError = ""
		if err := store.PutJSONTx(tx, store.BucketBranchSessions, key, &current); err != nil {
			return err
		}
		return releaseLocksTx(tx, &current)
	})
	if err == nil {
		e.locks.notify()
	}
	return err
}
func (e *Engine) failed(g *GlobalSession, b *BranchSession, commit bool, cause error) error {
	err := e.store.Update(func(tx *bolt.Tx) error {
		g.LastError = cause.Error()
		b.LastError = cause.Error()
		if errors.Is(cause, ErrAwaitingApproval) {
			g.Status = StatusAwaitingApproval
		} else {
			if commit {
				g.Status = StatusCommitRetrying
			} else {
				g.Status = StatusRollbackRetrying
			}
			if !errors.Is(cause, ErrNoHandler) && !errors.Is(cause, ErrPending) {
				b.RetryCount++
			}
		}
		if b.RetryCount >= e.opts.MaxRetries {
			g.Status = StatusDLQ
			op := "rollback"
			if commit {
				op = "commit"
			}
			record := &store.DLQRecord{XID: b.XID, BranchID: b.BranchID, Operation: op, RetryCount: b.RetryCount, LastError: cause.Error(), CreatedAtUnixMs: time.Now().UnixMilli()}
			if app, err := taxonomy.ParseApplicationData(b.ApplicationData); err == nil && !b.ExternalRM {
				var control store.BranchControlRecord
				key := store.BranchKey(b.XID, app.IdempotencyKey)
				if err := store.GetJSONTx(tx, store.BucketBranchControl, key, &control); err == nil {
					if control.BranchID != b.BranchID {
						return errors.New("dead letter branch identity mismatch")
					}
					if !taxonomy.CanTransition(control.Status, taxonomy.StatusDLQExhausted) {
						return store.ErrInvalidTransition
					}
					control.Status = taxonomy.StatusDLQExhausted
					control.ErrorMessage = cause.Error()
					record.IdempotencyKey = app.IdempotencyKey
					record.Record = &control
					if err := store.PutJSONTx(tx, store.BucketBranchControl, key, &control); err != nil {
						return err
					}
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
			}
			if err := store.PutJSONTx(tx, store.BucketDLQ, store.BranchIDKey(b.XID, b.BranchID), record); err != nil {
				return err
			}
		}
		if err := store.PutJSONTx(tx, store.BucketBranchSessions, store.BranchIDKey(b.XID, b.BranchID), b); err != nil {
			return err
		}
		return store.PutJSONTx(tx, store.BucketGlobalSessions, g.XID, g)
	})
	if err != nil {
		return err
	}
	return cause
}

// Replay makes one previously exhausted branch eligible for durable recovery.
func (e *Engine) Replay(ctx context.Context, xid string, id int64) error {
	if err := e.active(ctx); err != nil {
		return err
	}
	unlock := e.lock(xid)
	err := e.store.Update(func(tx *bolt.Tx) error {
		var g GlobalSession
		var b BranchSession
		if err := store.GetJSONTx(tx, store.BucketGlobalSessions, xid, &g); err != nil {
			return err
		}
		if err := store.GetJSONTx(tx, store.BucketBranchSessions, store.BranchIDKey(xid, id), &b); err != nil {
			return err
		}
		if g.Status != StatusDLQ {
			return ErrInvalidState
		}
		b.RetryCount = 0
		b.LastError = ""
		if g.Decision == "commit" {
			g.Status = StatusCommitRetrying
		} else {
			g.Status = StatusRollbackRetrying
		}
		if app, err := taxonomy.ParseApplicationData(b.ApplicationData); err == nil && !b.ExternalRM {
			var control store.BranchControlRecord
			key := store.BranchKey(xid, app.IdempotencyKey)
			if err := store.GetJSONTx(tx, store.BucketBranchControl, key, &control); err == nil {
				if control.Status == taxonomy.StatusDLQExhausted {
					control.Status = taxonomy.StatusRollbacking
					if g.Decision == "commit" {
						control.Status = taxonomy.StatusCommitting
					}
					if err := store.PutJSONTx(tx, store.BucketBranchControl, key, &control); err != nil {
						return err
					}
				}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		if err := store.PutJSONTx(tx, store.BucketBranchSessions, store.BranchIDKey(xid, id), &b); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(store.BucketDLQ)).Delete([]byte(store.BranchIDKey(xid, id))); err != nil {
			return err
		}
		return store.PutJSONTx(tx, store.BucketGlobalSessions, xid, &g)
	})
	unlock()
	if err != nil {
		return err
	}
	g, err := e.Get(ctx, xid)
	if err != nil {
		return err
	}
	return e.finish(ctx, xid, g.Decision == "commit")
}
func (e *Engine) recoveryLoop() {
	defer close(e.done)
	ticker := time.NewTicker(e.opts.RecoveryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
		case <-e.wake:
		}
		e.recover()
	}
}
func (e *Engine) recover() {
	if e.remote != nil {
		ctx, cancel := context.WithTimeout(e.ctx, e.opts.CallbackTimeout)
		_, err := e.remote.connect(ctx)
		cancel()
		if err != nil {
			return
		}
	}
	gs, err := e.List(e.ctx)
	if err != nil {
		return
	}
	for _, g := range gs {
		if e.ctx.Err() != nil {
			return
		}
		switch g.Status {
		case StatusBegin, StatusAwaitingApproval:

			if g.Decision == "" && g.DeadlineUnixMS <= time.Now().UnixMilli() {
				_ = e.Rollback(e.ctx, g.XID)
			}
		case StatusRollbacking, StatusRollbackRetrying:
			_ = e.Rollback(e.ctx, g.XID)
		case StatusCommitting, StatusCommitRetrying:
			_ = e.Commit(e.ctx, g.XID)
		}
	}
}
