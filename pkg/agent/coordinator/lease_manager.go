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

package coordinator

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

// LeaseManager reconciles agent metadata with the TC's durable decisions. The
// TC owns lease expiration and phase two; this worker closes the recovery gap
// for claims and prepares interrupted before forward execution was permitted.
type LeaseManager struct {
	coordinator *Coordinator
	cancel      context.CancelFunc
	done        chan struct{}
	closeOnce   sync.Once
}

func newLeaseManager(c *Coordinator, interval time.Duration) *LeaseManager {
	if interval <= 0 {
		interval = time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &LeaseManager{coordinator: c, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(m.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			// Include startup recovery instead of waiting for the first lease tick.
			_ = m.Reconcile(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return m
}

// Close stops reconciliation before the coordinator's store is closed.
func (m *LeaseManager) Close() error {
	m.closeOnce.Do(func() {
		m.cancel()
		<-m.done
	})
	return nil
}

// Reconcile may also be called after explicit rollback to make recovery
// observable without waiting for the periodic worker. Active preparations are
// skipped and retried on the next pass.
func (m *LeaseManager) Reconcile(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c := m.coordinator
	if c == nil || c.Store == nil || c.TC == nil {
		return errors.New("lease manager requires coordinator, store and TC")
	}
	globals, err := c.TC.List(ctx)
	if err != nil {
		return err
	}
	var failures []error
	// Revoke all rolled-back transactions first. A slow preparation on one XID
	// must not delay revocation of claims produced by unrelated transactions.
	for _, g := range globals {
		if err := ctx.Err(); err != nil {
			return err
		}
		if g.Decision == "rollback" {
			if _, err := c.Store.InvalidateClaims(g.XID); err != nil {
				failures = append(failures, fmt.Errorf("revoke claims for %s: %w", g.XID, err))
			}
			if c.Policy != nil {
				if err := c.Policy.InvalidateCausalGraph(g.XID); err != nil {
					failures = append(failures, fmt.Errorf("invalidate causal graph for %s: %w", g.XID, err))
				}
			}
		}
	}
	for _, g := range globals {
		if err := ctx.Err(); err != nil {
			return err
		}
		if g.Decision != "rollback" {
			continue
		}
		if err := m.reconcileBranches(ctx, g.XID); err != nil {
			failures = append(failures, fmt.Errorf("recover preparation for %s: %w", g.XID, err))
		}
	}
	return errors.Join(failures...)
}

func (m *LeaseManager) reconcileBranches(ctx context.Context, xid string) error {
	c := m.coordinator
	records, err := c.Store.ListBranches(xid)
	if err != nil {
		return err
	}
	needsRecovery := false
	for _, r := range records {
		if !r.ForwardAllowed {
			switch r.Status {
			case taxonomy.StatusTrying, taxonomy.StatusTryFailed, taxonomy.StatusStaged, taxonomy.StatusAwaitingApproval, taxonomy.StatusRollbacking:
				needsRecovery = true
			case taxonomy.StatusRollbacked:
				needsRecovery = r.Level == taxonomy.L3DeferredTCC
			}
		}
		if needsRecovery {
			break
		}
	}
	if !needsRecovery {
		return nil
	}
	// PreExecute holds this mutex until it has durably recorded permission.
	// Skip a live operation so other claims and shutdown never wait for it.
	unlock, acquired := c.tryOperationLock(xid)
	if !acquired {
		return nil
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	g, err := c.TC.Get(ctx, xid)
	if err != nil {
		return err
	}
	if g.Decision != "rollback" {
		return nil
	}
	records, err = c.Store.ListBranches(xid)
	if err != nil {
		return err
	}
	registered := make(map[int64]bool, len(g.BranchIDs))
	for _, id := range g.BranchIDs {
		registered[id] = true
	}
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.ForwardAllowed {
			// The caller may have performed an external effect before crashing.
			// Its eventual report or explicit recovery must resolve that result.
			continue
		}
		if r.Status == taxonomy.StatusTrying {
			if err := c.Store.UpdateBranch(xid, r.IdempotencyKey, func(current *store.BranchControlRecord) error {
				if current.Status == taxonomy.StatusTrying && !current.ForwardAllowed {
					current.Status = taxonomy.StatusTryFailed
					current.ErrorMessage = "Preparation interrupted before forward execution was authorized."
				}
				return nil
			}); err != nil {
				return err
			}
		}
		if g.Status != tc.StatusRollbacked || registered[r.BranchID] {
			// Registered branches retain their TC locks and use ordinary RM phase
			// two. No physical compensation is dispatched by this worker.
			continue
		}
		if err := m.finishUnregistered(xid, r.IdempotencyKey); err != nil {
			return err
		}
	}
	return nil
}

func (m *LeaseManager) finishUnregistered(xid, key string) error {
	s := m.coordinator.Store
	r, err := s.GetBranch(xid, key)
	if err != nil {
		return err
	}
	if r.ForwardAllowed {
		return nil
	}
	if r.Level == taxonomy.L1SQLAT {
		// Native AT commits its source transaction before registering the agent
		// wrapper branch. An orphaned wrapper therefore still needs its source
		// undo marker reconciled; absence of permission is not enough evidence.
		return nil
	}
	switch r.Status {
	case taxonomy.StatusTryFailed, taxonomy.StatusStaged, taxonomy.StatusAwaitingApproval:
		if _, err := s.CASBranch(xid, key, r.Status, taxonomy.StatusRollbacking); err != nil {
			return err
		}
	case taxonomy.StatusRollbacking, taxonomy.StatusRollbacked:
	default:
		// In particular, a TRIED record is not proof that no physical effect
		// occurred, even if an older record lacks the permission marker.
		return nil
	}
	if r.Level == taxonomy.L3DeferredTCC {
		if err := s.DeleteStaged(xid, r.BranchID); err != nil {
			return err
		}
	}
	return s.UpdateBranch(xid, key, func(current *store.BranchControlRecord) error {
		if current.Status == taxonomy.StatusRollbacking && !current.ForwardAllowed {
			current.Status = taxonomy.StatusRollbacked
			current.ReversionSummary = "Preparation ended before forward execution was authorized; discarded local staging without executing an external action."
		}
		return nil
	})
}
