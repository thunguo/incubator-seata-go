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
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

func leaseOpen(t *testing.T, path string, recovery time.Duration) (*Coordinator, func()) {
	t.Helper()
	s, err := store.Open(path, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: recovery})
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	r, err := rm.NewRouterRM(s, e, rm.NewCallbackDispatcher(time.Second), nil, t.TempDir())
	if err != nil {
		_ = e.Close()
		_ = s.Close()
		t.Fatal(err)
	}
	e.SetHandler(r)
	return &Coordinator{Store: s, TC: e, Router: r}, func() { _ = e.Close(); _ = s.Close() }
}

func leaseBegin(t *testing.T, c *Coordinator, timeout time.Duration) *tc.GlobalSession {
	t.Helper()
	g, err := c.TC.Begin(context.Background(), t.Name(), timeout)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func leasePrepare(t *testing.T, c *Coordinator, xid, key string, level taxonomy.SideEffectLevel, register bool) *store.BranchControlRecord {
	t.Helper()
	prepared, err := c.Store.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: xid, SessionId: "lease-session", IdempotencyKey: key, ToolName: "create_resource", Level: pb.SideEffectLevel(level), ForwardArgsJson: `{"name":"example"}`, CompensateToolName: "delete_resource"})
	if err != nil {
		t.Fatal(err)
	}
	r := prepared.Record
	if register {
		data, err := (taxonomy.ApplicationData{XID: xid, SessionID: r.SessionID, IdempotencyKey: key, Level: r.Level}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.TC.Register(context.Background(), &tc.BranchSession{XID: xid, BranchID: r.BranchID, BranchType: branch.BranchTypeSAGA, ResourceID: "agent:lease-test", ApplicationData: data}); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func leaseClaim(t *testing.T, c *Coordinator, xid string) {
	t.Helper()
	if err := c.Store.PutClaim(&store.SecurityClaim{ClaimID: xid, SessionID: "lease-session", ProducedByXid: xid, ClaimType: "tested"}); err != nil {
		t.Fatal(err)
	}
}

func leaseWait(t *testing.T, description string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", description)
}

func leaseClaimsInvalidated(t *testing.T, c *Coordinator) bool {
	t.Helper()
	claims, err := c.Store.ListClaims("lease-session")
	if err != nil {
		t.Fatal(err)
	}
	return len(claims) == 1 && claims[0].Invalidated
}

func TestLeaseManagerRevokesClaimsAfterTCExpiresEmptyTransaction(t *testing.T) {
	c, closeStore := leaseOpen(t, filepath.Join(t.TempDir(), "lease.db"), 5*time.Millisecond)
	defer closeStore()
	m := newLeaseManager(c, 5*time.Millisecond)
	defer m.Close()
	g := leaseBegin(t, c, 25*time.Millisecond)
	leaseClaim(t, c, g.XID)
	leaseWait(t, "empty transaction timeout and claim revocation", func() bool {
		current, err := c.TC.Get(context.Background(), g.XID)
		return err == nil && current.Decision == "rollback" && current.Status == tc.StatusRollbacked && leaseClaimsInvalidated(t, c)
	})
}

func TestLeaseManagerReopenDistinguishesPermissionFromUnknownEffect(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		name := "interrupted_preparation"
		if allowed {
			name = "unknown_forward_outcome"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "restart.db")
			c, closeStore := leaseOpen(t, path, time.Hour)
			g := leaseBegin(t, c, time.Minute)
			r := leasePrepare(t, c, g.XID, "resource", taxonomy.L2SagaAPI, true)
			if allowed {
				if err := c.Store.UpdateBranch(g.XID, r.IdempotencyKey, func(v *store.BranchControlRecord) error { v.ForwardAllowed = true; return nil }); err != nil {
					t.Fatal(err)
				}
			}
			leaseClaim(t, c, g.XID)
			if err := c.TC.Rollback(context.Background(), g.XID); !errors.Is(err, tc.ErrPending) {
				t.Fatalf("trying branch must stay pending: %v", err)
			}
			closeStore()

			c, closeStore = leaseOpen(t, path, 5*time.Millisecond)
			defer closeStore()
			var physicalCalls atomic.Int32
			unregister, err := c.Router.Callbacks.RegisterLocalExecutor("lease-session", func(_ context.Context, cmd *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
				physicalCalls.Add(1)
				return &pb.WorkerCallbackResponse{WorkerSessionId: cmd.SessionId, CommandId: cmd.CommandId, Xid: cmd.Xid, BranchId: cmd.BranchId, Success: true}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer unregister()
			m := newLeaseManager(c, 5*time.Millisecond)
			defer m.Close()
			leaseWait(t, "durable claim revocation after reopen", func() bool { return leaseClaimsInvalidated(t, c) })
			if allowed {
				for i := 0; i < 3; i++ {
					if err := m.Reconcile(context.Background()); err != nil {
						t.Fatal(err)
					}
					if err := c.TC.Rollback(context.Background(), g.XID); !errors.Is(err, tc.ErrPending) {
						t.Fatalf("unknown forward result became terminal: %v", err)
					}
				}
				current, err := c.Store.GetBranch(g.XID, r.IdempotencyKey)
				if err != nil || current.Status != taxonomy.StatusTrying || current.ReversionSummary != "" {
					t.Fatalf("unknown physical effect declared restored: %+v (%v)", current, err)
				}
			} else {
				leaseWait(t, "interrupted prepare recovery through ordinary RM rollback", func() bool {
					current, err := c.Store.GetBranch(g.XID, r.IdempotencyKey)
					global, globalErr := c.TC.Get(context.Background(), g.XID)
					return err == nil && globalErr == nil && current.Status == taxonomy.StatusRollbacked && global.Status == tc.StatusRollbacked
				})
			}
			if physicalCalls.Load() != 0 {
				t.Fatalf("recovery executed %d unknown external compensations", physicalCalls.Load())
			}
		})
	}
}

func TestLeaseManagerRecoversOrphanedPreparationAndStageAfterReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orphan.db")
	c, closeStore := leaseOpen(t, path, time.Hour)
	g := leaseBegin(t, c, time.Minute)
	trying := leasePrepare(t, c, g.XID, "orphan-pre", taxonomy.L2SagaAPI, false)
	staged := leasePrepare(t, c, g.XID, "orphan-stage", taxonomy.L3DeferredTCC, false)
	sql := leasePrepare(t, c, g.XID, "orphan-sql", taxonomy.L1SQLAT, false)
	unknown := leasePrepare(t, c, g.XID, "orphan-allowed", taxonomy.L2SagaAPI, false)
	if err := c.Store.UpdateBranch(g.XID, unknown.IdempotencyKey, func(v *store.BranchControlRecord) error { v.ForwardAllowed = true; return nil }); err != nil {
		t.Fatal(err)
	}
	live := leaseBegin(t, c, time.Minute)
	liveStage := leasePrepare(t, c, live.XID, "live-stage", taxonomy.L3DeferredTCC, false)
	if err := c.TC.Rollback(context.Background(), g.XID); err != nil {
		t.Fatal(err)
	}
	closeStore()

	c, closeStore = leaseOpen(t, path, time.Hour)
	defer closeStore()
	m := newLeaseManager(c, time.Hour)
	defer m.Close()
	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	leaseWait(t, "orphan preparation and staged action recovery", func() bool {
		for _, record := range []*store.BranchControlRecord{trying, staged} {
			current, err := c.Store.GetBranch(g.XID, record.IdempotencyKey)
			if err != nil || current.Status != taxonomy.StatusRollbacked {
				return false
			}
		}
		return true
	})
	for _, record := range []*store.BranchControlRecord{trying, staged} {
		current, err := c.Store.GetBranch(g.XID, record.IdempotencyKey)
		if err != nil || current.Status != taxonomy.StatusRollbacked {
			t.Fatalf("orphan not safely retired: %+v (%v)", current, err)
		}
	}
	if _, err := c.Store.GetStaged(g.XID, staged.BranchID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("aborted orphan stage retained: %v", err)
	}
	sqlCurrent, err := c.Store.GetBranch(g.XID, sql.IdempotencyKey)
	if err != nil || sqlCurrent.Status == taxonomy.StatusRollbacked || sqlCurrent.ReversionSummary != "" {
		t.Fatalf("orphan SQL requires source undo reconciliation: %+v (%v)", sqlCurrent, err)
	}
	current, err := c.Store.GetBranch(g.XID, unknown.IdempotencyKey)
	if err != nil || current.Status != taxonomy.StatusTrying || current.ReversionSummary != "" {
		t.Fatalf("unknown orphan effect falsely retired: %+v (%v)", current, err)
	}
	if _, err := c.Store.GetStaged(live.XID, liveStage.BranchID); err != nil {
		t.Fatalf("undecided live stage was discarded: %v", err)
	}
	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatalf("recovery must be idempotent: %v", err)
	}
}

func TestLeaseManagerSkipsActivePreparationAndContinuesRevokingClaims(t *testing.T) {
	c, closeStore := leaseOpen(t, filepath.Join(t.TempDir(), "active.db"), 5*time.Millisecond)
	defer closeStore()
	g := leaseBegin(t, c, time.Minute)
	r := leasePrepare(t, c, g.XID, "active-pre", taxonomy.L2SagaAPI, false)
	if err := c.TC.Rollback(context.Background(), g.XID); err != nil {
		t.Fatal(err)
	}
	// A preparation critical section can last longer than another transaction's
	// lease. It must neither be retired nor hold up that lease's claim revocation.
	unlock := c.operationLock(g.XID)
	held := true
	defer func() {
		if held {
			unlock()
		}
	}()
	m := newLeaseManager(c, 5*time.Millisecond)
	defer m.Close()
	done := make(chan error, 1)
	go func() { done <- m.Reconcile(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("reconciliation blocked on active preparation")
	}
	other := leaseBegin(t, c, 25*time.Millisecond)
	leaseClaim(t, c, other.XID)
	leaseWait(t, "unrelated expired transaction claim revocation during active preparation", func() bool { return leaseClaimsInvalidated(t, c) })
	current, err := c.Store.GetBranch(g.XID, r.IdempotencyKey)
	if err != nil || current.Status != taxonomy.StatusTrying {
		t.Fatalf("live preparation was misclassified: %+v (%v)", current, err)
	}
	go func() { done <- m.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("lease manager shutdown blocked on active preparation")
	}
	unlock()
	held = false
	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	current, err = c.Store.GetBranch(g.XID, r.IdempotencyKey)
	if err != nil || current.Status != taxonomy.StatusRollbacked {
		t.Fatalf("interrupted preparation did not recover after operation finished: %+v (%v)", current, err)
	}
}
