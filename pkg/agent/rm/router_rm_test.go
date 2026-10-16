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

package rm

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	baserm "seata.apache.org/seata-go/v2/pkg/rm"
)

func TestRouterPreflightAllApprovalsBeforeAnyPhysicalCommit(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "router.db"), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	d := NewCallbackDispatcher(time.Second)
	r, err := NewRouterRM(s, e, d, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e.SetHandler(r)
	var mu sync.Mutex
	var sent []string
	unregister, err := d.RegisterLocalExecutor("approvals", func(ctx context.Context, c *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		mu.Lock()
		sent = append(sent, c.TargetFunctionName)
		mu.Unlock()
		return &pb.WorkerCallbackResponse{WorkerSessionId: c.SessionId, CommandId: c.CommandId, Xid: c.Xid, BranchId: c.BranchId, Success: true, ResultJson: `{"sent":true}`}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	for _, commit := range []bool{true, false} {
		g, err := e.Begin(ctx, "approval-preflight", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.PutSession(&store.AgentTxSession{XID: g.XID, SessionID: "approvals"}); err != nil {
			t.Fatal(err)
		}
		var records []*store.BranchControlRecord
		for step, name := range []string{"first_mail", "second_mail"} {
			checked, err := s.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: g.XID, SessionId: "approvals", StepIndex: int32(step), ToolName: name, Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, IdempotencyKey: name, ForwardArgsJson: `{"to":"example.invalid"}`, RequireHumanApproval: step == 1})
			if err != nil {
				t.Fatal(err)
			}
			rec := checked.Record
			records = append(records, rec)
			app, err := (taxonomy.ApplicationData{SessionID: rec.SessionID, IdempotencyKey: rec.IdempotencyKey, Level: rec.Level}).Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = e.Register(ctx, &tc.BranchSession{XID: g.XID, BranchID: rec.BranchID, BranchType: branch.BranchTypeSAGA, ResourceID: "seata-agent:" + name, ApplicationData: app}); err != nil {
				t.Fatal(err)
			}
		}
		err = e.Commit(ctx, g.XID)
		if !errors.Is(err, tc.ErrAwaitingApproval) {
			t.Fatalf("expected approval wait: %v", err)
		}
		mu.Lock()
		count := len(sent)
		mu.Unlock()
		expected := 0
		if !commit {
			expected = 2
		}
		if count != expected {
			t.Fatalf("physical call before all approvals: %v", sent)
		}
		if commit {
			if err = r.Deferred.ResolveApproval(ctx, g.XID, records[1].BranchID, true, "admin", "reviewed"); err != nil {
				t.Fatal(err)
			}
			if err = e.Commit(ctx, g.XID); err != nil {
				t.Fatal(err)
			}
			if err = e.Commit(ctx, g.XID); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			actual := append([]string(nil), sent...)
			mu.Unlock()
			if !reflect.DeepEqual(actual, []string{"first_mail", "second_mail"}) {
				t.Fatal(actual)
			}
		} else {
			if err = e.Rollback(ctx, g.XID); err != nil {
				t.Fatal(err)
			}
			for _, rec := range records {
				after, err := s.GetBranch(g.XID, rec.IdempotencyKey)
				if err != nil {
					t.Fatal(err)
				}
				if after.Status != taxonomy.StatusRollbacked {
					t.Fatal(after)
				}
			}
		}
		for _, rec := range records {
			if _, err = s.GetStaged(g.XID, rec.BranchID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("staged arguments retained after terminal: %v", err)
			}
		}
	}
}

type nativeDelegate struct {
	baserm.ResourceManager
	calls     []string
	resources sync.Map
}

func (n *nativeDelegate) GetBranchType() branch.BranchType { return branch.BranchTypeSAGA }
func (n *nativeDelegate) BranchCommit(context.Context, baserm.BranchResource) (branch.BranchStatus, error) {
	n.calls = append(n.calls, "commit")
	return branch.BranchStatusPhasetwoCommitted, nil
}
func (n *nativeDelegate) BranchRollback(context.Context, baserm.BranchResource) (branch.BranchStatus, error) {
	n.calls = append(n.calls, "rollback")
	return branch.BranchStatusPhasetwoRollbacked, nil
}
func (n *nativeDelegate) LockQuery(context.Context, baserm.LockQueryParam) (bool, error) {
	n.calls = append(n.calls, "lock")
	return true, nil
}
func (n *nativeDelegate) GetCachedResources() *sync.Map { return &n.resources }
func TestRouterPreservesNativeSagaDelegate(t *testing.T) {
	cache := baserm.GetRmCacheInstance()
	previous := optionalNativeManager(branch.BranchTypeSAGA)
	defer func() {
		cache.UnregisterResourceManager(branch.BranchTypeSAGA)
		if previous != nil {
			cache.RegisterResourceManager(previous)
		}
	}()
	native := &nativeDelegate{}
	cache.RegisterResourceManager(native)
	r := &RouterRM{}
	r.InstallNative()
	r.InstallNative()
	if cache.GetResourceManager(branch.BranchTypeSAGA) != r {
		t.Fatal("router not installed")
	}
	ctx := context.Background()
	resource := baserm.BranchResource{ApplicationData: []byte(`{"native_saga":true}`)}
	if _, err := r.BranchCommit(ctx, resource); err != nil {
		t.Fatal(err)
	}
	if _, err := r.BranchRollback(ctx, resource); err != nil {
		t.Fatal(err)
	}
	if _, err := r.LockQuery(ctx, baserm.LockQueryParam{BranchType: branch.BranchTypeSAGA}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(native.calls, []string{"commit", "rollback", "lock"}) {
		t.Fatal(native.calls)
	}
	if r.GetCachedResources() != native.GetCachedResources() {
		t.Fatal("native resources lost")
	}
}

func TestRouterDLQReplayKeepsRollbackDecisionAndLock(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "dlq.db"), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: time.Hour, MaxRetries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	d := NewCallbackDispatcher(time.Second)
	r, err := NewRouterRM(s, e, d, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e.SetHandler(r)
	attempts := 0
	unregister, err := d.RegisterLocalExecutor("dlq-worker", func(ctx context.Context, c *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		attempts++
		return &pb.WorkerCallbackResponse{WorkerSessionId: c.SessionId, CommandId: c.CommandId, Xid: c.Xid, BranchId: c.BranchId, Success: attempts > 1, Retryable: true, ResultJson: `{}`, ErrorMessage: "temporary provider error"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	g, err := e.Begin(ctx, "dlq", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := s.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: g.XID, SessionId: "dlq-worker", ToolName: "create", IdempotencyKey: "create", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API, ForwardArgsJson: `{}`, CompensateToolName: "delete"})
	if err != nil {
		t.Fatal(err)
	}
	record := checked.Record
	if err = s.UpdateBranch(g.XID, record.IdempotencyKey, func(v *store.BranchControlRecord) error {
		v.Status = taxonomy.StatusTried
		v.ForwardResultJSON = `{"id":"res_101"}`
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app, err := (taxonomy.ApplicationData{SessionID: record.SessionID, IdempotencyKey: record.IdempotencyKey, Level: record.Level}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.Register(ctx, &tc.BranchSession{XID: g.XID, BranchID: record.BranchID, BranchType: branch.BranchTypeSAGA, ResourceID: "seata-agent", LockKey: "agent_lock:test:resource", ApplicationData: app}); err != nil {
		t.Fatal(err)
	}
	if err = e.Rollback(ctx, g.XID); err == nil {
		t.Fatal("failed compensation reported success")
	}
	state, err := s.GetBranch(g.XID, record.IdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != taxonomy.StatusDLQExhausted {
		t.Fatal(state.Status)
	}
	other, err := e.Begin(ctx, "other", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	contender := &tc.BranchSession{XID: other.XID, BranchType: branch.BranchTypeSAGA, ResourceID: "seata-agent", LockKey: "agent_lock:test:resource"}
	if _, err = e.Register(ctx, contender); !errors.Is(err, tc.ErrLockConflict) {
		t.Fatalf("failed branch lock released: %v", err)
	}
	if err = e.Replay(ctx, g.XID, record.BranchID); err != nil {
		t.Fatal(err)
	}
	global, err := e.Get(ctx, g.XID)
	if err != nil {
		t.Fatal(err)
	}
	if global.Decision != "rollback" || global.Status != tc.StatusRollbacked {
		t.Fatal(global)
	}
	if _, err = e.Register(ctx, contender); err != nil {
		t.Fatal(err)
	}
}
