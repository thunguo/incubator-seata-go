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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

func TestRemoteUnsolicitedCommitCannotBypassAgentGuard(t *testing.T) {
	ctx := context.Background()
	server, _ := testEngine(t, Options{})
	wire, err := StartWireServer(server, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wire.Close() })
	remote, s := testEngine(t, Options{Mode: "remote", RemoteAddress: wire.Addr().String(), CallbackTimeout: time.Second})
	var commits, rollbacks, guardCalls atomic.Int32
	var rejected atomic.Bool
	rejected.Store(true)
	remote.SetHandler(HandlerFuncs{
		CommitFunc:   func(context.Context, *BranchSession) error { commits.Add(1); return nil },
		RollbackFunc: func(context.Context, *BranchSession) error { rollbacks.Add(1); return nil },
	})
	remote.SetCommitGuard(func(_ context.Context, xid string) error {
		// The independent policy is scoped by durable agent metadata, as in
		// the coordinator hook; ordinary native Seata traffic keeps its behavior.
		if _, err := s.GetSession(xid); errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		guardCalls.Add(1)
		if rejected.Load() {
			return errors.New("artifact hash changed after security verification")
		}
		return nil
	})
	g := begin(t, remote, time.Minute)
	if err := s.PutSession(&store.AgentTxSession{XID: g.XID, SessionID: "guarded-agent"}); err != nil {
		t.Fatal(err)
	}
	b := register(t, remote, g, 701, "")
	// Commit directly at the remote TC. The local coordinator and its ordinary
	// Engine.Commit preflight are intentionally absent from this path.
	if err := server.Commit(ctx, g.XID); err == nil {
		t.Fatal("remote commit bypassed the independent local policy")
	}
	local, err := remote.Get(ctx, g.XID)
	if err != nil || local.Decision != "commit" || local.Status != StatusCommitRetrying || !strings.Contains(local.LastError, "artifact hash changed") {
		t.Fatalf("remote commit decision must remain durable and pending: %+v (%v)", local, err)
	}
	global, err := server.Get(ctx, g.XID)
	if err != nil || global.Decision != "commit" || global.Status != StatusCommitRetrying {
		t.Fatalf("remote TC must retain retryable commit: %+v (%v)", global, err)
	}
	localBranch, err := remote.GetBranch(ctx, g.XID, b.BranchID)
	if err != nil || localBranch.Status == branch.BranchStatusPhasetwoCommitted || localBranch.RetryCount != 0 {
		t.Fatalf("rejected policy consumed a physical branch or local retry budget: %+v (%v)", localBranch, err)
	}
	if commits.Load() != 0 || guardCalls.Load() < 1 {
		t.Fatalf("policy gate did not precede the physical callback: commits=%d, checks=%d", commits.Load(), guardCalls.Load())
	}
	if err := remote.Rollback(ctx, g.XID); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("local rollback must reject the remote commit decision: %v", err)
	}
	serverBranch, err := server.GetBranch(ctx, g.XID, b.RemoteBranchID)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.Rollback(ctx, serverBranch); err == nil {
		t.Fatal("contradictory remote rollback callback was accepted")
	}
	if rollbacks.Load() != 0 {
		t.Fatal("a rejected remote commit was falsely compensated")
	}
	// Restoring the verified artifact permits the TC's normal retry to finish.
	rejected.Store(false)
	if err := server.Commit(ctx, g.XID); err != nil {
		t.Fatalf("safe commit retry failed: %v", err)
	}
	if commits.Load() != 1 {
		t.Fatalf("physical commit count after safe retry = %d", commits.Load())
	}
	if err := remote.Commit(ctx, g.XID); err != nil {
		t.Fatal(err)
	}
	local, err = remote.Get(ctx, g.XID)
	if err != nil || local.Decision != "commit" || local.Status != StatusCommitted {
		t.Fatalf("safe remote outcome did not reconcile: %+v (%v)", local, err)
	}
	// A non-agent transaction still passes the same installed hook.
	native := begin(t, remote, time.Minute)
	register(t, remote, native, 702, "")
	rejected.Store(true)
	if err := server.Commit(ctx, native.XID); err != nil {
		t.Fatalf("agent policy changed unrelated native commit: %v", err)
	}
}

type remoteApprovalHandler struct {
	commits       atomic.Int32
	checks        atomic.Int32
	approvalsOpen atomic.Bool
	branchCount   int
}

func (h *remoteApprovalHandler) Commit(context.Context, *BranchSession) error {
	h.commits.Add(1)
	return nil
}
func (h *remoteApprovalHandler) Rollback(context.Context, *BranchSession) error { return nil }
func (h *remoteApprovalHandler) ValidateCommit(_ context.Context, branches []*BranchSession) error {
	h.checks.Add(1)
	if !h.approvalsOpen.Load() {
		if len(branches) != h.branchCount {
			return errors.New("approval preflight omitted another pending branch")
		}
		return ErrAwaitingApproval
	}
	return nil
}

type remotePendingConfirmHandler struct {
	approvalChecks atomic.Int32
	attempts       atomic.Int32
	canComplete    atomic.Bool
	completed      atomic.Int32
}

func (h *remotePendingConfirmHandler) ValidateCommit(context.Context, []*BranchSession) error {
	h.approvalChecks.Add(1)
	if h.attempts.Load() != 0 {
		return errors.New("confirm already started; approval preflight is no longer applicable")
	}
	return nil
}
func (h *remotePendingConfirmHandler) Commit(context.Context, *BranchSession) error {
	h.attempts.Add(1)
	if !h.canComplete.Load() {
		return ErrPending
	}
	h.completed.Add(1)
	return nil
}
func (h *remotePendingConfirmHandler) Rollback(context.Context, *BranchSession) error { return nil }

func TestRemoteCommitApprovalPreflightSurvivesPendingConfirmAndRestart(t *testing.T) {
	ctx := context.Background()
	server, _ := testEngine(t, Options{})
	wire, err := StartWireServer(server, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wire.Close() })
	opts := Options{Mode: "remote", RemoteAddress: wire.Addr().String(), CallbackTimeout: time.Second, RecoveryInterval: time.Hour}
	remote, s := testEngine(t, opts)
	h := &remotePendingConfirmHandler{}
	var guardCalls atomic.Int32
	guard := func(context.Context, string) error { guardCalls.Add(1); return nil }
	remote.SetCommitGuard(guard)
	remote.SetHandler(h)
	g := begin(t, remote, time.Minute)
	register(t, remote, g, 901, "")
	if err := server.Commit(ctx, g.XID); err == nil {
		t.Fatal("pending confirm unexpectedly committed")
	}
	var preflightComplete bool
	if err := s.GetJSON(bucketRemoteCommitPreflight, g.XID, &preflightComplete); err != nil || !preflightComplete {
		t.Fatalf("approval preflight was not durably recorded: %v", err)
	}
	path := s.DB().Path()
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	h.canComplete.Store(true)
	reopened, err := store.Open(path, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewEngine(reopened, opts)
	if err != nil {
		_ = reopened.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close(); _ = reopened.Close() })
	restarted.SetCommitGuard(guard)
	restarted.SetHandler(h)
	// Resource re-registration and normal recovery now deliver the pending
	// confirm again. Its immutable approval preflight must not be repeated.
	waitStatus(t, restarted, g.XID, StatusCommitted)
	if h.attempts.Load() < 2 || h.completed.Load() != 1 || h.approvalChecks.Load() != 1 || guardCalls.Load() != h.attempts.Load() {
		t.Fatalf("restart commit checks: attempts=%d completed=%d approval=%d guard=%d", h.attempts.Load(), h.completed.Load(), h.approvalChecks.Load(), guardCalls.Load())
	}
}

func TestRemoteUnsolicitedCommitPreflightsEveryApprovalBeforeEffects(t *testing.T) {
	ctx := context.Background()
	server, _ := testEngine(t, Options{})
	wire, err := StartWireServer(server, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wire.Close() })
	remote, _ := testEngine(t, Options{Mode: "remote", RemoteAddress: wire.Addr().String(), CallbackTimeout: time.Second})
	h := &remoteApprovalHandler{branchCount: 2}
	remote.SetHandler(h)
	var guardCalls atomic.Int32
	remote.SetCommitGuard(func(context.Context, string) error { guardCalls.Add(1); return nil })
	g := begin(t, remote, time.Minute)
	register(t, remote, g, 801, "")
	register(t, remote, g, 802, "")
	if err := server.Commit(ctx, g.XID); err == nil || !strings.Contains(err.Error(), ErrAwaitingApproval.Error()) {
		t.Fatalf("remote commit did not wait for all local approvals: %v", err)
	}
	if h.commits.Load() != 0 || h.checks.Load() < 1 || guardCalls.Load() != 0 {
		t.Fatalf("approval preflight ordering failed: commits=%d approvals=%d guard=%d", h.commits.Load(), h.checks.Load(), guardCalls.Load())
	}
	local, err := remote.Get(ctx, g.XID)
	if err != nil || local.Decision != "commit" || local.Status != StatusCommitRetrying {
		t.Fatalf("unapproved remote commit lost irreversible decision: %+v (%v)", local, err)
	}
	h.approvalsOpen.Store(true)
	if err := server.Commit(ctx, g.XID); err != nil {
		t.Fatalf("approval retry could not complete: %v", err)
	}
	if h.commits.Load() != 2 || guardCalls.Load() != 2 {
		t.Fatalf("approved remote callback count: commits=%d guard=%d", h.commits.Load(), guardCalls.Load())
	}
}
