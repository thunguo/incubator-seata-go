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

package rm

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

func deferredRecord(t *testing.T, s *store.Store, approval bool) *store.BranchControlRecord {
	t.Helper()
	if err := s.PutJSON(store.BucketGlobalSessions, "xid:deferred", &tc.GlobalSession{XID: "xid:deferred", Status: tc.StatusBegin}); err != nil {
		t.Fatal(err)
	}
	prepared, err := s.PrepareBranchExecution(&agenttxpb.ToolPreExecuteRequest{Xid: "xid:deferred", SessionId: "worker", StepIndex: 4, ToolName: "send_email", IdempotencyKey: "email-once", Level: agenttxpb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"to":"private@example.org","body":"private-content"}`, RequireHumanApproval: approval})
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Decision != agenttxpb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK || prepared.CachedResultJSON == "" {
		t.Fatalf("missing deterministic staged receipt: %+v", prepared)
	}
	return prepared.Record
}

func recordCommitDecision(t *testing.T, s *store.Store, r *store.BranchControlRecord) {
	t.Helper()
	if err := s.PutJSON(store.BucketGlobalSessions, r.XID, &tc.GlobalSession{XID: r.XID, Status: tc.StatusCommitting, Decision: "commit"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateBranch(r.XID, r.IdempotencyKey, func(stored *store.BranchControlRecord) error { stored.Status = taxonomy.StatusCommitting; return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestDeferredApprovalThenConfirmExactlyOnceAcknowledged(t *testing.T) {
	s := handlerStore(t)
	d := NewCallbackDispatcher(time.Second)
	h := NewDeferredTccHandler(s, d)
	r := deferredRecord(t, s, true)
	var calls atomic.Int32
	cleanup, err := d.RegisterLocalExecutor(r.SessionID, func(_ context.Context, cmd *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		calls.Add(1)
		if cmd.CommandType != agenttxpb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_DEFERRED_CONFIRM || cmd.TargetFunctionName != "send_email" || cmd.ArgsJson != `{"to":"private@example.org","body":"private-content"}` {
			t.Errorf("incorrect physical callback: %+v", cmd)
		}
		return &agenttxpb.WorkerCallbackResponse{Success: true, ResultJson: `{"sent":true}`}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.Confirm(context.Background(), r); !errors.Is(err, ErrAwaitingApproval) {
		t.Fatalf("approval gate: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("physical send happened during prepare or approval wait")
	}
	if err = h.ResolveApproval(context.Background(), r.XID, r.BranchID, true, "admin", "reviewed"); err != nil {
		t.Fatal(err)
	}
	if err = h.ResolveApproval(context.Background(), r.XID, r.BranchID, false, "attacker", "replay"); !errors.Is(err, ErrApprovalAlreadyResolved) {
		t.Fatalf("approval was reusable: %v", err)
	}
	if err = h.Confirm(context.Background(), r); err == nil {
		t.Fatal("physical confirm permitted without global decision")
	}
	if calls.Load() != 0 {
		t.Fatal("physical send preceded global commit decision")
	}
	recordCommitDecision(t, s, r)
	if err = h.Confirm(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	// A fresh dispatcher has no workers. A durable receipt still resolves it.
	h = NewDeferredTccHandler(s, NewCallbackDispatcher(time.Second))
	if err = h.Confirm(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("physical send repeated %d times", calls.Load())
	}
	stored, err := s.GetBranch(r.XID, r.IdempotencyKey)
	if err != nil || stored.ForwardResultJSON != `{"sent":true}` {
		t.Fatalf("receipt not durable: %+v %v", stored, err)
	}
	if err = s.UpdateBranch(r.XID, r.IdempotencyKey, func(stored *store.BranchControlRecord) error { stored.Status = taxonomy.StatusCommitted; return nil }); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteStaged(r.XID, r.BranchID); err != nil {
		t.Fatal(err)
	}
	audit, err := h.GetApprovalAudit(r.XID, r.BranchID)
	if err != nil || !audit.Approved || audit.Approver != "admin" || audit.Comment != "reviewed" || audit.PayloadSHA256 == "" {
		t.Fatalf("committed stage cleanup erased approval audit: %+v %v", audit, err)
	}
	if err = h.Confirm(context.Background(), r); err != nil {
		t.Fatalf("terminal confirmation lost idempotence: %v", err)
	}
}

func TestDeferredCancelNeverLeaksAndRejectIsFinal(t *testing.T) {
	s := handlerStore(t)
	d := NewCallbackDispatcher(time.Second)
	h := NewDeferredTccHandler(s, d)
	r := deferredRecord(t, s, true)
	var calls atomic.Int32
	cleanup, err := d.RegisterLocalExecutor(r.SessionID, func(context.Context, *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		calls.Add(1)
		return &agenttxpb.WorkerCallbackResponse{Success: true}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.ResolveApproval(context.Background(), r.XID, r.BranchID, false, "admin", "not approved"); err != nil {
		t.Fatal(err)
	}
	if err = h.Confirm(context.Background(), r); !errors.Is(err, ErrApprovalRejected) {
		t.Fatalf("rejected action accepted: %v", err)
	}
	if err = h.Cancel(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err = h.Cancel(context.Background(), r); err != nil {
		t.Fatalf("cancel not idempotent: %v", err)
	}
	if _, err = s.GetStaged(r.XID, r.BranchID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ciphertext not deleted: %v", err)
	}
	audit, err := h.GetApprovalAudit(r.XID, r.BranchID)
	if err != nil || audit.Approved || audit.Approver != "admin" || audit.Comment != "not approved" || len(audit.PayloadSHA256) != 64 {
		t.Fatalf("canceled stage cleanup erased approval audit: %+v %v", audit, err)
	}
	if calls.Load() != 0 {
		t.Fatal("cancel physically invoked deferred tool")
	}
}

func TestDeferredApprovalSingleUseConcurrentAndAfterDecision(t *testing.T) {
	s := handlerStore(t)
	h := NewDeferredTccHandler(s, NewCallbackDispatcher(time.Second))
	r := deferredRecord(t, s, true)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := h.ResolveApproval(context.Background(), r.XID, r.BranchID, true, "admin", "once")
			if err == nil {
				winners.Add(1)
			} else if !errors.Is(err, ErrApprovalAlreadyResolved) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("approval resolved %d times", winners.Load())
	}
	recordCommitDecision(t, s, r)
	if err := h.ResolveApproval(context.Background(), r.XID, r.BranchID, true, "admin", "replay"); !errors.Is(err, ErrApprovalAlreadyResolved) {
		t.Fatalf("late approval accepted: %v", err)
	}
	if err := h.Cancel(context.Background(), r); err == nil {
		t.Fatal("cancel changed durable commit decision")
	}
}

func TestDeferredUnknownOutcomeNeverRepeatsPhysicalCall(t *testing.T) {
	s := handlerStore(t)
	d := NewCallbackDispatcher(20 * time.Millisecond)
	h := NewDeferredTccHandler(s, d)
	r := deferredRecord(t, s, false)
	recordCommitDecision(t, s, r)
	var calls atomic.Int32
	cleanup, err := d.RegisterLocalExecutor(r.SessionID, func(ctx context.Context, _ *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		calls.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.Confirm(context.Background(), r); !errors.Is(err, ErrCallbackOutcomeUnknown) {
		t.Fatalf("missing ambiguous outcome: %v", err)
	}
	h = NewDeferredTccHandler(s, NewCallbackDispatcher(time.Second))
	if err = h.Confirm(context.Background(), r); !errors.Is(err, ErrCallbackOutcomeUnknown) {
		t.Fatalf("recovery attempted uncertain physical replay: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("uncertain physical send repeated: %d", calls.Load())
	}
}

func TestDeferredUndeliveredCallbackCanRetryAfterWorkerConnects(t *testing.T) {
	s := handlerStore(t)
	d := NewCallbackDispatcher(time.Second)
	h := NewDeferredTccHandler(s, d)
	r := deferredRecord(t, s, false)
	recordCommitDecision(t, s, r)
	if err := h.Confirm(context.Background(), r); !errors.Is(err, ErrWorkerUnavailable) {
		t.Fatalf("missing worker error: %v", err)
	}
	var calls atomic.Int32
	cleanup, err := d.RegisterLocalExecutor(r.SessionID, func(context.Context, *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		calls.Add(1)
		return &agenttxpb.WorkerCallbackResponse{Success: true, ResultJson: `{"sent":true}`}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.Confirm(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("undelivered callback retry count %d", calls.Load())
	}
}

func TestDeferredRestartImportsLateAuthenticatedReceiptWithoutPhysicalReplay(t *testing.T) {
	s := handlerStore(t)
	d := NewCallbackDispatcher(20 * time.Millisecond)
	h := NewDeferredTccHandler(s, d)
	r := deferredRecord(t, s, false)
	recordCommitDecision(t, s, r)
	var calls atomic.Int32
	finished := make(chan struct{})
	cleanup, err := d.RegisterLocalExecutor(r.SessionID, func(ctx context.Context, _ *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		calls.Add(1)
		<-ctx.Done()
		close(finished)
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.Confirm(context.Background(), r); !errors.Is(err, ErrCallbackOutcomeUnknown) || !errors.Is(err, tc.ErrPending) {
		t.Fatalf("uncertain callback must remain pending: %v", err)
	}
	<-finished
	path := s.DB().Path()
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := store.Open(path, bytes.Repeat([]byte{12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	reconnected := NewCallbackDispatcher(time.Second)
	if err = reconnected.BindStore(restarted); err != nil {
		t.Fatal(err)
	}
	receipt := &agenttxpb.WorkerCallbackResponse{WorkerSessionId: r.SessionID, CommandId: CallbackCommandID(r.XID, r.BranchID, "confirm"), Xid: r.XID, BranchId: r.BranchID, Success: true, ResultJson: `{"external_receipt":"mail-101"}`}
	if err = reconnected.Complete("different-session", receipt); !errors.Is(err, ErrCallbackMismatch) {
		t.Fatalf("forged late receipt accepted: %v", err)
	}
	if err = reconnected.Complete(r.SessionID, receipt); err != nil {
		t.Fatalf("durable late receipt rejected: %v", err)
	}
	if err = reconnected.Complete(r.SessionID, receipt); err != nil {
		t.Fatalf("duplicate outbox receipt not idempotent: %v", err)
	}
	receipt.ResultJson = `{"external_receipt":"forged"}`
	if err = reconnected.Complete(r.SessionID, receipt); !errors.Is(err, ErrCallbackMismatch) {
		t.Fatalf("acknowledged receipt could be overwritten: %v", err)
	}
	h = NewDeferredTccHandler(restarted, reconnected)
	if err = h.Confirm(context.Background(), r); err != nil {
		t.Fatalf("recovery failed despite matching late receipt: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("recovery repeated physical side effect: %d", calls.Load())
	}
}
