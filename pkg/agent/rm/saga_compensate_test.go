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
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

func handlerStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "agent.db"), bytes.Repeat([]byte{12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func sagaRecord(t *testing.T, s *store.Store) *store.BranchControlRecord {
	t.Helper()
	result, err := s.PrepareBranchExecution(&agenttxpb.ToolPreExecuteRequest{
		Xid: "xid:1", SessionId: "worker", StepIndex: 1, ToolName: "create_instance", IdempotencyKey: "one", Level: agenttxpb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API,
		ForwardArgsJson: `{"name":"vm","count":2}`, CompensateToolName: "destroy_instance", BeforeProbeToolName: "lookup_existing",
		BeforeProbeArgCel:      map[string]string{"name": "forward_args.name"},
		CompensateArgCel:       map[string]string{"id": "forward_result.instance_id", "original": "before_image.previous", "count": "forward_args.count + 1", "tx": "tx.xid", "nested": `{"tags": [forward_args.name, "saved"], "enabled": true}`},
		ResourceIdExtractorCel: "forward_result.instance_id",
	})
	if err != nil {
		t.Fatal(err)
	}
	return result.Record
}

func TestSagaProbeCompensationCELAndResourceExtraction(t *testing.T) {
	s := handlerStore(t)
	d := NewCallbackDispatcher(time.Second)
	h, err := NewSagaCompensateHandler(s, d)
	if err != nil {
		t.Fatal(err)
	}
	r := sagaRecord(t, s)
	var probes, compensations atomic.Int32
	cleanup, err := d.RegisterLocalExecutor(r.SessionID, func(ctx context.Context, cmd *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		if !d.HasWorker(r.SessionID) {
			t.Error("dispatcher held mutex or lost executor")
		}
		var args map[string]any
		if err := json.Unmarshal([]byte(cmd.ArgsJson), &args); err != nil {
			return nil, err
		}
		switch cmd.CommandType {
		case agenttxpb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_BEFORE_PROBE:
			probes.Add(1)
			if args["name"] != "vm" {
				t.Errorf("probe args: %+v", args)
			}
			return &agenttxpb.WorkerCallbackResponse{Success: true, ResultJson: `{"previous":"old-value"}`}, nil
		case agenttxpb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_COMPENSATION:
			compensations.Add(1)
			if args["id"] != "res_101" || args["original"] != "old-value" || args["count"] != float64(3) || args["tx"] != r.XID {
				t.Errorf("CEL namespaces: %+v", args)
			}
			nested, ok := args["nested"].(map[string]any)
			if !ok || nested["enabled"] != true {
				t.Errorf("nested native conversion: %+v", args)
			}
			return &agenttxpb.WorkerCallbackResponse{Success: true, ResultJson: `{"deleted":true}`}, nil
		default:
			return nil, errors.New("unexpected callback")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.Prepare(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	stored, err := s.GetBranch(r.XID, r.IdempotencyKey)
	if err != nil || stored.BeforeImageJSON != `{"previous":"old-value"}` {
		t.Fatalf("probe not durable: %+v %v", stored, err)
	}
	r.ForwardResultJSON = `{"instance_id":"res_101"}`
	id, err := h.ExtractResourceID(r)
	if err != nil || id != "res_101" {
		t.Fatalf("resource extraction: %q %v", id, err)
	}
	r.Status = taxonomy.StatusRollbacking
	if err = h.Compensate(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	// A reconstructed handler reads the acknowledged encrypted receipt.
	h, err = NewSagaCompensateHandler(s, NewCallbackDispatcher(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Compensate(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if probes.Load() != 1 || compensations.Load() != 1 {
		t.Fatalf("duplicate callbacks: probe=%d compensate=%d", probes.Load(), compensations.Load())
	}
}

func TestSagaRejectsInvalidCELBeforeProbeAndForward(t *testing.T) {
	s := handlerStore(t)
	d := NewCallbackDispatcher(time.Second)
	h, err := NewSagaCompensateHandler(s, d)
	if err != nil {
		t.Fatal(err)
	}
	r := sagaRecord(t, s)
	r.Request.CompensateArgCel["id"] = "forward_result.???"
	var calls atomic.Int32
	cleanup, err := d.RegisterLocalExecutor(r.SessionID, func(context.Context, *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		calls.Add(1)
		return &agenttxpb.WorkerCallbackResponse{Success: true, ResultJson: `{}`}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.Prepare(context.Background(), r); err == nil {
		t.Fatal("invalid compensation compiled")
	}
	if calls.Load() != 0 {
		t.Fatal("probe executed before all CEL validation")
	}
}

func TestSagaMissingCompensationInputsFailDeterministically(t *testing.T) {
	s := handlerStore(t)
	h, err := NewSagaCompensateHandler(s, NewCallbackDispatcher(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	r := sagaRecord(t, s)
	if err = h.Compensate(context.Background(), r); err == nil || !strings.Contains(err.Error(), "compensation argument") {
		t.Fatalf("missing result did not fail deterministically: %v", err)
	}
	r.ForwardResultJSON = `{"instance_id":7}`
	if _, err = h.ExtractResourceID(r); err == nil {
		t.Fatal("numeric resource ID accepted")
	}
}

func TestCallbackDispatcherSessionIsolationAndReentrantWorker(t *testing.T) {
	d := NewCallbackDispatcher(time.Second)
	w, err := d.RegisterWorker("session-a")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	result := make(chan error, 1)
	go func() {
		_, err := d.Execute(context.Background(), &agenttxpb.SidecarCallbackCommand{CommandId: "cmd", Xid: "x", BranchId: 9, SessionId: "session-a", TargetFunctionName: "undo"})
		result <- err
	}()
	cmd := <-w.Commands
	response := &agenttxpb.WorkerCallbackResponse{WorkerSessionId: "session-a", CommandId: cmd.CommandId, Xid: cmd.Xid, BranchId: cmd.BranchId, Success: true, ResultJson: `{}`}
	if err = d.Complete("session-b", response); !errors.Is(err, ErrCallbackMismatch) {
		t.Fatalf("cross-session response accepted: %v", err)
	}
	if err = d.Complete("session-a", response); err != nil {
		t.Fatal(err)
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	w.Close()
	if d.HasWorker("session-a") {
		t.Fatal("disconnected worker retained")
	}
}

func TestCallbackDispatcherConcurrentCallsAndDisconnect(t *testing.T) {
	d := NewCallbackDispatcher(time.Second)
	var calls atomic.Int32
	cleanup, err := d.RegisterLocalExecutor("local", func(context.Context, *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		calls.Add(1)
		return &agenttxpb.WorkerCallbackResponse{Success: true}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := d.Execute(context.Background(), &agenttxpb.SidecarCallbackCommand{SessionId: "local", TargetFunctionName: "undo"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 30 {
		t.Fatalf("concurrent calls=%d", calls.Load())
	}
	w, err := d.RegisterWorker("remote")
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := d.Execute(context.Background(), &agenttxpb.SidecarCallbackCommand{SessionId: "remote", TargetFunctionName: "undo"})
		result <- err
	}()
	<-w.Commands
	w.Close()
	err = <-result
	var dispatched *CallbackDispatchError
	if !errors.As(err, &dispatched) || !dispatched.Dispatched || !errors.Is(err, ErrWorkerDisconnected) {
		t.Fatalf("disconnect did not preserve delivery ambiguity: %v", err)
	}
}

func TestSagaRetryableAcknowledgementUsesDistinctDurableAttempt(t *testing.T) {
	s := handlerStore(t)
	d := NewCallbackDispatcher(time.Second)
	h, err := NewSagaCompensateHandler(s, d)
	if err != nil {
		t.Fatal(err)
	}
	r := sagaRecord(t, s)
	r.BeforeImageJSON = `{"previous":"old-value"}`
	r.ForwardResultJSON = `{"instance_id":"res_101"}`
	var calls atomic.Int32
	var first *agenttxpb.WorkerCallbackResponse
	cleanup, err := d.RegisterLocalExecutor(r.SessionID, func(_ context.Context, cmd *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
		if calls.Add(1) == 1 {
			first = &agenttxpb.WorkerCallbackResponse{WorkerSessionId: r.SessionID, CommandId: cmd.CommandId, Xid: r.XID, BranchId: r.BranchID, Success: false, Retryable: true, ErrorMessage: "provider rejected request before execution"}
			return first, nil
		}
		if cmd.CommandId != first.CommandId+":retry" {
			t.Errorf("retry reused command ID: %q", cmd.CommandId)
		}
		// The SDK may replay its old outbox concurrently with the retry.
		if err := d.Complete(r.SessionID, first); err != nil {
			t.Errorf("old acknowledgement replay: %v", err)
		}
		return &agenttxpb.WorkerCallbackResponse{Success: true, ResultJson: `{"deleted":true}`}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.Compensate(context.Background(), r); err == nil {
		t.Fatal("retryable tool failure was ignored")
	}
	if err = h.Compensate(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err = h.Compensate(context.Background(), r); err != nil {
		t.Fatalf("completed retry receipt was not reusable: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("unexpected physical attempts: %d", calls.Load())
	}
}
