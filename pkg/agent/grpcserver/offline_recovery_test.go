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

package grpcserver_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

func TestOfflineWorkerDoesNotExhaustRetriesAndReconnectCompletesRollback(t *testing.T) {
	f := newGRPCFixture(t, "tcp", time.Second) // MaxRetries is one.
	xid := f.begin(t, "offline-worker")
	r := request(xid, "offline-worker", "allocate", pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	r.CompensateToolName = "delete_resource"
	r.CompensateArgCel = map[string]string{"id": "forward_result.id"}
	r.ResourceIdExtractorCel = "forward_result.id"
	pre := f.pre(t, r)
	resource := filepath.Join(f.dir, "res_offline")
	if err := os.WriteFile(resource, []byte("allocated"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.ReportToolPostExecute(f.ctx, &pb.ToolPostExecuteRequest{Xid: xid, BranchId: pre.BranchId, IdempotencyKey: r.IdempotencyKey, ExecutionSucceeded: true, ForwardResultJson: `{"id":"res_offline"}`}); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 4; attempt++ {
		rolled, err := f.client.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: "worker temporarily offline"})
		if err != nil || rolled.RolledBack || rolled.RewindMemory != nil {
			t.Fatalf("offline attempt %d misreported rollback: %+v, %v", attempt, rolled, err)
		}
		global, err := f.c.TC.Get(f.ctx, xid)
		if err != nil || global.Status != tc.StatusRollbackRetrying || global.Decision != "rollback" {
			t.Fatalf("offline worker consumed retry budget: %+v, %v", global, err)
		}
		branch, err := f.c.TC.GetBranch(f.ctx, xid, pre.BranchId)
		if err != nil || branch.RetryCount != 0 {
			t.Fatalf("never-dispatched callback incremented retry count: %+v, %v", branch, err)
		}
	}
	if records, err := f.c.Store.ListDLQ(); err != nil || len(records) != 0 {
		t.Fatalf("offline worker produced dead letters: %+v, %v", records, err)
	}
	stream, cancel := f.callbackStream(t, "offline-worker")
	defer cancel()
	type result struct {
		response *pb.RollbackTransactionResponse
		err      error
	}
	completed := make(chan result, 1)
	go func() {
		response, err := f.client.RollbackTransaction(f.ctx, &pb.RollbackTransactionRequest{Xid: xid})
		completed <- result{response, err}
	}()
	command, err := stream.Recv()
	if err != nil || command.CommandType != pb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_COMPENSATION || command.TargetFunctionName != "delete_resource" || command.ArgsJson != `{"id":"res_offline"}` {
		t.Fatalf("reconnected worker did not receive original compensation: %+v, %v", command, err)
	}
	if err = os.Remove(resource); err != nil {
		t.Fatal(err)
	}
	if err = stream.Send(&pb.WorkerCallbackResponse{WorkerSessionId: "offline-worker", CommandId: command.CommandId, Xid: command.Xid, BranchId: command.BranchId, Success: true, ResultJson: `{"deleted":true}`}); err != nil {
		t.Fatal(err)
	}
	ack, err := stream.Recv()
	if err != nil || ack.CommandId != command.CommandId || ack.TargetFunctionName != "" || ack.CommandType != pb.SidecarCallbackCommand_COMMAND_TYPE_UNSPECIFIED {
		t.Fatalf("reconnected completion has no durable receipt ACK: %+v, %v", ack, err)
	}
	rolled := <-completed
	if rolled.err != nil || !rolled.response.RolledBack || rolled.response.RewindMemory == nil {
		t.Fatalf("reconnected rollback did not complete: %+v, %v", rolled.response, rolled.err)
	}
	if _, err = os.Stat(resource); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("offline resource was not compensated: %v", err)
	}
	global, err := f.c.TC.Get(f.ctx, xid)
	if err != nil || global.Status != tc.StatusRollbacked || global.Decision != "rollback" {
		t.Fatalf("reconnect changed durable rollback decision: %+v, %v", global, err)
	}
}
