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

package coordinator_test

import (
	"fmt"
	"strings"
	"testing"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
)

func TestPhase9SymbolicConsumerCannotExecuteBeforeCommit(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "eager-symbol-consumer", 1)
	request := toolRequest(xid, "eager-symbol-consumer", "consume", "record_transfer", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L2_SAGA_API)
	request.ForwardArgsJson = `{"id":"\u005f\u005fseata_ref://branch_123/$.id"}`
	response := f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY)
	if response.BranchId != 0 || !strings.Contains(response.DenyReason, "symbolic") {
		t.Fatalf("early physical consumption was not rejected: %+v", response)
	}
	phase9AssertTerminalRollback(t, f, xid)
}

func TestPhase9InvalidDeferredDependencyRollsBackBeforeCommitDecision(t *testing.T) {
	f := newCoordinatorFixture(t)
	xid := f.begin(t, "bad-symbol-dependency", 1)
	request := toolRequest(xid, "bad-symbol-dependency", "defer", "create_transfer", 1, pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC)
	request.ForwardArgsJson = `{"transfer_id":"__seata_ref://branch_99999999/$.id"}`
	prepared := f.pre(t, request, pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK)
	if !strings.Contains(prepared.MockOrCachedResultJson, fmt.Sprintf("__seata_ref://branch_%d/$.id", prepared.BranchId)) {
		t.Fatalf("staged receipt lacks its real branch token: %s", prepared.MockOrCachedResultJson)
	}
	result, err := f.c.CommitTransaction(f.ctx, &pb.CommitTransactionRequest{Xid: xid})
	if err != nil || !result.AutoRolledBack || result.Committed || result.RewindMemory == nil {
		t.Fatalf("invalid dependency should roll back before any physical confirm: %+v %v", result, err)
	}
	phase9AssertTerminalRollback(t, f, xid)
}
