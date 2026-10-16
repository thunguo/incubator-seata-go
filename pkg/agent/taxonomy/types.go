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

// Package taxonomy defines the durable Seata-Agent wire and state vocabulary.
package taxonomy

type SideEffectLevel int32

const (
	L0ReadOnly SideEffectLevel = iota + 1
	L1SQLAT
	L2SagaAPI
	L2SandboxCoW
	L3DeferredTCC
)

func (l SideEffectLevel) Valid() bool { return l >= L0ReadOnly && l <= L3DeferredTCC }

func (l SideEffectLevel) String() string {
	switch l {
	case L0ReadOnly:
		return "L0_READ_ONLY"
	case L1SQLAT:
		return "L1_SQL_AT"
	case L2SagaAPI:
		return "L2_SAGA_API"
	case L2SandboxCoW:
		return "L2_SANDBOX_COW"
	case L3DeferredTCC:
		return "L3_DEFERRED_TCC"
	default:
		return "UNSPECIFIED"
	}
}

type BranchPhaseStatus int32

const (
	StatusInit BranchPhaseStatus = iota
	StatusTrying
	StatusTried
	StatusTryFailed
	StatusStaged
	StatusAwaitingApproval
	StatusCommitting
	StatusCommitted
	StatusRollbacking
	StatusRollbacked
	StatusSuspendedTombstone
	StatusDLQExhausted
)

func (s BranchPhaseStatus) String() string {
	names := [...]string{"INIT", "TRYING", "TRIED", "TRY_FAILED", "STAGED", "AWAITING_APPROVAL", "COMMITTING", "COMMITTED", "ROLLBACKING", "ROLLBACKED", "SUSPENDED_TOMBSTONE", "DLQ_EXHAUSTED"}
	if s < StatusInit || int(s) >= len(names) {
		return "UNKNOWN"
	}
	return names[s]
}

func (s BranchPhaseStatus) Terminal() bool {
	return s == StatusCommitted || s == StatusRollbacked || s == StatusSuspendedTombstone
}

// CanTransition is the allowed durable state machine. Retrying an in-progress
// phase is allowed; terminal outcomes cannot be changed by a late phase one.
func CanTransition(from, to BranchPhaseStatus) bool {
	if from == to {
		return true
	}
	switch from {
	case StatusInit:
		return to == StatusTrying || to == StatusStaged || to == StatusSuspendedTombstone
	case StatusTrying:
		return to == StatusTried || to == StatusTryFailed || to == StatusRollbacking
	case StatusTried:
		return to == StatusCommitting || to == StatusRollbacking
	case StatusTryFailed:
		return to == StatusRollbacking
	case StatusStaged:
		return to == StatusAwaitingApproval || to == StatusCommitting || to == StatusRollbacking
	case StatusAwaitingApproval:
		return to == StatusCommitting || to == StatusRollbacking
	case StatusCommitting:
		return to == StatusCommitted || to == StatusDLQExhausted
	case StatusRollbacking:
		return to == StatusRollbacked || to == StatusDLQExhausted
	case StatusDLQExhausted:
		return to == StatusRollbacking || to == StatusCommitting
	default:
		return false
	}
}
