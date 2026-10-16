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

package taxonomy

import "testing"

func TestVersionedApplicationData(t *testing.T) {
	a := ApplicationData{SessionID: "s", IdempotencyKey: "key", Level: L2SagaAPI, StepIndex: 3}
	encoded, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseApplicationData(encoded)
	if err != nil || parsed.Kind != ApplicationDataKind || parsed.Version != 1 || parsed.Level != L2SagaAPI {
		t.Fatalf("round trip: %+v %v", parsed, err)
	}
	for _, invalid := range []string{`{}`, `{"version":2,"kind":"seata-agent","level":1,"idempotency_key":"key"}`, `{"version":1,"kind":"native-saga","level":1,"idempotency_key":"key"}`} {
		if _, err := ParseApplicationData(invalid); err == nil {
			t.Fatalf("accepted unrelated/unsupported application data: %s", invalid)
		}
	}
}

func TestTerminalStatesCannotResurrect(t *testing.T) {
	for _, status := range []BranchPhaseStatus{StatusCommitted, StatusRollbacked, StatusSuspendedTombstone} {
		if !status.Terminal() || CanTransition(status, StatusTrying) {
			t.Fatalf("terminal state %s can resurrect", status)
		}
	}
	if !CanTransition(StatusTrying, StatusRollbacking) || !CanTransition(StatusRollbacking, StatusDLQExhausted) || !CanTransition(StatusDLQExhausted, StatusRollbacking) {
		t.Fatal("rollback retry state machine broken")
	}
}
