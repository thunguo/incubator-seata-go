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

package tc

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

func TestRemoteWireMappingAndCallbacks(t *testing.T) {
	server, _ := testEngine(t, Options{})
	wire, err := StartWireServer(server, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wire.Close() })
	remote, s := testEngine(t, Options{Mode: "remote", RemoteAddress: wire.Addr().String(), CallbackTimeout: time.Second})
	// Reserve different local IDs to prove that native and local identities are mapped.
	if _, err := s.NextSequence("seq_branch_id"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var committed, rolled []int64
	remote.SetHandler(HandlerFuncs{CommitFunc: func(_ context.Context, b *BranchSession) error {
		mu.Lock()
		defer mu.Unlock()
		committed = append(committed, b.BranchID)
		return nil
	}, RollbackFunc: func(_ context.Context, b *BranchSession) error {
		mu.Lock()
		defer mu.Unlock()
		rolled = append(rolled, b.BranchID)
		return nil
	}})
	g := begin(t, remote, time.Minute)
	b := register(t, remote, g, 1001, "users:1")
	if b.RemoteBranchID == 0 || b.RemoteBranchID == b.BranchID {
		t.Fatalf("identity mapping missing %+v", b)
	}
	if err := remote.Report(context.Background(), g.XID, b.BranchID, branch.BranchStatusPhaseoneDone); err != nil {
		t.Fatal(err)
	}
	if err := remote.Commit(context.Background(), g.XID); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if !reflect.DeepEqual(committed, []int64{1001}) {
		t.Fatal(committed)
	}
	mu.Unlock()
	g = begin(t, remote, time.Minute)
	register(t, remote, g, 1002, "")
	register(t, remote, g, 1003, "")
	if err := remote.Rollback(context.Background(), g.XID); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if !reflect.DeepEqual(rolled, []int64{1003, 1002}) {
		t.Fatal(rolled)
	}
	mu.Unlock()
	if _, err := remote.Renew(context.Background(), g.XID, time.Minute); err == nil {
		t.Fatal("native remote lease extension fabricated")
	}
}
func TestRemoteReconnectReRegistersDurableResource(t *testing.T) {
	server, _ := testEngine(t, Options{})
	wire, err := StartWireServer(server, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wire.Close() })
	remote, s := testEngine(t, Options{Mode: "remote", RemoteAddress: wire.Addr().String(), CallbackTimeout: time.Second})
	g := begin(t, remote, time.Minute)
	b := register(t, remote, g, 50, "")
	var count int
	var mu sync.Mutex
	remote.SetHandler(HandlerFuncs{RollbackFunc: func(context.Context, *BranchSession) error { mu.Lock(); count++; mu.Unlock(); return nil }})
	remote.remote.close()
	if err := remote.Rollback(context.Background(), g.XID); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if count != 1 {
		t.Fatal(count)
	}
	mu.Unlock()
	var stored BranchSession
	if err := s.GetJSON(store.BucketBranchSessions, store.BranchIDKey(g.XID, b.BranchID), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status != branch.BranchStatusPhasetwoRollbacked {
		t.Fatal(stored.Status)
	}
}
func TestRemoteConnectionFailureIsError(t *testing.T) {
	remote, _ := testEngine(t, Options{Mode: "remote", RemoteAddress: "127.0.0.1:1", CallbackTimeout: 30 * time.Millisecond})
	if _, err := remote.Begin(context.Background(), "no server", time.Minute); err == nil || errors.Is(err, ErrPending) {
		t.Fatalf("remote returned success without TC: %v", err)
	}
}
