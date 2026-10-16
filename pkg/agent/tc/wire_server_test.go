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
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	"seata.apache.org/seata-go/v2/pkg/protocol/message"
	nativegetty "seata.apache.org/seata-go/v2/pkg/remoting/getty"
)

func TestNativeWireLoopbackAndRMCallbacks(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "wire.db"), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e, err := NewEngine(s, Options{Address: "127.0.0.1:18091", RecoveryInterval: time.Hour, CallbackTimeout: time.Second, MaxRetries: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ws, err := StartWireServer(e, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	c, err := net.Dial("tcp", ws.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	id := int32(10)
	call := func(body any) any {
		t.Helper()
		id++
		if err := writeWireFrame(c, message.RpcMessage{ID: id, Type: message.RequestTypeRequestSync, Body: body}); err != nil {
			t.Fatal(err)
		}
		m, err := readWireFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		if m.ID != id || m.Type != message.RequestTypeResponse {
			t.Fatalf("unexpected response: %+v", m)
		}
		return m.Body
	}
	rm := call(message.RegisterRMRequest{AbstractIdentifyRequest: message.AbstractIdentifyRequest{Version: "2.0", ApplicationId: "wire-test", TransactionServiceGroup: "agent"}, ResourceIds: "db"}).(message.RegisterRMResponse)
	if !rm.Identified {
		t.Fatal(rm)
	}
	if err = writeWireFrame(c, message.RpcMessage{ID: 2, Type: message.RequestTypeHeartbeatRequest}); err != nil {
		t.Fatal(err)
	}
	ping, err := readWireFrame(c)
	if err != nil || ping.Type != message.RequestTypeHeartbeatResponse || ping.ID != 2 {
		t.Fatalf("heartbeat: %+v %v", ping, err)
	}
	for _, commit := range []bool{true, false} {
		begin := call(message.GlobalBeginRequest{TransactionName: "wire", Timeout: time.Minute}).(message.GlobalBeginResponse)
		if begin.ResultCode != message.ResultCodeSuccess {
			t.Fatal(begin)
		}
		if e.Address() != ws.Addr().String() || !strings.HasPrefix(begin.Xid, ws.Addr().String()+":") {
			t.Fatalf("transaction must advertise bound TC address: %s (%s)", begin.Xid, e.Address())
		}
		reg := call(message.BranchRegisterRequest{Xid: begin.Xid, BranchType: branch.BranchTypeAT, ResourceId: "db", LockKey: "users:1"}).(message.BranchRegisterResponse)
		if reg.ResultCode != message.ResultCodeSuccess {
			t.Fatal(reg)
		}
		report := call(message.BranchReportRequest{Xid: begin.Xid, BranchId: reg.BranchId, Status: branch.BranchStatusPhaseoneDone, BranchType: branch.BranchTypeAT, ResourceId: "db"}).(message.BranchReportResponse)
		if report.ResultCode != message.ResultCodeSuccess {
			t.Fatal(report)
		}
		locked := call(message.GlobalLockQueryRequest{BranchRegisterRequest: message.BranchRegisterRequest{Xid: "other-xid", ResourceId: "db", LockKey: "users:1"}}).(message.GlobalLockQueryResponse)
		if locked.Lockable {
			t.Fatal("row lock lost")
		}
		id++
		endID := id
		end := message.AbstractGlobalEndRequest{Xid: begin.Xid}
		var req any = message.GlobalRollbackRequest{AbstractGlobalEndRequest: end}
		if commit {
			req = message.GlobalCommitRequest{AbstractGlobalEndRequest: end}
		}
		if err = writeWireFrame(c, message.RpcMessage{ID: endID, Type: message.RequestTypeRequestSync, Body: req}); err != nil {
			t.Fatal(err)
		}
		cb, err := readWireFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		if cb.Type != message.RequestTypeRequestSync {
			t.Fatalf("expected RM push %+v", cb)
		}
		br := message.AbstractBranchEndResponse{AbstractTransactionResponse: transactionResult(nil), Xid: begin.Xid, BranchId: reg.BranchId}
		var response any
		if commit {
			r, ok := cb.Body.(message.BranchCommitRequest)
			if !ok || r.BranchId != reg.BranchId {
				t.Fatalf("bad commit callback: %+v", cb)
			}
			br.BranchStatus = branch.BranchStatusPhasetwoCommitted
			response = message.BranchCommitResponse{AbstractBranchEndResponse: br}
		} else {
			r, ok := cb.Body.(message.BranchRollbackRequest)
			if !ok || r.BranchId != reg.BranchId {
				t.Fatalf("bad rollback callback: %+v", cb)
			}
			br.BranchStatus = branch.BranchStatusPhasetwoRollbacked
			response = message.BranchRollbackResponse{AbstractBranchEndResponse: br}
		}
		if err = writeWireFrame(c, message.RpcMessage{ID: cb.ID, Type: message.RequestTypeResponse, Body: response}); err != nil {
			t.Fatal(err)
		}
		out, err := readWireFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		if out.ID != endID {
			t.Fatal(out)
		}
		g, err := e.Get(context.Background(), begin.Xid)
		if err != nil {
			t.Fatal(err)
		}
		want := StatusRollbacked
		if commit {
			want = StatusCommitted
		}
		if g.Status != want {
			t.Fatalf("global %+v", g)
		}
	}
}

func TestWireFramingRejectsMalformedMessages(t *testing.T) {
	var b bytes.Buffer
	if err := writeWireFrame(&b, message.RpcMessage{ID: 4, Type: message.RequestTypeRequestSync, Body: message.GlobalBeginRequest{Timeout: time.Minute, TransactionName: "codec"}}); err != nil {
		t.Fatal(err)
	}
	raw := b.Bytes()
	if raw[0] != 0xda || raw[1] != 0xda {
		t.Fatal("wrong magic")
	}
	native, consumed, err := (&nativegetty.RpcPackageHandler{}).Read(nil, raw)
	if err != nil || consumed != len(raw) {
		t.Fatalf("native decoder: %v %d", err, consumed)
	}
	if native.(message.RpcMessage).Body.(message.GlobalBeginRequest).TransactionName != "codec" {
		t.Fatal(native)
	}
	for name, change := range map[string]func([]byte){"magic": func(x []byte) { x[0] = 0 }, "oversized": func(x []byte) { binary.BigEndian.PutUint32(x[3:7], maxWireFrame+1) }, "short_head": func(x []byte) { binary.BigEndian.PutUint16(x[7:9], 15) }, "long_head": func(x []byte) { binary.BigEndian.PutUint16(x[7:9], 65535) }, "compression": func(x []byte) { x[11] = 1 }, "serializer": func(x []byte) { x[10] = 2 }, "version": func(x []byte) { x[2] = 99 }} {
		t.Run(name, func(t *testing.T) {
			x := append([]byte(nil), raw...)
			change(x)
			if _, err := readWireFrame(bytes.NewReader(x)); err == nil {
				t.Fatal("accepted invalid frame")
			}
		})
	}
	b.Reset()
	if err := writeWireFrame(&b, message.RpcMessage{ID: 1, Type: message.RequestTypeRequestSync, Body: message.BranchRegisterRequest{Xid: "x", ResourceId: "r", LockKey: "t:1"}}); err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), b.Bytes()...)
	offset := 16 + 2 + 2 + 1 + 1 + 2 + 1
	binary.BigEndian.PutUint32(corrupt[offset:offset+4], 0xffffffff)
	if _, err := readWireFrame(bytes.NewReader(corrupt)); err == nil {
		t.Fatal("accepted unbounded internal allocation")
	}
}
