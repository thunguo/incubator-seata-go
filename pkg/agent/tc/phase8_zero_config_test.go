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
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"seata.apache.org/seata-go/v2/pkg/agent/config"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/protocol/message"
)

func phase8Store(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "zero-config.db"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func phase8Engine(t *testing.T, address string) *Engine {
	t.Helper()
	e, err := NewEngine(phase8Store(t), Options{Address: address, RecoveryInterval: time.Hour, CallbackTimeout: time.Second, MaxRetries: 3})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func assertPhase8BoundAddress(t *testing.T, e *Engine, wire *WireServer) {
	t.Helper()
	address := wire.Addr().String()
	_, port, err := net.SplitHostPort(address)
	if err != nil || port == "0" || e.Address() != address {
		t.Fatalf("actual listening address must replace the requested port: listener=%s engine=%s error=%v", address, e.Address(), err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	g, err := e.Begin(ctx, "zero-config-local", time.Minute)
	if err != nil || !strings.HasPrefix(g.XID, address+":") {
		t.Fatalf("local Begin must advertise the actual TC port: %+v, %v", g, err)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := writeWireFrame(conn, message.RpcMessage{ID: 91, Type: message.RequestTypeRequestSync, Body: message.GlobalBeginRequest{TransactionName: "zero-config-native", Timeout: time.Minute}}); err != nil {
		t.Fatal(err)
	}
	response, err := readWireFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	begin, ok := response.Body.(message.GlobalBeginResponse)
	if !ok || begin.ResultCode != message.ResultCodeSuccess || !strings.HasPrefix(begin.Xid, address+":") {
		t.Fatalf("real native wire Begin must advertise the actual TC port: %+v", response)
	}
}

func TestPhase8WireEphemeralPortPublishesActualAddress(t *testing.T) {
	e := phase8Engine(t, "127.0.0.1:18091")
	wire, err := StartWireServer(e, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	assertPhase8BoundAddress(t, e, wire)
}

func TestPhase8WireOccupiedPortFallbackPreservesStrictAPI(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	requested := occupied.Addr().String()
	e := phase8Engine(t, requested)
	if server, err := StartWireServer(e, requested); !errors.Is(err, syscall.EADDRINUSE) || server != nil {
		t.Fatalf("strict API must refuse an occupied port: server=%v error=%v", server, err)
	}
	if e.Address() != requested {
		t.Fatalf("a failed bind changed the advertised address: %s", e.Address())
	}
	wire, err := StartWireServerWithFallback(e, requested)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	if wire.Addr().String() == requested {
		t.Fatal("fallback reused the occupied address")
	}
	if occupied.Addr().String() != requested {
		t.Fatal("fallback changed another server's listener")
	}
	assertPhase8BoundAddress(t, e, wire)
}

func TestPhase8WireFallbackDoesNotHideInvalidConfiguration(t *testing.T) {
	for _, address := range []string{"not-an-address", "127.0.0.1:invalid", "0.0.0.0:0", "192.0.2.1:0", "localhost:0"} {
		t.Run(address, func(t *testing.T) {
			e := phase8Engine(t, "127.0.0.1:18091")
			server, err := StartWireServerWithFallback(e, address)
			if server != nil {
				_ = server.Close()
				t.Fatal("invalid requested address was silently replaced")
			}
			if err == nil || e.Address() != "127.0.0.1:18091" {
				t.Fatalf("invalid config must fail without advertising another address: %v, %s", err, e.Address())
			}
		})
	}
}

func TestPhase8BootstrapStrictAndFallbackBinding(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	for _, item := range []struct {
		name     string
		address  string
		fallback bool
		wantBusy bool
	}{
		{name: "ephemeral", address: "127.0.0.1:0"},
		{name: "occupied-strict", address: occupied.Addr().String(), wantBusy: true},
		{name: "occupied-fallback", address: occupied.Addr().String(), fallback: true},
	} {
		t.Run(item.name, func(t *testing.T) {
			e, wire, err := Bootstrap(phase8Store(t), config.TC{Mode: "standalone", Address: item.address, RecoveryInterval: time.Hour, MaxRetries: 3, AllowPortFallback: item.fallback})
			if item.wantBusy {
				if !errors.Is(err, syscall.EADDRINUSE) || e != nil || wire != nil {
					t.Fatalf("strict bootstrap must fail cleanly: engine=%v server=%v error=%v", e, wire, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			defer wire.Close()
			assertPhase8BoundAddress(t, e, wire)
		})
	}
}
