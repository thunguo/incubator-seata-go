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

package telemetry

import (
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 200 {
		t.Fatalf("metrics scrape: %d: %s", w.Code, w.Body.String())
	}
	return w.Body.String()
}

func TestOperationMetricsAndSpansAreBoundedAndFinishOnce(t *testing.T) {
	m := New(nil)
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	m.tracer = provider.Tracer("test")
	_, finish := m.Start(context.Background(), "BeginTransaction")
	if !strings.Contains(scrape(t, m), `seata_agent_rpc_in_flight{operation="BeginTransaction"} 1`) {
		t.Fatal("running operation missing from metrics")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			finish(errors.New("secret xid and tool payload must never become telemetry"))
		}()
	}
	wg.Wait()
	_, other := m.Start(context.Background(), "secret-custom-operation")
	other(nil)
	body := scrape(t, m)
	for _, line := range []string{
		`seata_agent_rpc_in_flight{operation="BeginTransaction"} 0`,
		`seata_agent_rpc_requests_total{operation="BeginTransaction",outcome="error"} 1`,
		`seata_agent_rpc_requests_total{operation="Other",outcome="ok"} 1`,
		`seata_agent_rpc_duration_seconds_count{operation="BeginTransaction"} 1`,
	} {
		if !strings.Contains(body, line) {
			t.Fatalf("metric missing %s", line)
		}
	}
	if strings.Contains(body, "secret") {
		t.Fatal("unbounded input escaped into metric labels")
	}
	spans := exporter.GetSpans()
	if len(spans) != 2 || spans[0].Name != "agent.BeginTransaction" || spans[1].Name != "agent.Other" || len(spans[0].Events) != 0 || spans[0].Status.Description != "operation failed" {
		t.Fatalf("unexpected exported spans: %+v", spans)
	}
	for _, span := range spans {
		for _, value := range span.Attributes {
			if strings.Contains(value.Value.AsString(), "secret") {
				t.Fatal("request/error value leaked into trace attributes")
			}
		}
	}
	// A second private registry must not inherit operation counters or panic.
	if strings.Contains(scrape(t, New(nil)), `seata_agent_rpc_requests_total{`) {
		t.Fatal("independent metric instances shared counters")
	}
}

func TestDurableGaugesReflectStoreStateAndCleanup(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "agent.db"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	r, err := rm.NewRouterRM(s, e, rm.NewCallbackDispatcher(time.Second), nil, filepath.Join(t.TempDir(), "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewEngine(s)
	if err != nil {
		t.Fatal(err)
	}
	c, err := coordinator.New(s, e, r, p, coordinator.Options{LeaseSweepInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx := context.Background()
	tx, err := c.BeginTransaction(ctx, &pb.BeginTransactionRequest{SessionId: "secret-session"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.InterceptToolPreExecute(ctx, &pb.ToolPreExecuteRequest{Xid: tx.Xid, SessionId: "secret-session", IdempotencyKey: "secret-key", ToolName: "secret-tool", Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: `{"body":"secret-payload"}`, LockKey: "agent_lock:secret-resource", RequireHumanApproval: true})
	if err != nil {
		t.Fatal(err)
	}
	m := New(c)
	body := scrape(t, m)
	for _, line := range []string{`seata_agent_transactions{status="Begin"} 1`, `seata_agent_branches{level="L3_DEFERRED_TCC",status="STAGED"} 1`, `seata_agent_staged_actions{approval="pending"} 1`, `seata_agent_global_locks 1`, `seata_agent_store_scrape_error 0`} {
		if !strings.Contains(body, line) {
			t.Fatalf("durable gauge missing %s", line)
		}
	}
	if strings.Contains(body, tx.Xid) || strings.Contains(body, "secret-") {
		t.Fatal("durable state identifiers/payloads leaked into labels")
	}
	if _, err = c.RollbackTransaction(ctx, &pb.RollbackTransactionRequest{Xid: tx.Xid}); err != nil {
		t.Fatal(err)
	}
	body = scrape(t, New(c))
	for _, line := range []string{`seata_agent_transactions{status="Rollbacked"} 1`, `seata_agent_transactions{status="Begin"} 0`, `seata_agent_staged_actions{approval="pending"} 0`, `seata_agent_global_locks 0`} {
		if !strings.Contains(body, line) {
			t.Fatalf("state cleanup gauge missing %s", line)
		}
	}
	_ = c.Close()
	_ = e.Close()
	_ = s.Close()
	body = scrape(t, m)
	if !strings.Contains(body, "seata_agent_store_scrape_error 1") || strings.Contains(body, `seata_agent_transactions{`) {
		t.Fatal("failed durable snapshot published stale/partial state")
	}
}
