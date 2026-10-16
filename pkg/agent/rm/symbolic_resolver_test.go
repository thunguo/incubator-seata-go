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
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

func symbolicBranch(t *testing.T, s *store.Store, xid, name, args string) *store.BranchControlRecord {
	t.Helper()
	prepared, err := s.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: xid, SessionId: "symbols", ToolName: name, IdempotencyKey: name, Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC, ForwardArgsJson: args})
	if err != nil {
		t.Fatal(err)
	}
	return prepared.Record
}

func symbolicToken(id int64, path string) string {
	return fmt.Sprintf("__seata_ref://branch_%d/%s", id, path)
}

func commitSymbolicOutput(t *testing.T, s *store.Store, b *store.BranchControlRecord, result string) {
	t.Helper()
	if err := s.UpdateBranch(b.XID, b.IdempotencyKey, func(current *store.BranchControlRecord) error { current.Status = taxonomy.StatusCommitting; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateBranch(b.XID, b.IdempotencyKey, func(current *store.BranchControlRecord) error {
		current.Status = taxonomy.StatusCommitted
		current.ForwardResultJSON = result
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteStaged(b.XID, b.BranchID); err != nil {
		t.Fatal(err)
	}
}

func TestSymbolicResolverPreservesNestedJSONTypesAndEmbedsScalars(t *testing.T) {
	s := handlerStore(t)
	source := symbolicBranch(t, s, "typed", "create_order", `{}`)
	consumer := symbolicBranch(t, s, "typed", "send_order", `{}`)
	commitSymbolicOutput(t, s, source, `{"id":"ORD_REAL_8899","meta":{"n":9007199254740993,"active":true,"nothing":null,"items":[{"value":"escaped/\"value"}]},"object":{"items":[1,false]}}`)
	input := map[string]any{
		"order_id": symbolicToken(source.BranchID, "$.id"),
		"n":        symbolicToken(source.BranchID, "$.meta.n"),
		"active":   symbolicToken(source.BranchID, "$.meta.active"),
		"nothing":  symbolicToken(source.BranchID, "$.meta.nothing"),
		"object":   symbolicToken(source.BranchID, "$.object"),
		"nested":   []any{map[string]any{"value": symbolicToken(source.BranchID, "$.meta.items[0].value")}},
		"url":      "https://example.invalid/orders/" + symbolicToken(source.BranchID, "$.id") + "?n=" + symbolicToken(source.BranchID, "$.meta.n"),
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	resolver := NewSymbolicReferenceResolver(s)
	result, err := resolver.ResolveArgs(source.XID, consumer.BranchID, string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	actual, err := decodeSymbolicJSON(result)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := decodeSymbolicJSON(`{"order_id":"ORD_REAL_8899","n":9007199254740993,"active":true,"nothing":null,"object":{"items":[1,false]},"nested":[{"value":"escaped/\"value"}],"url":"https://example.invalid/orders/ORD_REAL_8899?n=9007199254740993"}`)
	if err != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatalf("lost exact JSON values: %s %v", result, err)
	}
	raw := ` { "ordinary" : 3 } `
	unchanged, err := resolver.ResolveArgs(source.XID, consumer.BranchID, raw)
	if err != nil || unchanged != raw {
		t.Fatalf("ordinary callback identity changed: %q %v", unchanged, err)
	}
}

func TestSymbolicResolverRejectsInvalidReferencesWithoutPhysicalInvocation(t *testing.T) {
	s := handlerStore(t)
	source := symbolicBranch(t, s, "same", "producer", `{}`)
	foreign := symbolicBranch(t, s, "other", "foreign", `{}`)
	consumer := symbolicBranch(t, s, "same", "consumer", `{}`)
	future := symbolicBranch(t, s, "same", "future", `{}`)
	commitSymbolicOutput(t, s, source, `{"id":"real","nested":[{"id":7}],"object":{"id":"x"}}`)
	resolver := NewSymbolicReferenceResolver(s)
	tokenJSON := func(token string) string { b, _ := json.Marshal(map[string]string{"id": token}); return string(b) }
	cases := map[string]string{
		"self":               tokenJSON(symbolicToken(consumer.BranchID, "$.id")),
		"forward":            tokenJSON(symbolicToken(future.BranchID, "$.id")),
		"foreign":            tokenJSON(symbolicToken(foreign.BranchID, "$.id")),
		"missing-branch":     tokenJSON(symbolicToken(999999, "$.id")),
		"field-missing":      tokenJSON(symbolicToken(source.BranchID, "$.missing")),
		"array-out-of-range": tokenJSON(symbolicToken(source.BranchID, "$.nested[8].id")),
		"array-not-array":    tokenJSON(symbolicToken(source.BranchID, "$.id[0]")),
		"trailing-dot":       tokenJSON(symbolicToken(source.BranchID, "$.id.")),
		"bad-index":          tokenJSON(symbolicToken(source.BranchID, "$.nested[-1]")),
		"ambiguous-index":    tokenJSON(symbolicToken(source.BranchID, "$.nested[00]")),
		"leading-zero":       tokenJSON(fmt.Sprintf("__seata_ref://branch_0%d/$.id", source.BranchID)),
		"missing-dollar":     tokenJSON(fmt.Sprintf("__seata_ref://branch_%d/id", source.BranchID)),
		"malformed-scheme":   tokenJSON("__seata_ref:/branch_1/$.id"),
		"object-embedded":    tokenJSON("object=" + symbolicToken(source.BranchID, "$.object")),
		"duplicate-JSON-key": `{"id":"ordinary","id":"ignored"}`,
		"token-key":          fmt.Sprintf(`{%q:"forbidden"}`, symbolicToken(source.BranchID, "$.id")),
		"trailing-JSON":      `{} {}`,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := resolver.ResolveArgs(source.XID, consumer.BranchID, input); !errors.Is(err, ErrInvalidSymbolicReference) {
				t.Fatalf("accepted invalid input %s: %v", input, err)
			}
		})
	}
	// JSON unicode escapes must not conceal the reserved scheme from either
	// the preflight pass or the non-L3 phase-one guard.
	escaped := strings.ReplaceAll(tokenJSON(symbolicToken(consumer.BranchID, "$.id")), "__seata_ref", `\u005f\u005fseata_ref`)
	if err := resolver.ValidateArgs(source.XID, consumer.BranchID, escaped); !errors.Is(err, ErrInvalidSymbolicReference) {
		t.Fatalf("escaped reference bypassed preflight: %v", err)
	}
	if _, err := resolver.ResolveArgs(source.XID, consumer.BranchID, escaped); !errors.Is(err, ErrInvalidSymbolicReference) {
		t.Fatalf("escaped reference bypassed resolution: %v", err)
	}
	if err := RejectSymbolicReferences(escaped); !errors.Is(err, ErrInvalidSymbolicReference) {
		t.Fatalf("escaped reference reached phase one: %v", err)
	}
	if err := RejectSymbolicReferences(""); err != nil {
		t.Fatal(err)
	}
	if err := RejectSymbolicReferences(`{"ordinary":"\u0061"}`); err != nil {
		t.Fatal(err)
	}
}

func TestSymbolicResolverPreflightUnknownOutputsAndBoundedExpansion(t *testing.T) {
	s := handlerStore(t)
	source := symbolicBranch(t, s, "staged", "producer", `{}`)
	consumer := symbolicBranch(t, s, "staged", "consumer", `{}`)
	resolver := NewSymbolicReferenceResolver(s)
	args := fmt.Sprintf(`{"id":%q}`, symbolicToken(source.BranchID, "$.id"))
	if err := resolver.ValidateArgs(source.XID, consumer.BranchID, args); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.ResolveArgs(source.XID, consumer.BranchID, args); !errors.Is(err, ErrInvalidSymbolicReference) {
		t.Fatalf("uncommitted output was usable: %v", err)
	}
	if err := s.UpdateBranch(source.XID, source.IdempotencyKey, func(b *store.BranchControlRecord) error {
		b.Request.CustomMockReceiptJson = `{"id":"declared"}`
		b.MockReceiptJSON = `{"id":"declared"}`
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	bad := fmt.Sprintf(`{"id":%q}`, symbolicToken(source.BranchID, "$.not_declared"))
	if err := resolver.ValidateArgs(source.XID, consumer.BranchID, bad); !errors.Is(err, ErrInvalidSymbolicReference) {
		t.Fatalf("known absent declared field passed preflight: %v", err)
	}
	for _, input := range []string{strings.Repeat("[", 130) + "0" + strings.Repeat("]", 130), `"` + strings.Repeat("a", maxSymbolicJSONBytes) + `"`} {
		if _, err := resolver.ResolveArgs(source.XID, consumer.BranchID, input); !errors.Is(err, ErrInvalidSymbolicReference) {
			t.Fatalf("unbounded input accepted: %v", err)
		}
	}
	huge, _ := json.Marshal(map[string]string{"id": strings.Repeat("v", maxSymbolicJSONBytes/2)})
	commitSymbolicOutput(t, s, source, string(huge))
	repeated := fmt.Sprintf(`[%q,%q,%q]`, symbolicToken(source.BranchID, "$.id"), symbolicToken(source.BranchID, "$.id"), symbolicToken(source.BranchID, "$.id"))
	if _, err := resolver.ResolveArgs(source.XID, consumer.BranchID, repeated); !errors.Is(err, ErrInvalidSymbolicReference) {
		t.Fatalf("unbounded substitution accepted: %v", err)
	}
}

func registerSymbolicBranch(t *testing.T, e *tc.Engine, b *store.BranchControlRecord) *tc.BranchSession {
	t.Helper()
	app, err := (taxonomy.ApplicationData{SessionID: b.SessionID, IdempotencyKey: b.IdempotencyKey, Level: b.Level}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	branchSession := &tc.BranchSession{XID: b.XID, BranchID: b.BranchID, BranchType: branch.BranchTypeSAGA, ResourceID: "agent:" + b.ToolName, ApplicationData: app}
	if _, err = e.Register(context.Background(), branchSession); err != nil {
		t.Fatal(err)
	}
	return branchSession
}

func TestSymbolicResolverRealFIFOOrderCreationAndLinkDelivery(t *testing.T) {
	s := handlerStore(t)
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	d := NewCallbackDispatcher(time.Second)
	router, err := NewRouterRM(s, e, d, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e.SetHandler(router)
	global, err := e.Begin(context.Background(), "real-symbolic-order", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	source := symbolicBranch(t, s, global.XID, "create_order", `{"amount":100}`)
	registerSymbolicBranch(t, e, source)
	consumer := symbolicBranch(t, s, global.XID, "send_link", fmt.Sprintf(`{"order_id":%q,"message":%q}`, symbolicToken(source.BranchID, "$.order_id"), "Pay "+symbolicToken(source.BranchID, "$.order_id")))
	registerSymbolicBranch(t, e, consumer)
	workspace := t.TempDir()
	orderPath := filepath.Join(workspace, "order.json")
	linkPath := filepath.Join(workspace, "delivery.json")
	var mu sync.Mutex
	var calls []string
	cleanup, err := d.RegisterLocalExecutor("symbols", func(_ context.Context, c *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		mu.Lock()
		calls = append(calls, c.TargetFunctionName)
		mu.Unlock()
		if strings.Contains(c.ArgsJson, symbolicMarker) {
			return nil, errors.New("unresolved token leaked to a physical function")
		}
		switch c.TargetFunctionName {
		case "create_order":
			file, err := os.OpenFile(orderPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return nil, err
			}
			_, writeErr := file.WriteString(`{"order_id":"ORD_REAL_8899","amount":100}`)
			closeErr := file.Close()
			if writeErr != nil || closeErr != nil {
				return nil, errors.Join(writeErr, closeErr)
			}
			return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{"order_id":"ORD_REAL_8899","status":"CREATED"}`}, nil
		case "send_link":
			if _, err := os.Stat(orderPath); err != nil {
				return nil, err
			}
			args, err := decodeSymbolicJSON(c.ArgsJson)
			if err != nil {
				return nil, err
			}
			object := args.(map[string]any)
			if object["order_id"] != "ORD_REAL_8899" || object["message"] != "Pay ORD_REAL_8899" {
				return nil, fmt.Errorf("incorrect late binding: %s", c.ArgsJson)
			}
			file, err := os.OpenFile(linkPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return nil, err
			}
			_, writeErr := file.WriteString(c.ArgsJson)
			closeErr := file.Close()
			if writeErr != nil || closeErr != nil {
				return nil, errors.Join(writeErr, closeErr)
			}
			return &pb.WorkerCallbackResponse{Success: true, ResultJson: `{"delivered":true}`}, nil
		}
		return nil, errors.New("unexpected physical function")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(orderPath); !os.IsNotExist(err) {
		t.Fatal("prepare physically created order")
	}
	if _, err := os.Stat(linkPath); !os.IsNotExist(err) {
		t.Fatal("prepare physically delivered link")
	}
	if err = e.Commit(context.Background(), global.XID); err != nil {
		t.Fatal(err)
	}
	if err = e.Commit(context.Background(), global.XID); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	actual := append([]string(nil), calls...)
	mu.Unlock()
	if !reflect.DeepEqual(actual, []string{"create_order", "send_link"}) {
		t.Fatalf("physical dispatch order/repetition: %v", actual)
	}
	if _, err := os.Stat(linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetStaged(source.XID, source.BranchID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("producer staged payload was not cleaned: %v", err)
	}
	var frozen resolvedDeferredArgs
	if err := s.GetJSON(BucketResolvedDeferredArgs, store.BranchIDKey(consumer.XID, consumer.BranchID), &frozen); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("terminal resolved argument payload retained: %v", err)
	}
}

func TestSymbolicResolverDurableOutputsAndFrozenArgumentsSurviveRestart(t *testing.T) {
	s := handlerStore(t)
	source := symbolicBranch(t, s, "restart-symbols", "create_order", `{}`)
	consumer := symbolicBranch(t, s, "restart-symbols", "send_link", fmt.Sprintf(`{"order_id":%q}`, symbolicToken(source.BranchID, "$.id")))
	commitSymbolicOutput(t, s, source, `{"id":"ORD_DURABLE_8899"}`)
	recordCommitDecision(t, s, consumer)
	path := s.DB().Path()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path, bytes.Repeat([]byte{12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	d := NewCallbackDispatcher(20 * time.Millisecond)
	h := NewDeferredTccHandler(reopened, d)
	var calls atomic.Int32
	var dispatched string
	finished := make(chan struct{})
	cleanup, err := d.RegisterLocalExecutor("symbols", func(ctx context.Context, c *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
		calls.Add(1)
		dispatched = c.ArgsJson
		<-ctx.Done()
		close(finished)
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err = h.Confirm(context.Background(), consumer); !errors.Is(err, ErrCallbackOutcomeUnknown) {
		t.Fatalf("expected durable unknown dispatch: %v", err)
	}
	<-finished
	if dispatched != `{"order_id":"ORD_DURABLE_8899"}` {
		t.Fatal(dispatched)
	}
	var frozen resolvedDeferredArgs
	if err := reopened.GetJSON(BucketResolvedDeferredArgs, store.BranchIDKey(consumer.XID, consumer.BranchID), &frozen); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(frozen)
	if bytes.Contains(raw, []byte("ORD_DURABLE_8899")) || bytes.Contains(raw, []byte(symbolicMarker)) {
		t.Fatal("resolved args introduced a plaintext secret cache")
	}
	// Even if another writer changes a producer record, a dispatched stable
	// command must retain its exact original resolved bytes and receipt hash.
	if err := reopened.UpdateBranch(source.XID, source.IdempotencyKey, func(b *store.BranchControlRecord) error { b.ForwardResultJSON = `{"id":"CHANGED"}`; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err = store.Open(path, bytes.Repeat([]byte{12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reconnected := NewCallbackDispatcher(time.Second)
	if err := reconnected.BindStore(reopened); err != nil {
		t.Fatal(err)
	}
	h = NewDeferredTccHandler(reopened, reconnected)
	if err = h.Confirm(context.Background(), consumer); !errors.Is(err, ErrCallbackOutcomeUnknown) {
		t.Fatalf("replay changed a command or redispatched: %v", err)
	}
	receipt := &pb.WorkerCallbackResponse{WorkerSessionId: "symbols", CommandId: CallbackCommandID(consumer.XID, consumer.BranchID, "confirm"), Xid: consumer.XID, BranchId: consumer.BranchID, Success: true, ResultJson: `{"sent":true}`}
	if err := reconnected.Complete("symbols", receipt); err != nil {
		t.Fatal(err)
	}
	if err = h.Confirm(context.Background(), consumer); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("unknown physical call repeated %d times", calls.Load())
	}
}

func TestRouterSymbolicPreflightRejectsUnregisteredProducerBeforeCommit(t *testing.T) {
	s := handlerStore(t)
	e, err := tc.NewEngine(s, tc.Options{RecoveryInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	router, err := NewRouterRM(s, e, NewCallbackDispatcher(time.Second), nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e.SetHandler(router)
	global, err := e.Begin(context.Background(), "dangling-producer", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	source := symbolicBranch(t, s, global.XID, "not_registered", `{}`)
	consumer := symbolicBranch(t, s, global.XID, "registered", fmt.Sprintf(`{"id":%q}`, symbolicToken(source.BranchID, "$.id")))
	registerSymbolicBranch(t, e, consumer)
	if err := e.Commit(context.Background(), global.XID); !errors.Is(err, ErrInvalidSymbolicReference) {
		t.Fatalf("unregistered dependency passed preflight: %v", err)
	}
	stored, err := e.Get(context.Background(), global.XID)
	if err != nil || stored.Decision != "" {
		t.Fatalf("invalid dependency escaped durable commit gate: %+v %v", stored, err)
	}
}
