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

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func httpMCPResponse(request rpcMessage) []byte {
	var result json.RawMessage
	if request.Method == "initialize" {
		var params map[string]any
		_ = json.Unmarshal(request.Params, &params)
		result, _ = json.Marshal(map[string]any{"protocolVersion": params["protocolVersion"], "capabilities": map[string]any{}, "serverInfo": map[string]string{"name": "HTTP fixture", "version": "1"}})
	} else {
		result = json.RawMessage(`{"content":[{"type":"audio","data":"AA==","mimeType":"audio/wav"}],"structuredContent":{"id":"http-result"}}`)
	}
	response, _ := json.Marshal(rpcMessage{JSONRPC: "2.0", ID: request.ID, Result: result})
	return response
}

func TestHTTPClientLegacyDiscoveryAndStreamableResponses(t *testing.T) {
	for _, transport := range []string{"sse", "streamable_http"} {
		t.Run(transport, func(t *testing.T) {
			messages := make(chan []byte, 16)
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Header.Get("Authorization") != "Bearer fixture" {
					t.Error("upstream authorization header was lost")
				}
				if request.Method == http.MethodGet {
					writer.Header().Set("Content-Type", "text/event-stream")
					_, _ = fmt.Fprint(writer, "event: endpoint\ndata: /messages?connection=one\n\n")
					writer.(http.Flusher).Flush()
					for {
						select {
						case response := <-messages:
							_, _ = fmt.Fprintf(writer, "event: message\ndata: %s\n\n", response)
							writer.(http.Flusher).Flush()
						case <-request.Context().Done():
							return
						}
					}
				}
				posts.Add(1)
				var message rpcMessage
				if err := json.NewDecoder(request.Body).Decode(&message); err != nil {
					t.Error(err)
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				if !hasID(message.ID) {
					writer.WriteHeader(http.StatusAccepted)
					return
				}
				response := httpMCPResponse(message)
				if transport == "sse" {
					if request.URL.Path != "/messages" || request.URL.Query().Get("connection") != "one" {
						t.Error("legacy client did not use discovered endpoint")
					}
					messages <- response
					writer.WriteHeader(http.StatusAccepted)
					return
				}
				if !strings.Contains(request.Header.Get("Accept"), "application/json") || !strings.Contains(request.Header.Get("Accept"), "text/event-stream") {
					t.Error("streamable Accept negotiation is incomplete")
				}
				if message.Method == "initialize" {
					writer.Header().Set("MCP-Session-Id", "fixture-session")
					writer.Header().Set("Content-Type", "application/json")
					_, _ = writer.Write(response)
					return
				}
				if request.Header.Get("MCP-Session-Id") != "fixture-session" {
					t.Error("streamable session ID was not propagated")
				}
				writer.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprintf(writer, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\nevent: message\ndata: %s\n\n", response)
			}))
			defer server.Close()
			cfg := UpstreamConfig{ID: "http-fixture", Transport: transport, URL: server.URL + "/sse", Headers: map[string]string{"Authorization": "Bearer fixture"}}
			client, err := NewHTTPClient(context.Background(), cfg, server.Client())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			result, err := client.Call(context.Background(), "tools/call", map[string]any{"name": "read"})
			if err != nil || !bytes.Contains(result, []byte(`"type":"audio"`)) || !bytes.Contains(result, []byte("structuredContent")) || posts.Load() != 3 {
				t.Fatalf("HTTP MCP result/correlation failed: %s %v posts=%d", result, err, posts.Load())
			}
		})
	}
}

func TestHTTPClientNeverForwardsAuthorizationToDiscoveredOrRedirectedOrigin(t *testing.T) {
	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Add(1) }))
	defer other.Close()
	for _, redirect := range []bool{false, true} {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if redirect {
				http.Redirect(writer, request, other.URL+"/messages", http.StatusFound)
				return
			}
			writer.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(writer, "event: endpoint\ndata: %s/messages\n\n", other.URL)
			writer.(http.Flusher).Flush()
		}))
		client, err := NewHTTPClient(context.Background(), UpstreamConfig{ID: "untrusted-discovery", Transport: "sse", URL: server.URL, Headers: map[string]string{"Authorization": "Bearer secret"}}, server.Client())
		if client != nil {
			_ = client.Close()
		}
		server.Close()
		if err == nil || leaked.Load() != 0 {
			t.Fatalf("cross-origin auth forwarding was permitted: %v requests=%d", err, leaked.Load())
		}
	}
}

func TestHTTPClientRejects2026InputRequiredWithoutRetry(t *testing.T) {
	var effects atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var message rpcMessage
		_ = json.NewDecoder(request.Body).Decode(&message)
		if !hasID(message.ID) {
			writer.WriteHeader(http.StatusAccepted)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		if message.Method == "initialize" {
			_, _ = writer.Write(httpMCPResponse(message))
			return
		}
		effects.Add(1)
		response, _ := json.Marshal(rpcMessage{JSONRPC: "2.0", ID: message.ID, Result: json.RawMessage(`{"status":"input_required"}`)})
		_, _ = writer.Write(response)
	}))
	defer server.Close()
	client, err := NewHTTPClient(context.Background(), UpstreamConfig{ID: "http", Transport: "streamable_http", URL: server.URL}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, err = client.Call(context.Background(), "tools/call", map[string]string{"name": "mutate"})
	var unknown *OutcomeUnknownError
	if !errors.As(err, &unknown) || effects.Load() != 1 {
		t.Fatalf("unsupported outcome was resumed/retried or reported complete: %v %d", err, effects.Load())
	}
}

func TestGatewayHTTPTransportsIsolateOwnershipAndRejectRebinding(t *testing.T) {
	f := newMCPFixture(t, nil)
	server := httptest.NewServer(f.g.Handler())
	defer server.Close()
	first, err := NewHTTPClient(context.Background(), UpstreamConfig{ID: "first-client", Transport: "streamable_http", URL: server.URL + "/mcp"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewHTTPClient(context.Background(), UpstreamConfig{ID: "second-client", Transport: "sse", URL: server.URL + "/sse"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	begin, err := first.Call(context.Background(), "tools/call", map[string]any{"name": "seata_begin_tx", "arguments": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	var begun struct {
		Value struct {
			XID string `json:"xid"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal(begin, &begun); err != nil || begun.Value.XID == "" {
		t.Fatalf("no transaction identity: %s %v", begin, err)
	}
	if _, err := second.Call(context.Background(), "tools/call", map[string]any{"name": "seata_rollback_tx", "arguments": map[string]any{"xid": begun.Value.XID}}); err == nil {
		t.Fatal("a second downstream client rolled back the first client's transaction")
	}
	for _, modify := range []func(*http.Request){
		func(request *http.Request) { request.Host = "attacker.example" },
		func(request *http.Request) { request.Header.Set("Origin", "https://attacker.example") },
	} {
		request, _ := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`))
		request.Header.Set("Content-Type", "application/json")
		modify(request)
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("Host/Origin rebinding accepted: %d", response.StatusCode)
		}
	}
	listed, err := second.Call(context.Background(), "tools/list", map[string]any{})
	if err != nil || bytes.Contains(listed, []byte("unclassified")) {
		t.Fatalf("legacy downstream listing failed: %s %v", listed, err)
	}
	if _, err := first.Call(context.Background(), "tools/call", map[string]any{"name": "seata_rollback_tx", "arguments": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
}

func TestSSEMessageBoundIsEnforced(t *testing.T) {
	input := "data: " + strings.Repeat("x", MaxMessageBytes+1) + "\n\n"
	if err := readSSE(strings.NewReader(input), func(string, string) error { t.Fatal("oversized event was accepted"); return nil }); err == nil {
		t.Fatal("oversized SSE message did not fail")
	}
	if err := readSSE(strings.NewReader(": keepalive\n\nevent: message\ndata: {}\n\n"), func(event, data string) error {
		if event != "message" || data != "{}" {
			return io.ErrUnexpectedEOF
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
