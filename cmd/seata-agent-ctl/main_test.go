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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCLIApprovalAndReplayFlagsAfterPositionals(t *testing.T) {
	for _, test := range []struct {
		name     string
		args     []string
		path     string
		approved bool
		comment  string
	}{
		{"approve", []string{"approve", "tx-1", "7", "--approver", "cli-user", "--comment", "Reviewed preview"}, "/api/v1/approvals/resolve", true, "Reviewed preview"},
		{"reject", []string{"reject", "tx-1", "7", "--approver", "cli-user", "--reason", "Wrong recipient"}, "/api/v1/approvals/resolve", false, "Wrong recipient"},
		{"literal flag in comment", []string{"approve", "tx-1", "7", "--approver", "cli-user", "--comment", "--addr"}, "/api/v1/approvals/resolve", true, "--addr"},
		{"replay", []string{"dlq", "replay", "tx-1", "7", "--args-json", `{"id":"corrected"}`}, "/api/v1/dlq/replay", false, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				require.Equal(t, http.MethodPost, r.Method)
				require.Equal(t, test.path, r.URL.Path)
				require.Equal(t, "application/json", r.Header.Get("Content-Type"))
				require.Empty(t, r.Header.Get("Origin"), "CLI must remain compatible with same-origin browser guards")
				var payload map[string]any
				require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
				require.Equal(t, "tx-1", payload["xid"])
				require.Equal(t, float64(7), payload["branch_id"])
				if test.path == "/api/v1/approvals/resolve" {
					require.Equal(t, test.approved, payload["approved"])
					require.Equal(t, "cli-user", payload["approver"])
					require.Equal(t, test.comment, payload["comment"])
					_, _ = w.Write([]byte(`{"resolved":true,"current_tx_status":"COMMITTED"}`))
				} else {
					require.JSONEq(t, `{"id":"corrected"}`, payload["override_compensate_args_json"].(string))
					_, _ = w.Write([]byte(`{"replayed_successfully":true}`))
				}
			}))
			defer server.Close()
			args := append(append([]string(nil), test.args...), "--addr", server.URL)
			var out, errOut bytes.Buffer
			require.NoError(t, run(context.Background(), args, &out, &errOut))
			require.Equal(t, int32(1), calls.Load(), "mutations must be sent exactly once")
			require.NotEmpty(t, out.String())
		})
	}
}

func TestCLIStatusListTopAndDLQ(t *testing.T) {
	var requestedStatus atomic.Value
	requestedStatus.Store("")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodGet, r.Method)
		switch r.URL.Path {
		case "/api/v1/health":
			_, _ = w.Write([]byte(`{"status":"ok","tc_mode":"standalone","tc_addr":"127.0.0.1:18091"}`))
		case "/api/v1/transactions":
			requestedStatus.Store(r.URL.Query().Get("status"))
			_, _ = w.Write([]byte(`{"transactions":[{"xid":"tx","status":"ACTIVE","branch_count":2,"session_id":"s","tx_name":"demo\u001b[31m"}]}`))
		case "/api/v1/dlq":
			_, _ = w.Write([]byte(`{"branches":[{"xid":"tx","branch_id":8,"operation":"rollback","retry_count":3,"last_error":"upstream unavailable"}]}`))
		default:
			t.Errorf("unexpected endpoint %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"status"}, "standalone"},
		{[]string{"list", "--status", "active"}, "ACTIVE"},
		{[]string{"top", "--once"}, "Seata Agent"},
		{[]string{"dlq", "list"}, "upstream unavailable"},
	} {
		var out, errOut bytes.Buffer
		args := append([]string{"--addr", server.URL}, test.args...)
		require.NoError(t, run(context.Background(), args, &out, &errOut))
		require.Contains(t, out.String(), test.want)
		require.NotContains(t, out.String(), "\x1b", "untrusted names must not inject terminal control codes")
		if test.args[0] == "list" {
			require.Equal(t, "ACTIVE", requestedStatus.Load())
		}
	}
}

func TestCLIMutationsAreNotRetriedOrRedirected(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		t.Run(map[bool]string{false: "connection lost", true: "redirect"}[redirect], func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if redirect {
					w.Header().Set("Location", "/second-physical-attempt")
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				require.NoError(t, err)
				_ = conn.Close()
			}))
			defer server.Close()
			var out, errOut bytes.Buffer
			err := run(context.Background(), []string{"approve", "tx", "1", "--addr", server.URL}, &out, &errOut)
			require.Error(t, err)
			require.Equal(t, int32(1), calls.Load())
			if redirect {
				require.ErrorContains(t, err, "HTTP 307")
			} else {
				require.ErrorContains(t, err, "request outcome may already be recorded")
			}
		})
	}
}

func TestCLILoopbackValidationAndInputErrors(t *testing.T) {
	for _, address := range []string{"http://example.com:18092", "http://0.0.0.0:18092", "http://127.0.0.1/api", "http://user:pass@127.0.0.1:18092", "http://localhost?query=value", "file:///tmp/control"} {
		_, err := newControlClient(address)
		require.Error(t, err, address)
	}
	for _, args := range [][]string{{"approve", "tx", "0"}, {"approve", "tx", "1", "--once"}, {"reject", "tx", "1", "--comment", "a", "--reason", "b"}, {"dlq", "replay", "tx", "1", "--args-json", "[]"}, {"top", "--interval", "0"}, {"status", "extra"}, {"list", "--missing"}, {"--addr"}} {
		var out, errOut bytes.Buffer
		require.Error(t, run(context.Background(), args, &out, &errOut))
	}
	var out, errOut bytes.Buffer
	require.NoError(t, run(context.Background(), []string{"--help"}, &out, &errOut))
	require.Contains(t, out.String(), "Flags may appear before or after positional arguments")
}

func TestCLITopCancellationAndHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			_, _ = w.Write([]byte(`{"status":"ok","tc_mode":"standalone"}`))
		case "/api/v1/transactions":
			_, _ = w.Write([]byte(`{"transactions":[]}`))
		default:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"approval already resolved"}`))
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	var out, errOut bytes.Buffer
	started := time.Now()
	err := run(ctx, []string{"top", "--addr", server.URL, "--interval", "500ms"}, &out, &errOut)
	require.True(t, errors.Is(err, context.DeadlineExceeded), err)
	require.Less(t, time.Since(started), time.Second)
	err = run(context.Background(), []string{"approve", "tx", "1", "--addr", server.URL}, &out, &errOut)
	require.ErrorContains(t, err, "HTTP 409: approval already resolved")
}
