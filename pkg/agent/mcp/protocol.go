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

// Package mcp exposes explicitly classified MCP tools through agent transactions.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const MaxMessageBytes = 8 << 20

// Upstream carries complete MCP result objects, including content and media.
// Call never retries a request whose external outcome may be unknown.
type Upstream interface {
	Call(context.Context, string, any) (json.RawMessage, error)
	Notify(context.Context, string, any) error
	Close() error
}

type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string { return e.Message }

// OutcomeUnknownError means the request may have reached the tool. Callers must
// retain the durable TRYING state instead of pretending it failed without effects.
type OutcomeUnknownError struct{ Cause error }

func (e *OutcomeUnknownError) Error() string {
	return "upstream outcome is unknown: " + e.Cause.Error()
}
func (e *OutcomeUnknownError) Unwrap() error { return e.Cause }

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type rpcReply struct {
	result json.RawMessage
	err    error
}

// rpcPeer has a reader independent of its callers. Its mutex covers correlation
// only; transport writers hold their own lock solely while writing one message.
type rpcPeer struct {
	mu      sync.Mutex
	pending map[string]chan rpcReply
	next    atomic.Uint64
	write   func(context.Context, []byte) error
	closed  bool
	cause   error
}

func newRPCPeer(write func(context.Context, []byte) error) *rpcPeer {
	return &rpcPeer{pending: make(map[string]chan rpcReply), write: write}
}

func (p *rpcPeer) fail(cause error) {
	if cause == nil {
		cause = errors.New("upstream closed")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed, p.cause = true, cause
	for id, ch := range p.pending {
		ch <- rpcReply{err: &OutcomeUnknownError{Cause: cause}}
		delete(p.pending, id)
	}
}

func (p *rpcPeer) receive(ctx context.Context, raw []byte) error {
	if len(raw) > MaxMessageBytes {
		return errors.New("MCP message exceeds size limit")
	}
	var msg rpcMessage
	if err := json.Unmarshal(raw, &msg); err != nil || msg.JSONRPC != "2.0" {
		return errors.New("invalid upstream JSON-RPC message")
	}
	if msg.Method != "" {
		if hasID(msg.ID) {
			// We advertise no sampling, elicitation, or roots capabilities.
			response, _ := json.Marshal(rpcMessage{JSONRPC: "2.0", ID: msg.ID, Error: &RPCError{Code: -32601, Message: "server initiated requests are not supported"}})
			return p.write(ctx, response)
		}
		return nil
	}
	if !hasID(msg.ID) {
		return errors.New("upstream response has no request ID")
	}
	p.mu.Lock()
	ch := p.pending[string(msg.ID)]
	delete(p.pending, string(msg.ID))
	p.mu.Unlock()
	if ch != nil {
		if msg.Error != nil {
			ch <- rpcReply{err: msg.Error}
		} else if len(msg.Result) == 0 {
			ch <- rpcReply{err: &OutcomeUnknownError{Cause: errors.New("upstream response has no result")}}
		} else if err := unsupportedOutcome(msg.Result); err != nil {
			ch <- rpcReply{err: &OutcomeUnknownError{Cause: err}}
		} else {
			ch <- rpcReply{result: msg.Result}
		}
	}
	return nil
}

func (p *rpcPeer) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	id := strconv.FormatUint(p.next.Add(1), 10)
	ch := make(chan rpcReply, 1)
	p.mu.Lock()
	if p.closed {
		err := p.cause
		p.mu.Unlock()
		return nil, err
	}
	p.pending[id] = ch
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.pending, id); p.mu.Unlock() }()
	request, err := json.Marshal(rpcMessage{JSONRPC: "2.0", ID: json.RawMessage(id), Method: method, Params: args})
	if err != nil {
		return nil, err
	}
	if len(request) > MaxMessageBytes {
		return nil, errors.New("MCP request exceeds size limit")
	}
	if err := p.write(ctx, request); err != nil {
		var unknown *OutcomeUnknownError
		if !errors.As(err, &unknown) {
			err = &OutcomeUnknownError{Cause: err}
		}
		return nil, err
	}
	select {
	case reply := <-ch:
		return reply.result, reply.err
	case <-ctx.Done():
		return nil, &OutcomeUnknownError{Cause: ctx.Err()}
	}
}

func (p *rpcPeer) Notify(ctx context.Context, method string, params any) error {
	args, err := json.Marshal(params)
	if err != nil {
		return err
	}
	request, err := json.Marshal(rpcMessage{JSONRPC: "2.0", Method: method, Params: args})
	if err != nil {
		return err
	}
	if len(request) > MaxMessageBytes {
		return errors.New("MCP notification exceeds size limit")
	}
	return p.write(ctx, request)
}

func hasID(id json.RawMessage) bool { return len(id) != 0 && string(id) != "null" }

func supportedProtocol(version string) bool {
	switch version {
	case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
		return true
	default:
		return false
	}
}

func initializeUpstream(ctx context.Context, u Upstream, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	result, err := u.Call(ctx, "initialize", map[string]any{"protocolVersion": version, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "seata-agent-gateway", "version": "1.0.0"}})
	if err != nil {
		return err
	}
	var initialized struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(result, &initialized); err != nil {
		return err
	}
	if !supportedProtocol(initialized.ProtocolVersion) || initialized.ProtocolVersion != version {
		return fmt.Errorf("upstream negotiated unsupported protocol %q (requested %q)", initialized.ProtocolVersion, version)
	}
	return u.Notify(ctx, "notifications/initialized", map[string]any{})
}

func unsupportedOutcome(raw json.RawMessage) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return errors.New("MCP result must be an object")
	}
	for _, key := range []string{"status", "type"} {
		var value string
		_ = json.Unmarshal(object[key], &value)
		if value == "input_required" || value == "input-required" {
			return errors.New("2026 MRTR input_required outcomes are unsupported")
		}
	}
	if task := object["task"]; len(task) != 0 {
		return errors.New("MCP asynchronous task outcomes are unsupported")
	}
	return nil
}
