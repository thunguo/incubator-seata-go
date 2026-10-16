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

// Package rm implements deterministic agent resource manager callbacks.
package rm

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

var (
	ErrWorkerUnavailable  = errors.New("callback worker is not connected")
	ErrWorkerDisconnected = errors.New("callback worker disconnected")
	ErrCallbackInProgress = errors.New("callback command is already in progress")
	ErrCallbackMismatch   = errors.New("callback response does not match its assigned session and branch")
)

// CallbackDispatchError distinguishes a command that never left the daemon
// from a delivered command whose external outcome may be unknown.
type CallbackDispatchError struct {
	Dispatched bool
	Cause      error
}

func (e *CallbackDispatchError) Error() string { return e.Cause.Error() }
func (e *CallbackDispatchError) Unwrap() error { return e.Cause }

type LocalCallbackExecutor func(context.Context, *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error)

type CallbackWorker struct {
	Commands   <-chan *agenttxpb.SidecarCallbackCommand
	Done       <-chan struct{}
	commands   chan *agenttxpb.SidecarCallbackCommand
	done       chan struct{}
	sessionID  string
	dispatcher *CallbackDispatcher
	once       sync.Once
}

func (w *CallbackWorker) Close() {
	w.once.Do(func() { w.dispatcher.removeWorker(w) })
}

type callbackReply struct {
	response *agenttxpb.WorkerCallbackResponse
	err      error
}
type pendingCallback struct {
	command   *agenttxpb.SidecarCallbackCommand
	worker    *CallbackWorker
	replies   chan callbackReply
	completed bool
}
type localCallback struct{ execute LocalCallbackExecutor }

// CallbackDispatcher never holds its mutex while invoking a tool or waiting
// on network I/O. Session ownership and response correlation are checked under
// the same mutex that owns the pending map.
type CallbackDispatcher struct {
	mu      sync.Mutex
	workers map[string]*CallbackWorker
	locals  map[string]*localCallback
	pending map[string]*pendingCallback
	timeout time.Duration
	store   *store.Store
}

func NewCallbackDispatcher(timeout time.Duration) *CallbackDispatcher {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &CallbackDispatcher{workers: make(map[string]*CallbackWorker), locals: make(map[string]*localCallback), pending: make(map[string]*pendingCallback), timeout: timeout}
}

func (d *CallbackDispatcher) HasWorker(sessionID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.workers[sessionID] != nil || d.locals[sessionID] != nil
}

func (d *CallbackDispatcher) BindStore(s *store.Store) error {
	if s == nil {
		return errors.New("callback store is required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.store != nil && d.store != s {
		return errors.New("callback dispatcher is already bound to a different store")
	}
	d.store = s
	return nil
}

func (d *CallbackDispatcher) RegisterWorker(sessionID string) (*CallbackWorker, error) {
	if sessionID == "" {
		return nil, errors.New("callback session ID is required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.workers[sessionID] != nil || d.locals[sessionID] != nil {
		return nil, errors.New("callback session already has an executor")
	}
	commands := make(chan *agenttxpb.SidecarCallbackCommand, 64)
	done := make(chan struct{})
	w := &CallbackWorker{Commands: commands, Done: done, commands: commands, done: done, sessionID: sessionID, dispatcher: d}
	d.workers[sessionID] = w
	return w, nil
}

func (d *CallbackDispatcher) RegisterLocalExecutor(sessionID string, executor LocalCallbackExecutor) (func(), error) {
	if sessionID == "" || executor == nil {
		return nil, errors.New("local callback session and executor are required")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.workers[sessionID] != nil || d.locals[sessionID] != nil {
		return nil, errors.New("callback session already has an executor")
	}
	local := &localCallback{execute: executor}
	d.locals[sessionID] = local
	var once sync.Once
	return func() {
		once.Do(func() {
			d.mu.Lock()
			if d.locals[sessionID] == local {
				delete(d.locals, sessionID)
			}
			d.mu.Unlock()
		})
	}, nil
}

func (d *CallbackDispatcher) removeWorker(worker *CallbackWorker) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.workers[worker.sessionID] != worker {
		return
	}
	delete(d.workers, worker.sessionID)
	close(worker.done)
	for _, pending := range d.pending {
		if pending.worker == worker {
			select {
			case pending.replies <- callbackReply{err: ErrWorkerDisconnected}:
			default:
			}
		}
	}
}

func (d *CallbackDispatcher) Complete(sessionID string, response *agenttxpb.WorkerCallbackResponse) error {
	if response == nil {
		return ErrCallbackMismatch
	}
	d.mu.Lock()
	pending := d.pending[response.CommandId]
	s := d.store
	if pending != nil {
		cmd := pending.command
		if sessionID != cmd.SessionId || response.WorkerSessionId != sessionID || response.Xid != cmd.Xid || response.BranchId != cmd.BranchId {
			d.mu.Unlock()
			return ErrCallbackMismatch
		}
	}
	d.mu.Unlock()
	copy := proto.Clone(response).(*agenttxpb.WorkerCallbackResponse)
	if s != nil {
		if err := persistCallbackAcknowledgement(s, sessionID, copy); err != nil {
			if pending == nil || !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
	} else if pending == nil {
		return fmt.Errorf("callback %q is not pending", response.CommandId)
	}
	if pending == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if pending.completed {
		// The durable acknowledgement check above has already verified an exact
		// duplicate. Reconnection/outbox replay may race the original waiter.
		if s != nil {
			return nil
		}
		return errors.New("callback response was already received")
	}
	pending.completed = true
	select {
	case pending.replies <- callbackReply{response: copy}:
		return nil
	default:
		return errors.New("callback response was already received")
	}
}

func (d *CallbackDispatcher) Execute(ctx context.Context, command *agenttxpb.SidecarCallbackCommand) (*agenttxpb.WorkerCallbackResponse, error) {
	if command == nil || command.SessionId == "" || command.TargetFunctionName == "" {
		return nil, &CallbackDispatchError{Cause: errors.New("callback session and target function are required")}
	}
	cmd := proto.Clone(command).(*agenttxpb.SidecarCallbackCommand)
	if cmd.CommandId == "" {
		cmd.CommandId = uuid.NewString()
	}
	timeout := d.timeout
	if cmd.TimeoutMs > 0 && time.Duration(cmd.TimeoutMs)*time.Millisecond < timeout {
		timeout = time.Duration(cmd.TimeoutMs) * time.Millisecond
	}
	if cmd.TimeoutMs <= 0 {
		millis := timeout.Milliseconds()
		if millis < 1 {
			millis = 1
		}
		if millis > math.MaxInt32 {
			millis = math.MaxInt32
		}
		cmd.TimeoutMs = int32(millis)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, &CallbackDispatchError{Cause: err}
	}
	d.mu.Lock()
	worker, local := d.workers[cmd.SessionId], d.locals[cmd.SessionId]
	if worker == nil && local == nil {
		d.mu.Unlock()
		return nil, &CallbackDispatchError{Cause: ErrWorkerUnavailable}
	}
	if d.pending[cmd.CommandId] != nil {
		d.mu.Unlock()
		return nil, &CallbackDispatchError{Cause: ErrCallbackInProgress}
	}
	pending := &pendingCallback{command: cmd, worker: worker, replies: make(chan callbackReply, 1)}
	d.pending[cmd.CommandId] = pending
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		if d.pending[cmd.CommandId] == pending {
			delete(d.pending, cmd.CommandId)
		}
		d.mu.Unlock()
	}()
	dispatched := false
	if local != nil {
		dispatched = true
		go func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					select {
					case pending.replies <- callbackReply{err: fmt.Errorf("local callback panic: %v", recovered)}:
					default:
					}
				}
			}()
			response, err := local.execute(ctx, proto.Clone(cmd).(*agenttxpb.SidecarCallbackCommand))
			if response != nil {
				response = proto.Clone(response).(*agenttxpb.WorkerCallbackResponse)
				response.WorkerSessionId = cmd.SessionId
				response.CommandId = cmd.CommandId
				response.Xid = cmd.Xid
				response.BranchId = cmd.BranchId
			}
			select {
			case pending.replies <- callbackReply{response: response, err: err}:
			default:
			}
		}()
	} else {
		select {
		case <-ctx.Done():
			return nil, &CallbackDispatchError{Cause: ctx.Err()}
		case <-worker.done:
			return nil, &CallbackDispatchError{Cause: ErrWorkerDisconnected}
		case worker.commands <- cmd:
			dispatched = true
		}
	}
	select {
	case reply := <-pending.replies:
		if reply.err != nil {
			return nil, &CallbackDispatchError{Dispatched: dispatched, Cause: reply.err}
		}
		if reply.response == nil {
			return nil, &CallbackDispatchError{Dispatched: dispatched, Cause: errors.New("callback returned no response")}
		}
		return reply.response, nil
	case <-ctx.Done():
		return nil, &CallbackDispatchError{Dispatched: dispatched, Cause: ctx.Err()}
	}
}
