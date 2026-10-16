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
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	"seata.apache.org/seata-go/v2/pkg/protocol/codec"
	"seata.apache.org/seata-go/v2/pkg/protocol/message"
)

// remoteBackend speaks the standard Seata v1 protocol. Global ordering and
// cross-process lock behavior are provided by the remote coordinator.
// The native protocol has no lease-extension operation; Renew reports that fact.
type remoteBackend struct {
	engine  *Engine
	address string
	mu      sync.Mutex
	peer    *remotePeer
}
type remoteResult struct {
	body interface{}
	err  error
}
type remotePeer struct {
	backend *remoteBackend
	conn    net.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[int32]chan remoteResult
	next    atomic.Int32
	done    chan struct{}
	once    sync.Once
}

const bucketRemoteCommitPreflight = "tc_remote_commit_preflight"

func (r *remoteBackend) close() {
	r.mu.Lock()
	p := r.peer
	r.mu.Unlock()
	if p != nil {
		p.close()
	}
}
func (p *remotePeer) close() {
	p.once.Do(func() {
		close(p.done)
		_ = p.conn.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		for id, ch := range p.pending {
			ch <- remoteResult{err: errors.New("remote TC connection closed")}
			delete(p.pending, id)
		}
	})
}
func (p *remotePeer) send(msg message.RpcMessage) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(p.backend.engine.opts.CallbackTimeout))
	defer p.conn.SetWriteDeadline(time.Time{})
	return writeWireFrame(p.conn, msg)
}
func (p *remotePeer) request(ctx context.Context, body message.MessageTypeAware) (interface{}, error) {
	id := p.next.Add(1)
	ch := make(chan remoteResult, 1)
	p.mu.Lock()
	p.pending[id] = ch
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.pending, id); p.mu.Unlock() }()
	if err := p.send(message.RpcMessage{ID: id, Type: message.RequestTypeRequestSync, Codec: byte(codec.CodecTypeSeata), Body: body}); err != nil {
		p.close()
		return nil, err
	}
	select {
	case result := <-ch:
		return result.body, result.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.done:
		return nil, errors.New("remote TC connection closed")
	}
}
func (p *remotePeer) readLoop() {
	defer p.close()
	for {
		msg, err := readWireFrame(p.conn)
		if err != nil {
			return
		}
		switch msg.Type {
		case message.RequestTypeResponse:
			p.mu.Lock()
			ch := p.pending[msg.ID]
			delete(p.pending, msg.ID)
			p.mu.Unlock()
			if ch != nil {
				ch <- remoteResult{body: msg.Body}
			}
		case message.RequestTypeHeartbeatRequest:
			if p.send(message.RpcMessage{ID: msg.ID, Type: message.RequestTypeHeartbeatResponse, Codec: byte(codec.CodecTypeSeata), Body: message.HeartBeatMessagePong}) != nil {
				return
			}
		case message.RequestTypeRequestSync, message.RequestTypeRequestOneway:
			go p.backend.handle(p, msg)
		}
	}
}
func (r *remoteBackend) connect(ctx context.Context) (*remotePeer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.peer; p != nil {
		select {
		case <-p.done:
		default:
			return p, nil
		}
	}
	d := net.Dialer{Timeout: r.engine.opts.CallbackTimeout}
	conn, err := d.DialContext(ctx, "tcp", r.address)
	if err != nil {
		return nil, err
	}
	initWireCodec()
	p := &remotePeer{backend: r, conn: conn, pending: map[int32]chan remoteResult{}, done: make(chan struct{})}
	go p.readLoop()
	app, group := r.engine.opts.ApplicationID, r.engine.opts.TxServiceGroup
	if app == "" {
		app = "seata-agent"
	}
	if group == "" {
		group = "seata-agent-tx"
	}
	ident := message.AbstractIdentifyRequest{Version: "2.0.0", ApplicationId: app, TransactionServiceGroup: group}
	reply, err := p.request(ctx, message.RegisterTMRequest{AbstractIdentifyRequest: ident})
	if err != nil {
		p.close()
		return nil, err
	}
	response, ok := reply.(message.RegisterTMResponse)
	if !ok || !response.Identified {
		p.close()
		return nil, fmt.Errorf("remote TC rejected TM registration: %#v", reply)
	}
	// Re-register durable resources so a reconnect or process restart can receive
	// callbacks for transactions whose first phase has already completed.
	values, err := r.engine.store.ListJSON(store.BucketBranchSessions)
	if err != nil {
		p.close()
		return nil, err
	}
	resources := map[string]bool{}
	for _, raw := range values {
		var b BranchSession
		if err := json.Unmarshal(raw, &b); err != nil {
			p.close()
			return nil, err
		}
		resources[b.ResourceID] = true
	}
	for resourceID := range resources {
		if err := r.registerResource(ctx, p, resourceID); err != nil {
			p.close()
			return nil, err
		}
	}
	r.peer = p
	return p, nil
}
func (r *remoteBackend) registerResource(ctx context.Context, p *remotePeer, resourceID string) error {
	app, group := r.engine.opts.ApplicationID, r.engine.opts.TxServiceGroup
	if app == "" {
		app = "seata-agent"
	}
	if group == "" {
		group = "seata-agent-tx"
	}
	reply, err := p.request(ctx, message.RegisterRMRequest{AbstractIdentifyRequest: message.AbstractIdentifyRequest{Version: "2.0.0", ApplicationId: app, TransactionServiceGroup: group}, ResourceIds: resourceID})
	if err != nil {
		return err
	}
	response, ok := reply.(message.RegisterRMResponse)
	if !ok || !response.Identified {
		return fmt.Errorf("remote TC rejected resource registration: %#v", reply)
	}
	return nil
}
func (r *remoteBackend) call(ctx context.Context, request message.MessageTypeAware) (interface{}, error) {
	ctx, cancel := context.WithTimeout(ctx, r.engine.opts.CallbackTimeout)
	defer cancel()
	p, err := r.connect(ctx)
	if err != nil {
		return nil, err
	}
	return p.request(ctx, request)
}
func (r *remoteBackend) begin(ctx context.Context, name string, timeout time.Duration) (string, error) {
	reply, err := r.call(ctx, message.GlobalBeginRequest{Timeout: timeout, TransactionName: name})
	if err != nil {
		return "", err
	}
	resp, ok := reply.(message.GlobalBeginResponse)
	if !ok {
		return "", errors.New("invalid remote Begin response")
	}
	if resp.ResultCode != message.ResultCodeSuccess || resp.Xid == "" {
		return "", fmt.Errorf("remote Begin failed: %s", resp.Msg)
	}
	return resp.Xid, nil
}
func (r *remoteBackend) register(ctx context.Context, b *BranchSession) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, r.engine.opts.CallbackTimeout)
	defer cancel()
	p, err := r.connect(ctx)
	if err != nil {
		return 0, err
	}
	if err := r.registerResource(ctx, p, b.ResourceID); err != nil {
		return 0, err
	}
	reply, err := p.request(ctx, message.BranchRegisterRequest{Xid: b.XID, BranchType: b.BranchType, ResourceId: b.ResourceID, LockKey: b.LockKey, ApplicationData: []byte(b.ApplicationData)})
	if err != nil {
		return 0, err
	}
	resp, ok := reply.(message.BranchRegisterResponse)
	if !ok {
		return 0, errors.New("invalid remote BranchRegister response")
	}
	if resp.ResultCode != message.ResultCodeSuccess {
		return 0, fmt.Errorf("remote branch registration failed: %s", resp.Msg)
	}
	return resp.BranchId, nil
}
func (r *remoteBackend) report(ctx context.Context, b *BranchSession, status branch.BranchStatus) error {
	reply, err := r.call(ctx, message.BranchReportRequest{Xid: b.XID, BranchId: b.RemoteBranchID, ResourceId: b.ResourceID, BranchType: b.BranchType, Status: status, ApplicationData: []byte(b.ApplicationData)})
	if err != nil {
		return err
	}
	resp, ok := reply.(message.BranchReportResponse)
	if !ok {
		return errors.New("invalid remote BranchReport response")
	}
	if resp.ResultCode != message.ResultCodeSuccess {
		return errors.New(resp.Msg)
	}
	return nil
}
func (r *remoteBackend) lockable(ctx context.Context, xid, resourceID, lockKey string) (bool, error) {
	reply, err := r.call(ctx, message.GlobalLockQueryRequest{BranchRegisterRequest: message.BranchRegisterRequest{Xid: xid, ResourceId: resourceID, BranchType: branch.BranchTypeAT, LockKey: lockKey}})
	if err != nil {
		return false, err
	}
	resp, ok := reply.(message.GlobalLockQueryResponse)
	if !ok {
		return false, errors.New("invalid remote lock query response")
	}
	if resp.ResultCode != message.ResultCodeSuccess {
		return false, errors.New(resp.Msg)
	}
	return resp.Lockable, nil
}
func (r *remoteBackend) finish(ctx context.Context, g *GlobalSession, commit bool) error {
	if commit {
		g.Decision = "commit"
		g.Status = StatusCommitting
	} else {
		g.Decision = "rollback"
		g.Status = StatusRollbacking
	}
	if err := r.engine.store.PutJSON(store.BucketGlobalSessions, g.XID, g); err != nil {
		return err
	}
	var request message.MessageTypeAware
	if commit {
		request = message.GlobalCommitRequest{AbstractGlobalEndRequest: message.AbstractGlobalEndRequest{Xid: g.XID}}
	} else {
		request = message.GlobalRollbackRequest{AbstractGlobalEndRequest: message.AbstractGlobalEndRequest{Xid: g.XID}}
	}
	reply, err := r.call(ctx, request)
	var status message.GlobalStatus
	if err == nil {
		if commit {
			resp, ok := reply.(message.GlobalCommitResponse)
			if !ok {
				err = errors.New("invalid remote commit response")
			} else if resp.ResultCode != message.ResultCodeSuccess {
				err = errors.New(resp.Msg)
			} else {
				status = resp.GlobalStatus
			}
		} else {
			resp, ok := reply.(message.GlobalRollbackResponse)
			if !ok {
				err = errors.New("invalid remote rollback response")
			} else if resp.ResultCode != message.ResultCodeSuccess {
				err = errors.New(resp.Msg)
			} else {
				status = resp.GlobalStatus
			}
		}
	}
	if err != nil {
		if commit {
			g.Status = StatusCommitRetrying
		} else {
			g.Status = StatusRollbackRetrying
		}
		g.LastError = err.Error()
		if saveErr := r.engine.store.PutJSON(store.BucketGlobalSessions, g.XID, g); saveErr != nil {
			return saveErr
		}
		return err
	}
	if commit && status == message.GlobalStatusCommitted {
		g.Status = StatusCommitted
		g.LastError = ""
	} else if !commit && (status == message.GlobalStatusRollbacked || status == message.GlobalStatusTimeoutRollbacked) {
		g.Status = StatusRollbacked
		g.LastError = ""
	} else {
		if commit {
			g.Status = StatusCommitRetrying
		} else {
			g.Status = StatusRollbackRetrying
		}
		g.LastError = fmt.Sprintf("remote global status %d", status)
		err = ErrPending
	}
	if saveErr := r.engine.store.PutJSON(store.BucketGlobalSessions, g.XID, g); saveErr != nil {
		return saveErr
	}
	return err
}
func (r *remoteBackend) findBranch(ctx context.Context, req message.AbstractBranchEndRequest) (*BranchSession, error) {
	bs, err := r.engine.Branches(ctx, req.Xid)
	if err != nil {
		return nil, err
	}
	for _, b := range bs {
		if b.RemoteBranchID == req.BranchId {
			return b, nil
		}
	}
	// A TC may redeliver after a disconnect between its registration response and
	// the local durable acknowledgement. References in ApplicationData allow a
	// branch to be recovered without replaying an external first phase.
	for _, b := range bs {
		if b.RemoteBranchID == 0 && b.ResourceID == req.ResourceId && b.ApplicationData == string(req.ApplicationData) {
			err := r.engine.store.Update(func(tx *bolt.Tx) error {
				var current BranchSession
				key := store.BranchIDKey(b.XID, b.BranchID)
				if err := store.GetJSONTx(tx, store.BucketBranchSessions, key, &current); err != nil {
					return err
				}
				current.RemoteBranchID = req.BranchId
				current.RegistrationPending = false
				*b = current
				return store.PutJSONTx(tx, store.BucketBranchSessions, key, &current)
			})
			if err != nil {
				return nil, err
			}
			return b, nil
		}
	}
	return nil, ErrNotFound
}

// A phase-two callback carries a decision the remote TC has already made.
// Persist it before local validation so a rejected commit remains pending,
// rather than becoming eligible for a contradictory local rollback.
func (r *remoteBackend) rememberCallbackDecision(xid string, commit bool) error {
	decision, status := "rollback", StatusRollbacking
	if commit {
		decision, status = "commit", StatusCommitting
	}
	return r.engine.store.Update(func(tx *bolt.Tx) error {
		var g GlobalSession
		if err := store.GetJSONTx(tx, store.BucketGlobalSessions, xid, &g); err != nil {
			return err
		}
		if g.Decision != "" && g.Decision != decision || commit && g.Status == StatusRollbacked || !commit && g.Status == StatusCommitted {
			return fmt.Errorf("%w: remote %s conflicts with durable local %s decision", ErrInvalidState, decision, g.Decision)
		}
		g.Decision = decision
		if g.Status != StatusCommitted && g.Status != StatusRollbacked && g.Status != StatusDLQ {
			g.Status = status
		}
		return store.PutJSONTx(tx, store.BucketGlobalSessions, xid, &g)
	})
}

func (r *remoteBackend) validateCallbackCommit(ctx context.Context, xid string) error {
	r.engine.handlersMu.RLock()
	h, guard := r.engine.handler, r.engine.commitGuard
	r.engine.handlersMu.RUnlock()
	if h == nil {
		return ErrNoHandler
	}
	if validator, ok := h.(CommitValidator); ok {
		var validated bool
		err := r.engine.store.GetJSON(bucketRemoteCommitPreflight, xid, &validated)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if !validated {
			branches, err := r.engine.Branches(ctx, xid)
			if err != nil {
				return err
			}
			pending := make([]*BranchSession, 0, len(branches))
			for _, b := range branches {
				// Completed L3 branches have already discarded their encrypted
				// staging. Every remaining approval must pass before any new effect.
				if b.Status != branch.BranchStatusPhasetwoCommitted {
					pending = append(pending, b)
				}
			}
			if err := validator.ValidateCommit(ctx, pending); err != nil {
				return err
			}
			// Approval decisions cannot change after the remote commit decision.
			// Retain this completed preflight across restart: a pending confirm
			// leaves its control COMMITTING, beyond the approval check's input states.
			if err := r.engine.store.Update(func(tx *bolt.Tx) error {
				if _, err := tx.CreateBucketIfNotExists([]byte(bucketRemoteCommitPreflight)); err != nil {
					return err
				}
				return store.PutJSONTx(tx, bucketRemoteCommitPreflight, xid, true)
			}); err != nil {
				return err
			}
		}
	}
	if guard != nil {
		if err := guard(ctx, xid); err != nil {
			return fmt.Errorf("%w: %w", ErrValidationRejected, err)
		}
	}
	return nil
}

func (r *remoteBackend) rememberCallbackFailure(b *BranchSession, commit bool, cause error) error {
	decision, status := "rollback", StatusRollbackRetrying
	if commit {
		decision, status = "commit", StatusCommitRetrying
	}
	return r.engine.store.Update(func(tx *bolt.Tx) error {
		var g GlobalSession
		if err := store.GetJSONTx(tx, store.BucketGlobalSessions, b.XID, &g); err != nil {
			return err
		}
		if g.Decision != decision {
			return nil
		}
		// The remote TC owns callback retries. In particular, a failed local
		// security gate never spends the local retry budget or claims rollback.
		g.Status, g.LastError = status, cause.Error()
		var current BranchSession
		key := store.BranchIDKey(b.XID, b.BranchID)
		if err := store.GetJSONTx(tx, store.BucketBranchSessions, key, &current); err != nil {
			return err
		}
		current.LastError = cause.Error()
		if err := store.PutJSONTx(tx, store.BucketBranchSessions, key, &current); err != nil {
			return err
		}
		return store.PutJSONTx(tx, store.BucketGlobalSessions, b.XID, &g)
	})
}

func (r *remoteBackend) handle(p *remotePeer, msg message.RpcMessage) {
	var req message.AbstractBranchEndRequest
	commit := false
	switch request := msg.Body.(type) {
	case message.BranchCommitRequest:
		req = request.AbstractBranchEndRequest
		commit = true
	case message.BranchRollbackRequest:
		req = request.AbstractBranchEndRequest
	default:
		return
	}
	ctx, cancel := context.WithTimeout(r.engine.ctx, r.engine.opts.CallbackTimeout)
	defer cancel()
	callbackKey := fmt.Sprintf("callback:%s:%d", req.Xid, req.BranchId)
	unlock := r.engine.lock(callbackKey)
	defer unlock()
	b, err := r.findBranch(ctx, req)
	if err == nil {
		err = r.rememberCallbackDecision(req.Xid, commit)
	}
	if err == nil {
		done := commit && b.Status == branch.BranchStatusPhasetwoCommitted || !commit && b.Status == branch.BranchStatusPhasetwoRollbacked
		if !done {
			if commit {
				err = r.validateCallbackCommit(ctx, req.Xid)
			}
			if err == nil {
				err = r.engine.invoke(ctx, b, commit)
			}
			if err == nil {
				err = r.engine.completeBranch(b, commit)
			}
		}
	}
	if err != nil && b != nil {
		if saveErr := r.rememberCallbackFailure(b, commit, err); saveErr != nil {
			err = fmt.Errorf("%v; persist callback failure: %w", err, saveErr)
		}
	}
	result := message.AbstractBranchEndResponse{Xid: req.Xid, BranchId: req.BranchId, AbstractTransactionResponse: message.AbstractTransactionResponse{AbstractResultMessage: message.AbstractResultMessage{ResultCode: message.ResultCodeSuccess}}}
	if commit {
		result.BranchStatus = branch.BranchStatusPhasetwoCommitted
	} else {
		result.BranchStatus = branch.BranchStatusPhasetwoRollbacked
	}
	if err != nil {
		result.ResultCode = message.ResultCodeFailed
		result.Msg = err.Error()
		if commit {
			result.BranchStatus = branch.BranchStatusPhasetwoCommitFailedRetryable
		} else {
			result.BranchStatus = branch.BranchStatusPhasetwoRollbackFailedRetryable
		}
	}
	var body message.MessageTypeAware
	if commit {
		body = message.BranchCommitResponse{AbstractBranchEndResponse: result}
	} else {
		body = message.BranchRollbackResponse{AbstractBranchEndResponse: result}
	}
	if msg.Type != message.RequestTypeRequestOneway {
		_ = p.send(message.RpcMessage{ID: msg.ID, Type: message.RequestTypeResponse, Codec: byte(codec.CodecTypeSeata), Body: body})
	}
}

// RemoteCapabilities makes the limits of the native Seata transport explicit.
func (e *Engine) RemoteCapabilities() string {
	if e.remote == nil {
		return "embedded FIFO commit, LIFO rollback, durable semantic and SQL locks, renewable leases"
	}
	return strings.Join([]string{"native Seata v1 coordinator", "ordering and cross-daemon locks depend on server", "lease extension unsupported", "external callbacks require idempotency"}, "; ")
}
