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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	"seata.apache.org/seata-go/v2/pkg/protocol/codec"
	"seata.apache.org/seata-go/v2/pkg/protocol/message"
	serrors "seata.apache.org/seata-go/v2/pkg/util/errors"
)

const maxWireFrame = 8 << 20

var wireCodecOnce sync.Once

func initWireCodec() { wireCodecOnce.Do(codec.Init) }

// readWireFrame validates framing before handing a bounded body to the existing
// Seata codec. Compressed or merged messages are refused rather than decoded
// with a serializer whose framing is not understood here.
func readWireFrame(r io.Reader) (out message.RpcMessage, err error) {
	initWireCodec()
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("invalid Seata body: %v", v)
		}
	}()
	h := make([]byte, 16)
	if _, err = io.ReadFull(r, h); err != nil {
		return out, err
	}
	total := binary.BigEndian.Uint32(h[3:7])
	head := binary.BigEndian.Uint16(h[7:9])
	if h[0] != 0xda || h[1] != 0xda || h[2] != message.VERSION || head < 16 || uint32(head) > total || total > maxWireFrame || h[11] != 0 || h[10] != byte(codec.CodecTypeSeata) || h[9] > byte(message.RequestTypeHeartbeatResponse) {
		return out, errors.New("invalid or unsupported Seata frame")
	}
	payload := make([]byte, int(total)-16)
	if _, err = io.ReadFull(r, payload); err != nil {
		return out, err
	}
	out = message.RpcMessage{ID: int32(binary.BigEndian.Uint32(h[12:16])), Type: message.RequestType(h[9]), Codec: h[10], HeadMap: map[string]string{}}
	meta := payload[:int(head)-16]
	for len(meta) > 0 {
		readString := func() (string, error) {
			if len(meta) < 2 {
				return "", io.ErrUnexpectedEOF
			}
			n := int(binary.BigEndian.Uint16(meta))
			meta = meta[2:]
			if n > len(meta) {
				return "", io.ErrUnexpectedEOF
			}
			s := string(meta[:n])
			meta = meta[n:]
			return s, nil
		}
		k, e := readString()
		if e != nil {
			return out, e
		}
		v, e := readString()
		if e != nil {
			return out, e
		}
		out.HeadMap[k] = v
	}
	if out.Type == message.RequestTypeHeartbeatRequest {
		out.Body = message.HeartBeatMessagePing
		return out, nil
	}
	if out.Type == message.RequestTypeHeartbeatResponse {
		out.Body = message.HeartBeatMessagePong
		return out, nil
	}
	body := payload[int(head)-16:]
	if len(body) < 2 {
		return out, io.ErrUnexpectedEOF
	}
	typ := message.MessageType(binary.BigEndian.Uint16(body))
	if !supportedWireType(typ) {
		return out, fmt.Errorf("unsupported Seata message type %d", typ)
	}
	if err = validateWireLengths(typ, body[2:]); err != nil {
		return out, err
	}
	out.Body = codec.GetCodecManager().Decode(codec.CodecTypeSeata, body)
	if out.Body == nil {
		return out, errors.New("unknown Seata codec")
	}
	return out, nil
}

func supportedWireType(t message.MessageType) bool {
	switch t {
	case message.MessageTypeRegClt, message.MessageTypeRegCltResult, message.MessageTypeRegRm, message.MessageTypeRegRmResult,
		message.MessageTypeGlobalBegin, message.MessageTypeGlobalBeginResult, message.MessageTypeBranchRegister, message.MessageTypeBranchRegisterResult,
		message.MessageTypeBranchStatusReport, message.MessageTypeBranchStatusReportResult, message.MessageTypeGlobalLockQuery, message.MessageTypeGlobalLockQueryResult,
		message.MessageTypeGlobalCommit, message.MessageTypeGlobalCommitResult, message.MessageTypeGlobalRollback, message.MessageTypeGlobalRollbackResult,
		message.MessageTypeGlobalStatus, message.MessageTypeGlobalStatusResult, message.MessageTypeBranchCommit, message.MessageTypeBranchCommitResult,
		message.MessageTypeBranchRollback, message.MessageTypeBranchRollbackResult:
		return true
	}
	return false
}

// Check the 32-bit length fields before native codecs can allocate from them.
func validateWireLengths(t message.MessageType, b []byte) error {
	var layout []int
	switch t {
	case message.MessageTypeRegClt:
		layout = []int{-2, -2, -2, -2}
	case message.MessageTypeGlobalBegin:
		layout = []int{4, -2}
	case message.MessageTypeGlobalCommit, message.MessageTypeGlobalRollback, message.MessageTypeGlobalStatus:
		layout = []int{-2, -2}
	case message.MessageTypeBranchRegister, message.MessageTypeGlobalLockQuery:
		layout = []int{-2, 1, -2, -4, -4}
	case message.MessageTypeBranchStatusReport:
		layout = []int{-2, 8, 1, -2, -4, 1}
	case message.MessageTypeBranchCommit, message.MessageTypeBranchRollback:
		layout = []int{-2, 8, 1, -2, -4}
	case message.MessageTypeRegRm:
		layout = []int{-2, -2, -2, -2, -4}
	}
	for _, n := range layout {
		if n < 0 {
			width := -n
			if len(b) < width {
				return io.ErrUnexpectedEOF
			}
			if width == 2 {
				n = int(binary.BigEndian.Uint16(b))
			} else {
				v := binary.BigEndian.Uint32(b)
				if v > maxWireFrame {
					return errors.New("seata string exceeds frame limit")
				}
				n = int(v)
			}
			b = b[width:]
		}
		if n > len(b) {
			return io.ErrUnexpectedEOF
		}
		b = b[n:]
	}
	if layout != nil && len(b) != 0 {
		return errors.New("unexpected trailing bytes in Seata request")
	}
	return nil
}

func writeWireFrame(w io.Writer, m message.RpcMessage) (err error) {
	initWireCodec()
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("encode Seata message: %v", v)
		}
	}()
	var b []byte
	if m.Type != message.RequestTypeHeartbeatRequest && m.Type != message.RequestTypeHeartbeatResponse {
		b = codec.GetCodecManager().Encode(codec.CodecTypeSeata, m.Body)
		if len(b) == 0 {
			return errors.New("no Seata encoder")
		}
	}
	if len(b) > maxWireFrame-16 {
		return errors.New("seata frame too large")
	}
	h := make([]byte, 16+len(b))
	h[0] = 0xda
	h[1] = 0xda
	h[2] = message.VERSION
	binary.BigEndian.PutUint32(h[3:7], uint32(len(h)))
	binary.BigEndian.PutUint16(h[7:9], 16)
	h[9] = byte(m.Type)
	h[10] = byte(codec.CodecTypeSeata)
	binary.BigEndian.PutUint32(h[12:16], uint32(m.ID))
	copy(h[16:], b)
	for len(h) > 0 {
		n, e := w.Write(h)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		h = h[n:]
	}
	return nil
}

type wirePeer struct {
	conn    net.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[int32]chan message.RpcMessage
	closed  chan struct{}
	once    sync.Once
}

func newWirePeer(c net.Conn) *wirePeer {
	return &wirePeer{conn: c, pending: map[int32]chan message.RpcMessage{}, closed: make(chan struct{})}
}
func (p *wirePeer) close() { p.once.Do(func() { close(p.closed); _ = p.conn.Close() }) }
func (p *wirePeer) send(m message.RpcMessage) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return writeWireFrame(p.conn, m)
}
func (p *wirePeer) deliver(m message.RpcMessage) bool {
	p.mu.Lock()
	ch := p.pending[m.ID]
	p.mu.Unlock()
	if ch == nil {
		return false
	}
	select {
	case ch <- m:
	default:
	}
	return true
}
func (p *wirePeer) call(ctx context.Context, id int32, body any) (message.RpcMessage, error) {
	ch := make(chan message.RpcMessage, 1)
	p.mu.Lock()
	p.pending[id] = ch
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.pending, id); p.mu.Unlock() }()
	if err := p.send(message.RpcMessage{ID: id, Type: message.RequestTypeRequestSync, Body: body}); err != nil {
		return message.RpcMessage{}, err
	}
	select {
	case m := <-ch:
		return m, nil
	case <-ctx.Done():
		return message.RpcMessage{}, ctx.Err()
	case <-p.closed:
		return message.RpcMessage{}, io.ErrClosedPipe
	}
}

type WireServer struct {
	engine    *Engine
	listener  net.Listener
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	peers     map[*wirePeer]bool
	resources map[string]*wirePeer
	closed    bool
	requests  chan struct{}
	seq       atomic.Int32
	wg        sync.WaitGroup
}

func StartWireServer(e *Engine, address string) (*WireServer, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("standalone wire listener requires loopback IP")
	}
	initWireCodec()
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	e.address.Store(l.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	s := &WireServer{engine: e, listener: l, ctx: ctx, cancel: cancel, peers: map[*wirePeer]bool{}, resources: map[string]*wirePeer{}, requests: make(chan struct{}, 128)}
	e.SetNativeHandler(s)
	s.wg.Add(1)
	go s.accept()
	return s, nil
}
func (s *WireServer) Addr() net.Addr { return s.listener.Addr() }
func (s *WireServer) Close() error {
	s.cancel()
	err := s.listener.Close()
	s.mu.Lock()
	s.closed = true
	for p := range s.peers {
		p.close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}
func (s *WireServer) accept() {
	defer s.wg.Done()
	for {
		c, err := s.listener.Accept()
		if err != nil {
			return
		}
		p := newWirePeer(c)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			p.close()
			return
		}
		s.peers[p] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serve(p)
	}
}
func (s *WireServer) serve(p *wirePeer) {
	defer s.wg.Done()
	defer p.close()
	defer func() {
		s.mu.Lock()
		delete(s.peers, p)
		for k, v := range s.resources {
			if v == p {
				delete(s.resources, k)
			}
		}
		s.mu.Unlock()
	}()
	for {
		m, err := readWireFrame(p.conn)
		if err != nil {
			return
		}
		if m.Type == message.RequestTypeResponse {
			p.deliver(m)
			continue
		}
		if m.Type == message.RequestTypeHeartbeatResponse {
			continue
		}
		if m.Type == message.RequestTypeHeartbeatRequest {
			if p.send(message.RpcMessage{ID: m.ID, Type: message.RequestTypeHeartbeatResponse}) != nil {
				return
			}
			continue
		}
		if m.Type != message.RequestTypeRequestSync && m.Type != message.RequestTypeRequestOneway {
			return
		}
		select {
		case s.requests <- struct{}{}:
		default:
			return
		}
		s.wg.Add(1)
		go func(m message.RpcMessage) {
			defer s.wg.Done()
			defer func() { <-s.requests }()
			ctx, cancel := context.WithCancel(s.ctx)
			defer cancel()
			body := s.handle(ctx, p, m.Body)
			if body != nil && m.Type != message.RequestTypeRequestOneway {
				if p.send(message.RpcMessage{ID: m.ID, Type: message.RequestTypeResponse, Body: body}) != nil {
					p.close()
				}
			}
		}(m)
	}
}
func transactionResult(err error) message.AbstractTransactionResponse {
	r := message.AbstractTransactionResponse{AbstractResultMessage: message.AbstractResultMessage{ResultCode: message.ResultCodeSuccess}}
	if err != nil {
		r.ResultCode = message.ResultCodeFailed
		r.Msg = err.Error()
		r.TransactionErrorCode = serrors.TransactionErrorCodeUnknown
		if errors.Is(err, ErrLockConflict) {
			r.TransactionErrorCode = serrors.TransactionErrorCodeLockKeyConflict
		}
	}
	return r
}
func identifyResult() message.AbstractIdentifyResponse {
	return message.AbstractIdentifyResponse{AbstractResultMessage: message.AbstractResultMessage{ResultCode: message.ResultCodeSuccess}, Version: "2.0", Identified: true}
}
func (s *WireServer) handle(ctx context.Context, p *wirePeer, body any) any {
	switch r := body.(type) {
	case message.RegisterTMRequest:
		return message.RegisterTMResponse{AbstractIdentifyResponse: identifyResult()}
	case message.RegisterRMRequest:
		s.mu.Lock()
		for _, res := range strings.Split(r.ResourceIds, ",") {
			if res != "" {
				s.resources[res] = p
			}
		}
		s.mu.Unlock()
		return message.RegisterRMResponse{AbstractIdentifyResponse: identifyResult()}
	case message.GlobalBeginRequest:
		g, err := s.engine.Begin(ctx, r.TransactionName, r.Timeout)
		out := message.GlobalBeginResponse{AbstractTransactionResponse: transactionResult(err)}
		if err == nil {
			out.Xid = g.XID
		}
		return out
	case message.BranchRegisterRequest:
		id, err := s.engine.Register(ctx, &BranchSession{XID: r.Xid, BranchType: r.BranchType, ResourceID: r.ResourceId, LockKey: r.LockKey, ApplicationData: string(r.ApplicationData), ExternalRM: true})
		return message.BranchRegisterResponse{AbstractTransactionResponse: transactionResult(err), BranchId: id}
	case message.BranchReportRequest:
		err := s.engine.Report(ctx, r.Xid, r.BranchId, r.Status)
		return message.BranchReportResponse{AbstractTransactionResponse: transactionResult(err)}
	case message.GlobalLockQueryRequest:
		ok, err := s.engine.Lockable(ctx, r.Xid, r.ResourceId, r.LockKey)
		return message.GlobalLockQueryResponse{AbstractTransactionResponse: transactionResult(err), Lockable: ok}
	case message.GlobalCommitRequest:
		err := s.engine.Commit(ctx, r.Xid)
		if errors.Is(err, ErrValidationRejected) {
			_ = s.engine.Rollback(ctx, r.Xid)
		}
		return message.GlobalCommitResponse{AbstractGlobalEndResponse: message.AbstractGlobalEndResponse{AbstractTransactionResponse: transactionResult(err), GlobalStatus: s.status(ctx, r.Xid)}}
	case message.GlobalRollbackRequest:
		err := s.engine.Rollback(ctx, r.Xid)
		return message.GlobalRollbackResponse{AbstractGlobalEndResponse: message.AbstractGlobalEndResponse{AbstractTransactionResponse: transactionResult(err), GlobalStatus: s.status(ctx, r.Xid)}}
	case message.GlobalStatusRequest:
		return message.GlobalStatusResponse{AbstractGlobalEndResponse: message.AbstractGlobalEndResponse{AbstractTransactionResponse: transactionResult(nil), GlobalStatus: s.status(ctx, r.Xid)}}
	}
	return nil
}
func (s *WireServer) status(ctx context.Context, xid string) message.GlobalStatus {
	g, err := s.engine.Get(ctx, xid)
	if err != nil {
		return message.GlobalStatusUnKnown
	}
	switch g.Status {
	case StatusBegin, StatusAwaitingApproval:
		return message.GlobalStatusBegin
	case StatusCommitting:
		return message.GlobalStatusCommitting
	case StatusCommitRetrying:
		return message.GlobalStatusCommitRetrying
	case StatusCommitted:
		return message.GlobalStatusCommitted
	case StatusRollbacking:
		return message.GlobalStatusRollbacking
	case StatusRollbackRetrying:
		return message.GlobalStatusRollbackRetrying
	case StatusRollbacked:
		return message.GlobalStatusRollbacked
	default:
		return message.GlobalStatusUnKnown
	}
}
func (s *WireServer) Commit(ctx context.Context, b *BranchSession) error {
	return s.endBranch(ctx, b, true)
}
func (s *WireServer) Rollback(ctx context.Context, b *BranchSession) error {
	return s.endBranch(ctx, b, false)
}
func (s *WireServer) endBranch(ctx context.Context, b *BranchSession, commit bool) error {
	s.mu.Lock()
	p := s.resources[b.ResourceID]
	s.mu.Unlock()
	if p == nil {
		return fmt.Errorf("resource %q has no connected RM", b.ResourceID)
	}
	r := message.AbstractBranchEndRequest{Xid: b.XID, BranchId: b.BranchID, BranchType: b.BranchType, ResourceId: b.ResourceID, ApplicationData: []byte(b.ApplicationData)}
	var body any = message.BranchRollbackRequest{AbstractBranchEndRequest: r}
	if commit {
		body = message.BranchCommitRequest{AbstractBranchEndRequest: r}
	}
	m, err := p.call(ctx, s.seq.Add(1), body)
	if err != nil {
		return err
	}
	var out message.AbstractBranchEndResponse
	switch v := m.Body.(type) {
	case message.BranchCommitResponse:
		if !commit {
			return errors.New("unexpected commit response")
		}
		out = v.AbstractBranchEndResponse
	case message.BranchRollbackResponse:
		if commit {
			return errors.New("unexpected rollback response")
		}
		out = v.AbstractBranchEndResponse
	default:
		return errors.New("unexpected RM response")
	}
	expected := branch.BranchStatus(branch.BranchStatusPhasetwoRollbacked)
	if commit {
		expected = branch.BranchStatusPhasetwoCommitted
	}
	if out.ResultCode != message.ResultCodeSuccess || out.BranchStatus != expected || out.Xid != b.XID || out.BranchId != b.BranchID {
		return fmt.Errorf("RM failed branch %d: %s (status %d)", b.BranchID, out.Msg, out.BranchStatus)
	}
	return nil
}
