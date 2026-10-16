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

// Package coordinator combines transaction decisions, resource managers, and independent validation.
package coordinator

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rewind"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

var ErrOwnership = errors.New("transaction session ownership mismatch")

type Options struct{ DefaultTimeout, LeaseSweepInterval time.Duration }
type Coordinator struct {
	Store       *store.Store
	TC          *tc.Engine
	Router      *rm.RouterRM
	Policy      *policy.Engine
	LoopBreaker *rewind.TrajectoryLoopBreaker
	options     Options
	leases      *LeaseManager
	operations  sync.Map
	closed      atomic.Bool
}

func New(s *store.Store, e *tc.Engine, r *rm.RouterRM, p *policy.Engine, options ...Options) (*Coordinator, error) {
	if s == nil || e == nil || r == nil || p == nil || e.Store() != s || r.Store != s || r.Engine != e {
		return nil, errors.New("coordinator requires matching store, TC, router, and policy")
	}
	o := Options{DefaultTimeout: time.Minute, LeaseSweepInterval: time.Second}
	if len(options) > 1 {
		return nil, errors.New("only one coordinator options value is allowed")
	}
	if len(options) == 1 {
		o = options[0]
		if o.DefaultTimeout == 0 {
			o.DefaultTimeout = time.Minute
		}
		if o.LeaseSweepInterval == 0 {
			o.LeaseSweepInterval = time.Second
		}
	}
	if o.DefaultTimeout <= 0 || o.LeaseSweepInterval <= 0 {
		return nil, errors.New("coordinator intervals must be positive")
	}
	c := &Coordinator{Store: s, TC: e, Router: r, Policy: p, LoopBreaker: rewind.NewTrajectoryLoopBreaker(s), options: o}
	r.Deferred.SetPolicyEngine(p)
	e.SetCommitGuard(c.validateCommit)
	e.SetHandler(r)
	c.leases = newLeaseManager(c, o.LeaseSweepInterval)
	return c, nil
}
func (c *Coordinator) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	if c.leases != nil {
		return c.leases.Close()
	}
	return nil
}
func (c *Coordinator) operationLock(xid string) func() {
	value, _ := c.operations.LoadOrStore(xid, &sync.Mutex{})
	m := value.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

func (c *Coordinator) tryOperationLock(xid string) (func(), bool) {
	value, _ := c.operations.LoadOrStore(xid, &sync.Mutex{})
	m := value.(*sync.Mutex)
	if !m.TryLock() {
		return nil, false
	}
	return m.Unlock, true
}
func (c *Coordinator) active(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.closed.Load() {
		return tc.ErrClosed
	}
	return nil
}
func (c *Coordinator) owned(ctx context.Context, xid, sessionID string) (*store.AgentTxSession, *tc.GlobalSession, error) {
	if err := c.active(ctx); err != nil {
		return nil, nil, err
	}
	s, err := c.Store.GetSession(xid)
	if err != nil {
		return nil, nil, err
	}
	if sessionID != "" && s.SessionID != sessionID {
		return nil, nil, ErrOwnership
	}
	g, err := c.TC.Get(ctx, xid)
	return s, g, err
}
func (c *Coordinator) BeginTransaction(ctx context.Context, r *pb.BeginTransactionRequest) (*pb.BeginTransactionResponse, error) {
	if err := c.active(ctx); err != nil {
		return nil, err
	}
	if r == nil || r.SessionId == "" || r.TimeoutMs < 0 || r.ContextMessageIndex < 0 {
		return nil, errors.New("begin requires session and nonnegative timeout/checkpoint")
	}
	timeout := c.options.DefaultTimeout
	if r.TimeoutMs > 0 {
		timeout = time.Duration(r.TimeoutMs) * time.Millisecond
	}
	name := r.TransactionName
	if name == "" {
		name = "agent-transaction"
	}
	g, err := c.TC.Begin(ctx, name, timeout)
	if err != nil {
		return nil, err
	}
	s := &store.AgentTxSession{XID: g.XID, SessionID: r.SessionId, TransactionName: name, ContextMessageIndex: r.ContextMessageIndex, Metadata: map[string]string{}, CreatedAtUnixMs: g.StartedAtUnixMS, UpdatedAtUnixMs: g.StartedAtUnixMS}
	for k, v := range r.Metadata {
		s.Metadata[k] = v
	}
	if err = c.Store.PutSession(s); err != nil {
		_ = c.TC.Rollback(context.Background(), g.XID)
		return nil, err
	}
	return &pb.BeginTransactionResponse{Xid: g.XID, StartedAtUnixMs: g.StartedAtUnixMS, DeadlineUnixMs: g.DeadlineUnixMS}, nil
}
func (c *Coordinator) RenewTransactionLease(ctx context.Context, r *pb.RenewLeaseRequest) (*pb.RenewLeaseResponse, error) {
	if r == nil || r.Xid == "" || r.ExtendMs <= 0 {
		return nil, errors.New("renew requires xid and positive extension")
	}
	if _, _, err := c.owned(ctx, r.Xid, ""); err != nil {
		return nil, err
	}
	deadline, err := c.TC.Renew(ctx, r.Xid, time.Duration(r.ExtendMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return &pb.RenewLeaseResponse{Renewed: true, NewDeadlineUnixMs: deadline}, nil
}
func closedForForward(g *tc.GlobalSession) bool {
	return g.Decision != "" || g.Status != tc.StatusBegin || g.DeadlineUnixMS <= time.Now().UnixMilli()
}
func denied(decision pb.PreExecuteDecision, reason string) *pb.ToolPreExecuteResponse {
	return &pb.ToolPreExecuteResponse{Decision: decision, DenyReason: reason}
}

func canonicalTaints(tags []string) []string {
	set := map[string]bool{}
	for _, tag := range tags {
		if tag != "" {
			set[tag] = true
		}
	}
	var result []string
	for tag := range set {
		result = append(result, tag)
	}
	sort.Strings(result)
	return result
}
func sameTaints(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
func (c *Coordinator) InterceptToolPreExecute(ctx context.Context, r *pb.ToolPreExecuteRequest) (*pb.ToolPreExecuteResponse, error) {
	if r == nil || r.Xid == "" || r.SessionId == "" || r.IdempotencyKey == "" || r.ToolName == "" || r.StepIndex < 0 {
		return nil, errors.New("tool requires xid, session, key, name, and nonnegative step")
	}
	if !taxonomy.SideEffectLevel(r.Level).Valid() {
		return nil, errors.New("invalid tool side-effect level")
	}
	unlock := c.operationLock(r.Xid)
	defer unlock()
	session, g, err := c.owned(ctx, r.Xid, r.SessionId)
	if err != nil {
		return nil, err
	}
	if closedForForward(g) {
		if g.Status == tc.StatusCommitted {
			if _, err := c.Store.GetBranch(r.Xid, r.IdempotencyKey); err == nil {
				cached, err := c.Store.PrepareBranchExecution(r)
				if err != nil {
					return nil, err
				}
				return &pb.ToolPreExecuteResponse{Decision: cached.Decision, BranchId: cached.Record.BranchID, MockOrCachedResultJson: cached.CachedResultJSON}, nil
			}
		}
		return denied(pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED, "transaction no longer accepts forward execution"), nil
	}
	if r.Level == pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L1_SQL_AT {
		return nil, errors.New("SQL tools must use ExecuteTransactionalSQL")
	}
	// Idempotent results remain valid even if later reads added taints. A new
	// physical execution still passes the independent policy before reservation.
	if _, getErr := c.Store.GetBranch(r.Xid, r.IdempotencyKey); errors.Is(getErr, store.ErrNotFound) {
		blocked, checkErr := c.checkRepeatedAction(ctx, r.SessionId, r.Xid, r.IdempotencyKey, r.ToolName, r.ForwardArgsJson)
		if checkErr != nil || blocked != nil {
			return blocked, checkErr
		}
		if r.Level != pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC {
			if err = rm.RejectSymbolicReferences(r.ForwardArgsJson); err != nil {
				if recordErr := c.LoopBreaker.RecordFailure(r.SessionId, r.Xid, r.ToolName, r.ForwardArgsJson, err.Error()); recordErr != nil {
					return nil, recordErr
				}
				_, rollbackErr := c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: err.Error(), FailedToolName: r.ToolName})
				return denied(pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY, err.Error()), rollbackErr
			}
		}
		if err = c.Policy.CheckTool(ctx, r, session.Taints, false); err != nil {
			if recordErr := c.LoopBreaker.RecordFailure(r.SessionId, r.Xid, r.ToolName, r.ForwardArgsJson, err.Error()); recordErr != nil {
				return nil, recordErr
			}
			_, rollbackErr := c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: err.Error(), FailedToolName: r.ToolName})
			reason := err.Error()
			if rollbackErr != nil {
				reason += "; rollback pending: " + rollbackErr.Error()
			}
			return denied(pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY, reason), nil
		}
	} else if getErr != nil {
		return nil, getErr
	}
	checked, err := c.Store.PrepareBranchExecution(r)
	if err != nil {
		return nil, err
	}
	rec := checked.Record
	if checked.Decision == pb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT || checked.Decision == pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED {
		return &pb.ToolPreExecuteResponse{Decision: checked.Decision, BranchId: rec.BranchID, SnapshotHash: rec.SnapshotHash, MockOrCachedResultJson: checked.CachedResultJSON, DenyReason: checked.DenyReason}, nil
	}
	lockKey := r.LockKey
	if rec.Level == taxonomy.L2SandboxCoW {
		if r.WorkspaceDir == "" {
			c.failPreparation(rec, errors.New("sandbox workspace directory is required"))
			return nil, errors.New("sandbox workspace directory is required")
		}
		workspace, e := filepath.Abs(r.WorkspaceDir)
		if e != nil {
			return nil, e
		}
		workspace, e = filepath.EvalSymlinks(workspace)
		if e != nil {
			c.failPreparation(rec, e)
			return nil, e
		}
		if lockKey == "" {
			lockKey = "agent_lock:workspace:" + workspace
		}
	}
	app, err := (taxonomy.ApplicationData{XID: rec.XID, SessionID: rec.SessionID, IdempotencyKey: rec.IdempotencyKey, Level: rec.Level, StepIndex: rec.StepIndex, ToolName: rec.ToolName, StateKey: store.BranchKey(rec.XID, rec.IdempotencyKey)}).Marshal()
	if err != nil {
		return nil, err
	}
	if _, err = c.TC.Register(ctx, &tc.BranchSession{XID: rec.XID, BranchID: rec.BranchID, BranchType: branch.BranchTypeSAGA, ResourceID: "seata-agent", ApplicationData: app, LockKey: lockKey}); err != nil {
		c.failPreparation(rec, err)
		if errors.Is(err, tc.ErrLockConflict) {
			_, _ = c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: err.Error(), FailedToolName: r.ToolName})
			return denied(pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_LOCK_CONFLICT, err.Error()), nil
		}
		return nil, err
	}
	if err = c.Router.Prepare(ctx, rec); err != nil {
		if recordErr := c.LoopBreaker.RecordFailure(r.SessionId, r.Xid, r.ToolName, r.ForwardArgsJson, err.Error()); recordErr != nil {
			return nil, recordErr
		}
		c.failPreparation(rec, err)
		_, _ = c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: err.Error(), FailedToolName: r.ToolName})
		return nil, err
	}
	if err = c.Policy.PrepareCausalBranch(ctx, rec); err != nil {
		c.failPreparation(rec, err)
		_, _ = c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: err.Error(), FailedToolName: r.ToolName})
		return nil, err
	}
	g, err = c.TC.Get(ctx, r.Xid)
	if err != nil {
		return nil, err
	}
	if closedForForward(g) {
		c.failPreparation(rec, tc.ErrInvalidState)
		return denied(pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_SUSPENDED, "transaction expired during preparation"), nil
	}
	if rec.Level != taxonomy.L3DeferredTCC {
		if err = c.Store.UpdateBranch(rec.XID, rec.IdempotencyKey, func(v *store.BranchControlRecord) error {
			if v.Status != taxonomy.StatusTrying {
				return tc.ErrInvalidState
			}
			v.ForwardAllowed = true
			return nil
		}); err != nil {
			return nil, err
		}
	}
	latest, err := c.Store.GetBranch(rec.XID, rec.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	return &pb.ToolPreExecuteResponse{Decision: checked.Decision, BranchId: rec.BranchID, SnapshotHash: latest.SnapshotHash, MockOrCachedResultJson: checked.CachedResultJSON}, nil
}

func (c *Coordinator) checkRepeatedAction(ctx context.Context, sessionID, xid, key, tool, args string) (*pb.ToolPreExecuteResponse, error) {
	result, err := c.LoopBreaker.Check(sessionID, xid, key, tool, args)
	if err != nil || !result.Blocked {
		return nil, err
	}
	if result.Aborted {
		if err = c.Store.UpdateSession(xid, func(s *store.AgentTxSession) error {
			s.AbortCode = "ABORTED_BY_LOOP_BREAKER"
			return nil
		}); err != nil {
			return nil, err
		}
	}
	_, rollbackErr := c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: xid, AbortReason: result.Reason, FailedToolName: tool})
	if rollbackErr != nil {
		return nil, rollbackErr
	}
	return denied(pb.PreExecuteDecision_PRE_EXECUTE_DECISION_DENIED_POLICY, result.Reason), nil
}
func (c *Coordinator) failPreparation(r *store.BranchControlRecord, cause error) {
	_ = c.Store.UpdateBranch(r.XID, r.IdempotencyKey, func(v *store.BranchControlRecord) error {
		if v.Status == taxonomy.StatusTrying && !v.ForwardAllowed {
			v.Status = taxonomy.StatusTryFailed
		}
		v.ErrorMessage = cause.Error()
		return nil
	})
}
func (c *Coordinator) ReportToolPostExecute(ctx context.Context, r *pb.ToolPostExecuteRequest) (*pb.ToolPostExecuteResponse, error) {
	if r == nil || r.Xid == "" || r.IdempotencyKey == "" || r.BranchId <= 0 {
		return nil, errors.New("post execution requires xid, branch ID and key")
	}
	unlock := c.operationLock(r.Xid)
	defer unlock()
	_, g, err := c.owned(ctx, r.Xid, "")
	if err != nil {
		return nil, err
	}
	rec, err := c.Store.GetBranch(r.Xid, r.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if rec.BranchID != r.BranchId || !rec.ForwardAllowed || rec.Level == taxonomy.L3DeferredTCC {
		return nil, errors.New("post execution does not match an authorized forward branch")
	}
	result := r.ForwardResultJson
	if result == "" {
		result = "{}"
	}
	if !json.Valid([]byte(result)) {
		return nil, errors.New("forward result is not valid JSON")
	}
	if rec.Status == taxonomy.StatusTried || rec.Status == taxonomy.StatusCommitted {
		if rec.ForwardResultJSON != result || !r.ExecutionSucceeded || !sameTaints(rec.OutputTaintTags, canonicalTaints(r.OutputTaintTags)) {
			return nil, store.ErrIdempotencyConflict
		}
		return &pb.ToolPostExecuteResponse{Recorded: true, ExtractedResourceId: rec.ExtractedResourceID, TriggerImmediateRollback: g.Decision == "rollback"}, nil
	}
	if rec.Status != taxonomy.StatusTrying {
		return nil, store.ErrInvalidTransition
	}
	if rec.ForwardReported && (rec.ForwardResultJSON != result || rec.ForwardSucceeded != r.ExecutionSucceeded || rec.ForwardReportError != r.ErrorMessage || !sameTaints(rec.OutputTaintTags, canonicalTaints(r.OutputTaintTags))) {
		return nil, store.ErrIdempotencyConflict
	}
	rec.ForwardResultJSON = result
	rec.ErrorMessage = r.ErrorMessage
	var extractErr error
	if rec.Level == taxonomy.L2SandboxCoW {
		extractErr = c.Router.Sandbox.Finalize(ctx, rec)
	}
	if extractErr == nil && r.ExecutionSucceeded && rec.Request != nil && rec.Request.ResourceIdExtractorCel != "" {
		rec.ExtractedResourceID, extractErr = c.Router.Saga.ExtractResourceID(rec)
	}
	success := r.ExecutionSucceeded && extractErr == nil
	if !success && g.Decision != "commit" {
		reason := r.ErrorMessage
		if extractErr != nil {
			reason = extractErr.Error()
		}
		if reason == "" {
			reason = "tool execution failed"
		}
		if err = c.LoopBreaker.RecordFailure(rec.SessionID, rec.XID, rec.ToolName, rec.ForwardArgsJSON, reason); err != nil {
			return nil, err
		}
	}
	if err = c.Store.UpdateBranch(rec.XID, rec.IdempotencyKey, func(v *store.BranchControlRecord) error {
		if v.Status != taxonomy.StatusTrying {
			return store.ErrInvalidTransition
		}
		v.ForwardResultJSON = result
		v.ForwardReported = true
		v.ForwardSucceeded = r.ExecutionSucceeded
		v.ForwardReportError = r.ErrorMessage
		v.OutputTaintTags = canonicalTaints(r.OutputTaintTags)
		v.ExtractedResourceID = rec.ExtractedResourceID
		v.ErrorMessage = r.ErrorMessage
		if extractErr != nil {
			v.ErrorMessage = extractErr.Error()
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if success && g.Decision == "" {
		tags := append([]string(nil), r.OutputTaintTags...)
		if rec.Request != nil {
			tags = append(tags, rec.Request.TaintTags...)
		}
		if err = c.Policy.RecordCausalResult(ctx, rec, result, tags); err != nil {
			return nil, err
		}
		if rec.Level == taxonomy.L0ReadOnly {
			err = c.Policy.RecordReadResult(ctx, rec.XID, rec.BranchID, result, tags)
		} else {
			err = c.Store.AddSessionTaints(rec.XID, tags)
		}
		if err != nil {
			latest, e := c.TC.Get(ctx, r.Xid)
			if e != nil || latest.Decision != "rollback" {
				return nil, err
			}
		}
	}
	if err = c.Store.UpdateBranch(rec.XID, rec.IdempotencyKey, func(v *store.BranchControlRecord) error {
		if v.Status == taxonomy.StatusRollbacking || v.Status == taxonomy.StatusRollbacked {
			return nil
		}
		if v.Status != taxonomy.StatusTrying {
			return store.ErrInvalidTransition
		}
		if success {
			v.Status = taxonomy.StatusTried
		} else {
			v.Status = taxonomy.StatusTryFailed
		}
		return nil
	}); err != nil {
		return nil, err
	}
	g, err = c.TC.Get(ctx, r.Xid)
	if err != nil {
		return nil, err
	}

	response := &pb.ToolPostExecuteResponse{Recorded: true, ExtractedResourceId: rec.ExtractedResourceID}
	if !success || g.Decision == "rollback" {
		reason := r.ErrorMessage
		if extractErr != nil {
			reason = extractErr.Error()
		}
		if reason == "" {
			reason = "tool execution failed"
		}
		response.TriggerImmediateRollback = true
		response.PolicyViolationReason = reason
		_, _ = c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: reason, FailedToolName: rec.ToolName})
	}
	return response, nil
}
func (c *Coordinator) ExecuteTransactionalSQL(ctx context.Context, r *pb.TransactionalSQLRequest) (*pb.TransactionalSQLResponse, error) {
	if r == nil || r.Xid == "" || r.SessionId == "" || r.StepIndex < 0 {
		return nil, errors.New("SQL requires xid, session, and nonnegative step")
	}
	if c.Router.SQL == nil {
		return nil, errors.New("SQL executor is not configured")
	}
	unlock := c.operationLock(r.Xid)
	defer unlock()
	_, g, err := c.owned(ctx, r.Xid, r.SessionId)
	if err != nil {
		return nil, err
	}
	if closedForForward(g) {
		return nil, tc.ErrInvalidState
	}
	semanticArgs, err := json.Marshal(map[string]any{"dsn_name": r.DsnName, "sql_statement": r.SqlStatement, "bind_args_json": r.BindArgsJson, "is_query": r.IsQuery})
	if err != nil {
		return nil, err
	}
	requestKey := sqlproxy.RequestKey(r)
	if _, getErr := c.Store.GetBranch(r.Xid, requestKey); errors.Is(getErr, store.ErrNotFound) {
		blocked, checkErr := c.checkRepeatedAction(ctx, r.SessionId, r.Xid, requestKey, sqlproxy.ToolName, string(semanticArgs))
		if checkErr != nil {
			return nil, checkErr
		}
		if blocked != nil {
			return nil, fmt.Errorf("%w: %s", policy.ErrPolicyViolation, blocked.DenyReason)
		}
	} else if getErr != nil {
		return nil, getErr
	}
	if err := c.Router.SQL.ValidateRequest(ctx, r); err != nil {
		if recordErr := c.LoopBreaker.RecordFailure(r.SessionId, r.Xid, sqlproxy.ToolName, string(semanticArgs), err.Error()); recordErr != nil {
			return nil, recordErr
		}
		_, _ = c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: err.Error(), FailedToolName: sqlproxy.ToolName})
		return nil, err
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	checked, err := c.Store.PrepareBranchExecution(&pb.ToolPreExecuteRequest{Xid: r.Xid, SessionId: r.SessionId, StepIndex: r.StepIndex, ToolName: sqlproxy.ToolName, Level: pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L1_SQL_AT, IdempotencyKey: sqlproxy.RequestKey(r), ForwardArgsJson: string(encoded)})
	if errors.Is(err, store.ErrExecutionInProgress) {
		return c.Router.SQL.Execute(ctx, r)
	}
	if err != nil {
		return nil, err
	}
	if checked.Decision == pb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT {
		var response pb.TransactionalSQLResponse
		if err = json.Unmarshal([]byte(checked.CachedResultJSON), &response); err != nil {
			return nil, err
		}
		return &response, nil
	}
	if checked.Decision != pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED {
		return nil, tc.ErrInvalidState
	}
	rec := checked.Record
	if err = c.Store.UpdateBranch(rec.XID, rec.IdempotencyKey, func(v *store.BranchControlRecord) error { v.ForwardAllowed = true; return nil }); err != nil {
		return nil, err
	}
	rec.ForwardAllowed = true
	response, err := c.Router.SQL.ExecutePrepared(ctx, r, rec)
	if err != nil {
		if latest, getErr := c.Store.GetBranch(r.Xid, requestKey); getErr == nil && latest.Status == taxonomy.StatusTryFailed && !errors.Is(err, tc.ErrLockConflict) {
			if recordErr := c.LoopBreaker.RecordFailure(r.SessionId, r.Xid, sqlproxy.ToolName, string(semanticArgs), err.Error()); recordErr != nil {
				return nil, recordErr
			}
		}
		_, _ = c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: err.Error(), FailedToolName: sqlproxy.ToolName})
	}
	return response, err
}
func (c *Coordinator) RegisterSecurityClaim(ctx context.Context, r *pb.RegisterClaimRequest) (*pb.RegisterClaimResponse, error) {
	if r == nil {
		return nil, errors.New("claim is required")
	}
	unlock := c.operationLock(r.Xid)
	defer unlock()
	if _, _, err := c.owned(ctx, r.Xid, r.SessionId); err != nil {
		return nil, err
	}
	return c.Policy.RegisterClaim(ctx, r)
}
func (c *Coordinator) CommitTransaction(ctx context.Context, r *pb.CommitTransactionRequest) (*pb.CommitTransactionResponse, error) {
	if r == nil || r.Xid == "" {
		return nil, errors.New("commit requires xid")
	}
	unlock := c.operationLock(r.Xid)
	defer unlock()
	return c.commitLocked(ctx, r)
}
func (c *Coordinator) commitLocked(ctx context.Context, r *pb.CommitTransactionRequest) (*pb.CommitTransactionResponse, error) {
	_, g, err := c.owned(ctx, r.Xid, "")
	if err != nil {
		return nil, err
	}
	if g.Status == tc.StatusCommitted {
		return &pb.CommitTransactionResponse{Committed: true}, nil
	}
	if g.Decision == "rollback" {
		rolled, err := c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid})
		if err != nil {
			return nil, err
		}
		return &pb.CommitTransactionResponse{AutoRolledBack: rolled.RolledBack, RewindMemory: rolled.RewindMemory}, nil
	}
	if g.Decision == "" {
		bs, err := c.TC.Branches(ctx, r.Xid)
		if err != nil {
			return nil, err
		}
		if err = c.Router.ValidateCommit(ctx, bs); errors.Is(err, tc.ErrAwaitingApproval) {
			// The TC persists AwaitingApproval before returning. No commit decision or
			// external effect is made while any approval remains outstanding.
			if err = c.TC.Commit(ctx, r.Xid); err != nil && !errors.Is(err, tc.ErrAwaitingApproval) {
				return nil, err
			}
			return c.approvalResponse(r.Xid)
		} else if err != nil {
			if errors.Is(err, rm.ErrInvalidSymbolicReference) || errors.Is(err, policy.ErrApprovalIntegrity) {
				rolled, rollbackErr := c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: err.Error(), FailedToolName: "symbolic_validation"})
				if rollbackErr != nil {
					return nil, rollbackErr
				}
				return &pb.CommitTransactionResponse{AutoRolledBack: rolled.RolledBack, RewindMemory: rolled.RewindMemory}, nil
			}
			return &pb.CommitTransactionResponse{}, err
		}
		validationErr := c.validateCommit(ctx, r.Xid)
		if validationErr != nil {
			rolled, err := c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: validationErr.Error(), FailedToolName: "commit_validation"})
			if err != nil {
				return nil, err
			}
			return &pb.CommitTransactionResponse{AutoRolledBack: rolled.RolledBack, RewindMemory: rolled.RewindMemory}, nil
		}
	}
	err = c.TC.Commit(ctx, r.Xid)
	if errors.Is(err, tc.ErrAwaitingApproval) {
		return c.approvalResponse(r.Xid)
	}
	if err != nil {
		// A durable commit decision may already have caused physical effects.
		// Preserve it for recovery; clients must not interpret pending as rollback.
		latest, getErr := c.TC.Get(ctx, r.Xid)
		if getErr == nil && latest.Decision == "commit" {
			return &pb.CommitTransactionResponse{}, nil
		}
		return nil, err
	}
	return &pb.CommitTransactionResponse{Committed: true}, nil
}

// validateCommit is also installed in the TC so native wire clients cannot
// bypass the independent policy by choosing a different commit transport.
func (c *Coordinator) validateCommit(ctx context.Context, xid string) error {
	session, err := c.Store.GetSession(xid)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} // Ordinary native Seata transaction.
	if err != nil {
		return err
	}
	if err = c.Policy.ValidateCommit(ctx, session.SessionID); err != nil {
		return err
	}
	records, err := c.Store.ListBranches(xid)
	if err != nil {
		return err
	}
	for _, record := range records {
		if record.Level != taxonomy.L3DeferredTCC || record.Status == taxonomy.StatusCommitted {
			continue
		}
		if record.Request == nil {
			return errors.New("staged branch request is missing")
		}
		stage, e := c.Store.GetStaged(xid, record.BranchID)
		if e != nil {
			return e
		}
		payload, e := c.Store.DecryptPayload(stage.Ciphertext, stage.Nonce)
		if e != nil {
			return e
		}
		request := proto.Clone(record.Request).(*pb.ToolPreExecuteRequest)
		request.ForwardArgsJson = string(payload)
		if e = c.Policy.CheckTool(ctx, request, session.Taints, stage.Approved); e != nil {
			return e
		}
		if stage.Approved {
			if e = policy.NewApprovalCrypto(c.Store).Verify(ctx, xid, record.BranchID); e != nil {
				return e
			}
		}
	}
	return nil
}

func (c *Coordinator) approvalResponse(xid string) (*pb.CommitTransactionResponse, error) {
	records, err := c.Store.ListBranches(xid)
	if err != nil {
		return nil, err
	}
	out := &pb.CommitTransactionResponse{AwaitingHumanApproval: true}
	for _, r := range records {
		if r.Level == taxonomy.L3DeferredTCC {
			stage, e := c.Store.GetStaged(xid, r.BranchID)
			if e != nil {
				return nil, e
			}
			if stage.RequireHumanApproval && !stage.Approved && !stage.Rejected {
				out.PendingApprovalBranchIds = append(out.PendingApprovalBranchIds, r.BranchID)
			}
		}
	}
	return out, nil
}
func (c *Coordinator) RollbackTransaction(ctx context.Context, r *pb.RollbackTransactionRequest) (*pb.RollbackTransactionResponse, error) {
	if r == nil || r.Xid == "" {
		return nil, errors.New("rollback requires xid")
	}
	unlock := c.operationLock(r.Xid)
	defer unlock()
	return c.rollbackLocked(ctx, r)
}
func (c *Coordinator) rollbackLocked(ctx context.Context, r *pb.RollbackTransactionRequest) (*pb.RollbackTransactionResponse, error) {
	_, g, err := c.owned(ctx, r.Xid, "")
	if err != nil {
		return nil, err
	}
	if g.Decision == "commit" {
		return nil, fmt.Errorf("%w: committed decision cannot be rolled back", tc.ErrInvalidState)
	}
	if err = c.Store.UpdateSession(r.Xid, func(s *store.AgentTxSession) error {
		if s.AbortReason == "" {
			s.AbortReason = r.AbortReason
			s.FailedToolName = r.FailedToolName
		}
		return nil
	}); err != nil {
		return nil, err
	}
	invalidated, err := c.Policy.Invalidate(r.Xid)
	if err != nil {
		return nil, err
	}
	if err = c.Policy.InvalidateCausalGraph(r.Xid); err != nil {
		return nil, err
	}
	if err = c.TC.Rollback(ctx, r.Xid); err != nil {
		return &pb.RollbackTransactionResponse{RolledBack: false}, nil
	}
	// Unregistered prepares never received forward permission. Close their local
	// reservations after all registered side effects have completed rollback.
	records, err := c.Store.ListBranches(r.Xid)
	if err != nil {
		return nil, err
	}
	registered := map[int64]bool{}
	bs, err := c.TC.Branches(ctx, r.Xid)
	if err != nil {
		return nil, err
	}
	for _, b := range bs {
		registered[b.BranchID] = true
	}
	for _, record := range records {
		if registered[record.BranchID] || record.Status == taxonomy.StatusRollbacked || record.Status == taxonomy.StatusSuspendedTombstone {
			continue
		}
		if record.ForwardAllowed || record.Status == taxonomy.StatusTried || (record.Level == taxonomy.L1SQLAT && record.Status != taxonomy.StatusTryFailed) {
			return &pb.RollbackTransactionResponse{RolledBack: false}, nil
		}
		if record.Status == taxonomy.StatusTrying {
			c.failPreparation(record, errors.New("transaction aborted before forward permission"))
		}
		run, current, e := c.Store.TryBeginBranchRollback(r.Xid, record.IdempotencyKey)
		if e != nil {
			return nil, e
		}
		if !run {
			continue
		}
		if current.Level == taxonomy.L3DeferredTCC {
			if e = c.Router.Deferred.Cancel(ctx, current); e != nil {
				return nil, e
			}
		}
		if e = c.Store.UpdateBranch(r.Xid, record.IdempotencyKey, func(v *store.BranchControlRecord) error {
			v.Status = taxonomy.StatusRollbacked
			v.ReversionSummary = "Discarded preparation before forward execution was authorized."
			return nil
		}); e != nil {
			return nil, e
		}
	}
	session, err := c.Store.GetSession(r.Xid)
	if err != nil {
		return nil, err
	}
	records, err = c.Store.ListBranches(r.Xid)
	if err != nil {
		return nil, err
	}
	memory, err := rewind.Synthesize(session, records, invalidated)
	if err != nil {
		return nil, err
	}
	return &pb.RollbackTransactionResponse{RolledBack: true, RewindMemory: memory}, nil
}
func externalStatus(status string) string {
	switch status {
	case tc.StatusBegin:
		return "ACTIVE"
	case tc.StatusAwaitingApproval:
		return "AWAITING_APPROVAL"
	case tc.StatusCommitRetrying:
		return "COMMIT_RETRYING"
	case tc.StatusRollbackRetrying:
		return "ROLLBACK_RETRYING"
	default:
		return strings.ToUpper(status)
	}
}
func (c *Coordinator) ListTransactions(ctx context.Context, r *pb.ListTransactionsRequest) (*pb.ListTransactionsResponse, error) {
	if err := c.active(ctx); err != nil {
		return nil, err
	}
	gs, err := c.TC.List(ctx)
	if err != nil {
		return nil, err
	}
	out := &pb.ListTransactionsResponse{}
	for _, g := range gs {
		status := externalStatus(g.Status)
		session, err := c.Store.GetSession(g.XID)
		sessionID := ""
		if err == nil {
			sessionID = session.SessionID
			if g.Status == tc.StatusRollbacked && session.AbortCode != "" {
				status = session.AbortCode
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if r != nil && r.StatusFilter != "" && !strings.EqualFold(r.StatusFilter, status) && !strings.EqualFold(r.StatusFilter, g.Status) {
			continue
		}
		out.Transactions = append(out.Transactions, &pb.TransactionSummary{Xid: g.XID, SessionId: sessionID, TxName: g.Name, Status: status, StartedAtMs: g.StartedAtUnixMS, BranchCount: int32(len(g.BranchIDs))})
	}
	return out, nil
}
func (c *Coordinator) ResolveStagedApproval(ctx context.Context, r *pb.ResolveApprovalRequest) (*pb.ResolveApprovalResponse, error) {
	if r == nil || r.Xid == "" || r.BranchId <= 0 || r.Approver == "" {
		return nil, errors.New("approval requires xid, branch and approver")
	}
	unlock := c.operationLock(r.Xid)
	defer unlock()
	if _, _, err := c.owned(ctx, r.Xid, ""); err != nil {
		return nil, err
	}
	if err := c.Router.Deferred.ResolveApproval(ctx, r.Xid, r.BranchId, r.Approved, r.Approver, r.Comment); err != nil {
		return nil, err
	}
	if r.Approved {
		if _, err := c.commitLocked(ctx, &pb.CommitTransactionRequest{Xid: r.Xid}); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.rollbackLocked(ctx, &pb.RollbackTransactionRequest{Xid: r.Xid, AbortReason: "Human approval rejected by " + r.Approver + ": " + r.Comment, FailedToolName: "human_approval"}); err != nil {
			return nil, err
		}
	}
	g, err := c.TC.Get(ctx, r.Xid)
	if err != nil {
		return nil, err
	}
	return &pb.ResolveApprovalResponse{Resolved: true, CurrentTxStatus: externalStatus(g.Status)}, nil
}
func (c *Coordinator) ReplayDeadLetterBranch(ctx context.Context, r *pb.ReplayDLQRequest) (*pb.ReplayDLQResponse, error) {
	if r == nil || r.Xid == "" || r.BranchId <= 0 {
		return nil, errors.New("replay requires xid and branch")
	}
	unlock := c.operationLock(r.Xid)
	defer unlock()
	if _, _, err := c.owned(ctx, r.Xid, ""); err != nil {
		return nil, err
	}
	control, lookupErr := c.Store.GetBranchByID(r.Xid, r.BranchId)
	if lookupErr != nil {
		return nil, lookupErr
	}
	if r.OverrideCompensateArgsJson != "" && control.Level != taxonomy.L2SagaAPI {
		return nil, errors.New("argument overrides apply only to Saga compensation")
	}
	var override map[string]json.RawMessage
	if r.OverrideCompensateArgsJson != "" {
		if err := json.Unmarshal([]byte(r.OverrideCompensateArgsJson), &override); err != nil {
			return nil, err
		}
		if override == nil {
			return nil, errors.New("compensation arguments must be a JSON object")
		}
	}
	if control.Level == taxonomy.L2SagaAPI {
		if err := c.Store.Update(func(tx *bolt.Tx) error {
			var global tc.GlobalSession
			if err := store.GetJSONTx(tx, store.BucketGlobalSessions, r.Xid, &global); err != nil {
				return err
			}
			if global.Status != tc.StatusDLQ || global.Decision != "rollback" {
				return tc.ErrInvalidState
			}
			key := store.BranchKey(r.Xid, control.IdempotencyKey)
			var current store.BranchControlRecord
			if err := store.GetJSONTx(tx, store.BucketBranchControl, key, &current); err != nil {
				return err
			}
			if current.Status != taxonomy.StatusDLQExhausted {
				return tc.ErrInvalidState
			}
			current.ReplayGeneration++
			if override != nil {
				encoded, err := json.Marshal(override)
				if err != nil {
					return err
				}
				current.CompensateArgsOverrideJSON = string(encoded)
			}
			bucket, err := tx.CreateBucketIfNotExists([]byte("agent_replay_audit"))
			if err != nil {
				return err
			}
			digest := sha256.Sum256([]byte(current.CompensateArgsOverrideJSON))
			audit, err := json.Marshal(map[string]any{"xid": r.Xid, "branch_id": r.BranchId, "generation": current.ReplayGeneration, "override_sha256": fmt.Sprintf("%x", digest), "at_unix_ms": time.Now().UnixMilli()})
			if err != nil {
				return err
			}
			if err := bucket.Put([]byte(fmt.Sprintf("%s:%d:%d", r.Xid, r.BranchId, current.ReplayGeneration)), audit); err != nil {
				return err
			}
			return store.PutJSONTx(tx, store.BucketBranchControl, key, &current)
		}); err != nil {
			return nil, err
		}
	}
	err := c.TC.Replay(ctx, r.Xid, r.BranchId)
	if err != nil {
		return &pb.ReplayDLQResponse{ErrorMessage: err.Error()}, nil
	}
	return &pb.ReplayDLQResponse{ReplayedSuccessfully: true}, nil
}
