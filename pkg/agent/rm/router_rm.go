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

// Package rm connects durable agent branches to Seata's resource manager contract.
package rm

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
	baserm "seata.apache.org/seata-go/v2/pkg/rm"
)

// RouterRM uses the existing native RM interface while retaining a delegate for
// every non-agent Saga branch. Construction has no process-global side effects.
type RouterRM struct {
	Store     *store.Store
	Engine    *tc.Engine
	Callbacks *CallbackDispatcher
	Saga      *SagaCompensateHandler
	Sandbox   *SandboxCoWHandler
	Deferred  *DeferredTccHandler
	SQL       *sqlproxy.ATExecutor
	delegate  baserm.ResourceManager
	resources sync.Map
}

var _ baserm.ResourceManager = (*RouterRM)(nil)
var _ tc.BranchHandler = (*RouterRM)(nil)
var _ tc.CommitValidator = (*RouterRM)(nil)

func NewRouterRM(s *store.Store, e *tc.Engine, d *CallbackDispatcher, sql *sqlproxy.ATExecutor, shadow string) (*RouterRM, error) {
	if s == nil || e == nil || d == nil {
		return nil, errors.New("router requires store, coordinator and callback dispatcher")
	}
	if err := d.BindStore(s); err != nil {
		return nil, err
	}
	saga, err := NewSagaCompensateHandler(s, d)
	if err != nil {
		return nil, err
	}
	sandbox := NewSandboxCoWHandler(shadow)
	sandbox.SetStore(s)
	return &RouterRM{Store: s, Engine: e, Callbacks: d, Saga: saga, Sandbox: sandbox, Deferred: NewDeferredTccHandler(s, d), SQL: sql}, nil
}

// InstallNative explicitly installs a wrapper for Saga only. Existing AT, TCC,
// and XA registrations are unaffected; native Saga traffic keeps its delegate.
// Call during single-threaded bootstrap, as with native RM initialization.
func (r *RouterRM) InstallNative() {
	cache := baserm.GetRmCacheInstance()
	existing := optionalNativeManager(branch.BranchTypeSAGA)
	if existing == r {
		return
	}
	r.delegate = existing
	cache.RegisterResourceManager(r)
}

// The native cache panics for an absent registration and has no lookup-with-ok
// API. Keep that compatibility quirk within this bootstrap-only adapter.
func optionalNativeManager(kind branch.BranchType) (manager baserm.ResourceManager) {
	defer func() {
		if recover() != nil {
			manager = nil
		}
	}()
	return baserm.GetRmCacheInstance().GetResourceManager(kind)
}
func (r *RouterRM) Prepare(ctx context.Context, b *store.BranchControlRecord) error {
	switch b.Level {
	case taxonomy.L0ReadOnly, taxonomy.L3DeferredTCC:
		return nil
	case taxonomy.L2SagaAPI:
		return r.Saga.Prepare(ctx, b)
	case taxonomy.L2SandboxCoW:
		return r.Sandbox.Prepare(ctx, b)
	case taxonomy.L1SQLAT:
		return errors.New("L1 SQL must use ExecuteTransactionalSQL")
	default:
		return errors.New("unknown tool side-effect level")
	}
}
func (r *RouterRM) record(b *tc.BranchSession) (*store.BranchControlRecord, error) {
	app, err := taxonomy.ParseApplicationData(b.ApplicationData)
	if err != nil {
		return nil, err
	}
	record, err := r.Store.GetBranch(b.XID, app.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if record.BranchID != b.BranchID {
		return nil, errors.New("branch application data identity mismatch")
	}
	return record, nil
}

// ValidateCommit performs a complete preflight before the TC records an
// irreversible commit decision. In particular, a late approval cannot allow
// earlier L3 branches to escape while the transaction can still be rejected.
func (r *RouterRM) ValidateCommit(ctx context.Context, branches []*tc.BranchSession) error {
	pending := false
	registered := make(map[string]map[int64]bool)
	for _, candidate := range branches {
		if candidate.ExternalRM {
			continue
		}
		if _, err := taxonomy.ParseApplicationData(candidate.ApplicationData); err != nil {
			continue
		}
		if registered[candidate.XID] == nil {
			registered[candidate.XID] = make(map[int64]bool)
		}
		registered[candidate.XID][candidate.BranchID] = true
	}
	for _, b := range branches {
		if err := ctx.Err(); err != nil {
			return err
		}
		if b.ExternalRM {
			continue
		}
		if _, err := taxonomy.ParseApplicationData(b.ApplicationData); err != nil {
			continue
		}
		record, err := r.record(b)
		if err != nil {
			return err
		}
		switch record.Status {
		case taxonomy.StatusTried, taxonomy.StatusStaged, taxonomy.StatusAwaitingApproval, taxonomy.StatusCommitted:
		default:
			return fmt.Errorf("%w: tool %s is %s", tc.ErrPending, record.ToolName, record.Status)
		}
		if record.Level != taxonomy.L3DeferredTCC {
			continue
		}
		if record.Status == taxonomy.StatusCommitted {
			continue
		}
		stage, err := r.Store.GetStaged(record.XID, record.BranchID)
		if err != nil {
			return err
		}
		if record.Request == nil || stage.RequireHumanApproval != record.Request.RequireHumanApproval {
			return fmt.Errorf("%w: staged approval requirement changed", policy.ErrApprovalIntegrity)
		}
		args, err := r.Store.DecryptPayload(stage.Ciphertext, stage.Nonce)
		if err != nil {
			return err
		}
		if _, err := NewSymbolicReferenceResolver(r.Store).process(record.XID, record.BranchID, string(args), true, registered[record.XID]); err != nil {
			return err
		}
		if stage.Rejected {
			return errors.New("staged action was rejected")
		}
		if stage.RequireHumanApproval && !stage.Approved {
			pending = true
			if err := r.Store.UpdateBranch(record.XID, record.IdempotencyKey, func(v *store.BranchControlRecord) error { v.Status = taxonomy.StatusAwaitingApproval; return nil }); err != nil {
				return err
			}
		}
	}
	if pending {
		return tc.ErrAwaitingApproval
	}
	return nil
}
func (r *RouterRM) Commit(ctx context.Context, b *tc.BranchSession) error {
	if _, err := taxonomy.ParseApplicationData(b.ApplicationData); err != nil {
		return r.nativeBranch(ctx, b, true)
	}
	record, err := r.record(b)
	if err != nil {
		return err
	}
	if record.Status == taxonomy.StatusCommitted {
		if record.Level == taxonomy.L3DeferredTCC {
			return r.Deferred.CleanupCommitted(record.XID, record.BranchID)
		}
		if record.Level == taxonomy.L2SandboxCoW {
			return r.Sandbox.CleanupBranchArtifacts(ctx, record)
		}
		return nil
	}
	switch record.Status {
	case taxonomy.StatusTried, taxonomy.StatusStaged, taxonomy.StatusAwaitingApproval, taxonomy.StatusCommitting:
	default:
		return fmt.Errorf("%w: cannot commit %s", tc.ErrPending, record.Status)
	}
	if err = r.Store.UpdateBranch(record.XID, record.IdempotencyKey, func(v *store.BranchControlRecord) error {
		v.Status = taxonomy.StatusCommitting
		v.CommitRetryCount++
		return nil
	}); err != nil {
		return err
	}
	record.Status = taxonomy.StatusCommitting
	switch record.Level {
	case taxonomy.L0ReadOnly, taxonomy.L2SagaAPI, taxonomy.L2SandboxCoW:
	case taxonomy.L1SQLAT:
		if r.SQL == nil {
			return errors.New("SQL executor unavailable")
		}
		err = r.SQL.Commit(ctx, record)
	case taxonomy.L3DeferredTCC:
		err = r.Deferred.Confirm(ctx, record)
	default:
		err = errors.New("unknown branch level")
	}
	if err != nil {
		return err
	}
	if err := r.Store.UpdateBranch(record.XID, record.IdempotencyKey, func(v *store.BranchControlRecord) error { v.Status = taxonomy.StatusCommitted; return nil }); err != nil {
		return err
	}
	if record.Level == taxonomy.L3DeferredTCC {
		return r.Deferred.CleanupCommitted(record.XID, record.BranchID)
	}
	if record.Level == taxonomy.L2SandboxCoW {
		return r.Sandbox.CleanupBranchArtifacts(ctx, record)
	}
	return nil
}
func (r *RouterRM) Rollback(ctx context.Context, b *tc.BranchSession) error {
	app, err := taxonomy.ParseApplicationData(b.ApplicationData)
	if err != nil {
		return r.nativeBranch(ctx, b, false)
	}
	if _, err := r.Store.InvalidateClaims(b.XID); err != nil {
		return err
	}
	current, err := r.Store.GetBranch(b.XID, app.IdempotencyKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	// A forward worker may still be running. Keep its locks and retry after the
	// post-execution report; SQL reconciles its source-database undo independently.
	if current != nil && current.Status == taxonomy.StatusTrying && current.Level != taxonomy.L1SQLAT && current.ForwardResultJSON == "" {
		return tc.ErrPending
	}
	run, record, err := r.Store.TryBeginBranchRollback(b.XID, app.IdempotencyKey)
	if err != nil || !run {
		if err == nil && record != nil && record.Level == taxonomy.L2SandboxCoW && record.Status == taxonomy.StatusRollbacked {
			return r.Sandbox.CleanupBranchArtifacts(ctx, record)
		}
		return err
	}
	if record.BranchID != b.BranchID {
		return errors.New("rollback branch identity mismatch")
	}
	summary := ""
	if current != nil && current.Status == taxonomy.StatusTryFailed && !current.ForwardAllowed && current.Level != taxonomy.L3DeferredTCC {
		err := r.Store.UpdateBranch(record.XID, record.IdempotencyKey, func(v *store.BranchControlRecord) error {
			v.Status = taxonomy.StatusRollbacked
			v.ReversionSummary = "Preparation failed before forward execution was authorized; no external effect to revert."
			return nil
		})
		if err == nil && record.Level == taxonomy.L2SandboxCoW {
			return r.Sandbox.CleanupBranchArtifacts(ctx, record)
		}
		return err
	}
	switch record.Level {
	case taxonomy.L0ReadOnly:
		summary = "Revoked claims dependent on the transaction read set."
	case taxonomy.L1SQLAT:
		if r.SQL == nil {
			return errors.New("SQL executor unavailable")
		}
		err = r.SQL.Rollback(ctx, record)
	case taxonomy.L2SagaAPI:
		err = r.Saga.Compensate(ctx, record)
		summary = "Executed deterministic compensating API call."
	case taxonomy.L2SandboxCoW:
		err = r.Sandbox.Restore(ctx, record)
		summary = FormatWorkspaceRollbackSummary(record)
	case taxonomy.L3DeferredTCC:
		err = r.Deferred.Cancel(ctx, record)
		summary = "Discarded staged action from encrypted buffer (zero external leak)."
	default:
		err = errors.New("unknown branch level")
	}
	if err != nil {
		return err
	}
	err = r.Store.UpdateBranch(record.XID, record.IdempotencyKey, func(v *store.BranchControlRecord) error {
		v.Status = taxonomy.StatusRollbacked
		if v.Level == taxonomy.L1SQLAT {
			summary = sqlproxy.FormatRollbackSummary(v)
		}
		v.ReversionSummary = summary
		return nil
	})
	if err == nil && record.Level == taxonomy.L2SandboxCoW {
		return r.Sandbox.CleanupBranchArtifacts(ctx, record)
	}
	return err
}

func (r *RouterRM) nativeBranch(ctx context.Context, b *tc.BranchSession, commit bool) error {
	manager := optionalNativeManager(b.BranchType)
	if manager == r {
		manager = r.delegate
	}
	if manager == nil {
		return tc.ErrNoHandler
	}
	resource := baserm.BranchResource{Xid: b.XID, BranchId: b.BranchID, BranchType: b.BranchType, ResourceId: b.ResourceID, ApplicationData: []byte(b.ApplicationData)}
	var status branch.BranchStatus
	var err error
	expected := branch.BranchStatus(branch.BranchStatusPhasetwoRollbacked)
	if commit {
		status, err = manager.BranchCommit(ctx, resource)
		expected = branch.BranchStatusPhasetwoCommitted
	} else {
		status, err = manager.BranchRollback(ctx, resource)
	}
	if err != nil {
		return err
	}
	if status != expected {
		return fmt.Errorf("native resource manager returned branch status %s", status)
	}
	return nil
}
func (r *RouterRM) BranchCommit(ctx context.Context, b baserm.BranchResource) (branch.BranchStatus, error) {
	if _, err := taxonomy.ParseApplicationData(string(b.ApplicationData)); err != nil && r.delegate != nil {
		return r.delegate.BranchCommit(ctx, b)
	}
	err := r.Commit(ctx, &tc.BranchSession{XID: b.Xid, BranchID: b.BranchId, BranchType: b.BranchType, ResourceID: b.ResourceId, ApplicationData: string(b.ApplicationData)})
	if err != nil {
		return branch.BranchStatusPhasetwoCommitFailedRetryable, err
	}
	return branch.BranchStatusPhasetwoCommitted, nil
}
func (r *RouterRM) BranchRollback(ctx context.Context, b baserm.BranchResource) (branch.BranchStatus, error) {
	if _, err := taxonomy.ParseApplicationData(string(b.ApplicationData)); err != nil && r.delegate != nil {
		return r.delegate.BranchRollback(ctx, b)
	}
	err := r.Rollback(ctx, &tc.BranchSession{XID: b.Xid, BranchID: b.BranchId, BranchType: b.BranchType, ResourceID: b.ResourceId, ApplicationData: string(b.ApplicationData)})
	if err != nil {
		return branch.BranchStatusPhasetwoRollbackFailedRetryable, err
	}
	return branch.BranchStatusPhasetwoRollbacked, nil
}
func (r *RouterRM) BranchRegister(ctx context.Context, p baserm.BranchRegisterParam) (int64, error) {
	app, err := taxonomy.ParseApplicationData(p.ApplicationData)
	if err != nil {
		if r.delegate != nil {
			return r.delegate.BranchRegister(ctx, p)
		}
		return 0, err
	}
	record, err := r.Store.GetBranch(p.Xid, app.IdempotencyKey)
	if err != nil {
		return 0, err
	}
	return r.Engine.Register(ctx, &tc.BranchSession{XID: p.Xid, BranchID: record.BranchID, BranchType: p.BranchType, ResourceID: p.ResourceId, LockKey: p.LockKeys, ApplicationData: p.ApplicationData})
}
func (r *RouterRM) BranchReport(ctx context.Context, p baserm.BranchReportParam) error {
	if _, err := taxonomy.ParseApplicationData(p.ApplicationData); err != nil && r.delegate != nil {
		return r.delegate.BranchReport(ctx, p)
	}
	return r.Engine.Report(ctx, p.Xid, p.BranchId, p.Status)
}
func (r *RouterRM) LockQuery(ctx context.Context, p baserm.LockQueryParam) (bool, error) {
	if r.delegate != nil {
		return r.delegate.LockQuery(ctx, p)
	}
	return r.Engine.Lockable(ctx, p.Xid, p.ResourceId, p.LockKeys)
}
func (r *RouterRM) RegisterResource(resource baserm.Resource) error {
	if r.delegate != nil {
		return r.delegate.RegisterResource(resource)
	}
	if resource == nil {
		return errors.New("resource is nil")
	}
	r.resources.Store(resource.GetResourceId(), resource)
	return nil
}
func (r *RouterRM) UnregisterResource(resource baserm.Resource) error {
	if r.delegate != nil {
		return r.delegate.UnregisterResource(resource)
	}
	if resource == nil {
		return errors.New("resource is nil")
	}
	r.resources.Delete(resource.GetResourceId())
	return nil
}
func (r *RouterRM) GetCachedResources() *sync.Map {
	if r.delegate != nil {
		return r.delegate.GetCachedResources()
	}
	return &r.resources
}
func (r *RouterRM) GetBranchType() branch.BranchType { return branch.BranchTypeSAGA }
