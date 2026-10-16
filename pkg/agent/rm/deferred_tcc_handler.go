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
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

var (
	ErrAwaitingApproval        = tc.ErrAwaitingApproval
	ErrApprovalRejected        = errors.New("staged action was rejected by its human approver")
	ErrApprovalAlreadyResolved = errors.New("staged approval has already been consumed or resolved")
)

const BucketApprovalAudit = "agent_approval_audit"

// ApprovalAuditRecord survives staged payload cleanup. PayloadSHA256 binds the
// receipt to the encrypted bytes and nonce without disclosing tool arguments.
type ApprovalAuditRecord struct {
	XID              string `json:"xid"`
	BranchID         int64  `json:"branch_id"`
	SessionID        string `json:"session_id"`
	ToolName         string `json:"tool_name"`
	Approved         bool   `json:"approved"`
	Approver         string `json:"approver"`
	Comment          string `json:"comment,omitempty"`
	ResolvedAtUnixMS int64  `json:"resolved_at_unix_ms"`
	PayloadSHA256    string `json:"encrypted_payload_sha256"`
	StateDigest      string `json:"state_digest,omitempty"`
	ApprovalMAC      string `json:"approval_mac,omitempty"`
}

type DeferredTccHandler struct {
	store      *store.Store
	dispatcher *CallbackDispatcher
	policy     *policy.Engine
}

func NewDeferredTccHandler(s *store.Store, d *CallbackDispatcher) *DeferredTccHandler {
	return &DeferredTccHandler{store: s, dispatcher: d}
}

// SetPolicyEngine connects the coordinator's policy and causal graph before
// the resource manager is published to callback/recovery workers.
func (h *DeferredTccHandler) SetPolicyEngine(engine *policy.Engine) { h.policy = engine }

func (h *DeferredTccHandler) GetApprovalAudit(xid string, branchID int64) (*ApprovalAuditRecord, error) {
	var receipt ApprovalAuditRecord
	if err := h.store.GetJSON(BucketApprovalAudit, store.BranchIDKey(xid, branchID), &receipt); err != nil {
		return nil, err
	}
	return &receipt, nil
}

// Confirm is the sole path that physically invokes an irreversible tool.
// The router records the global commit decision and branch Committing state
// before entering this method. Durable acknowledgements make reentry harmless.
func (h *DeferredTccHandler) Confirm(ctx context.Context, r *store.BranchControlRecord) error {
	if h.store == nil || h.dispatcher == nil || r == nil || r.Level != taxonomy.L3DeferredTCC {
		return errors.New("valid deferred branch, store and dispatcher are required")
	}
	current, err := h.store.GetBranch(r.XID, r.IdempotencyKey)
	if err != nil {
		return err
	}
	if current.BranchID != r.BranchID || current.SessionID != r.SessionID || current.ToolName != r.ToolName {
		return errors.New("deferred branch identity does not match durable record")
	}
	if current.Status == taxonomy.StatusCommitted {
		return nil
	}
	if current.Status == taxonomy.StatusRollbacking || current.Status == taxonomy.StatusRollbacked || current.Status == taxonomy.StatusSuspendedTombstone {
		return errors.New("cannot confirm a rolled back deferred branch")
	}
	action, err := h.store.GetStaged(r.XID, r.BranchID)
	if err != nil {
		return err
	}
	if action.Rejected {
		return ErrApprovalRejected
	}
	if current.Request == nil || action.RequireHumanApproval != current.Request.RequireHumanApproval {
		return fmt.Errorf("%w: staged approval requirement changed", policy.ErrApprovalIntegrity)
	}
	if action.RequireHumanApproval && !action.Approved {
		if current.Status == taxonomy.StatusStaged {
			if err := h.store.UpdateBranch(r.XID, r.IdempotencyKey, func(stored *store.BranchControlRecord) error {
				stored.Status = taxonomy.StatusAwaitingApproval
				return nil
			}); err != nil {
				return err
			}
		}
		return ErrAwaitingApproval
	}
	var global tc.GlobalSession
	if err := h.store.GetJSON(store.BucketGlobalSessions, r.XID, &global); err != nil {
		return err
	}
	if global.Decision != "commit" {
		return errors.New("deferred confirm requires a durable global commit decision")
	}
	args, err := h.store.DecryptPayload(action.Ciphertext, action.Nonce)
	if err != nil {
		return err
	}
	if !json.Valid(args) {
		return errors.New("encrypted deferred arguments do not contain valid JSON")
	}
	resolvedArgs, err := NewSymbolicReferenceResolver(h.store).freezeResolvedArgs(r.XID, r.BranchID, string(args))
	if err != nil {
		return err
	}
	command := &agenttxpb.SidecarCallbackCommand{CommandId: CallbackCommandID(r.XID, r.BranchID, "confirm"), Xid: r.XID, BranchId: r.BranchID, SessionId: r.SessionID, CommandType: agenttxpb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_DEFERRED_CONFIRM, TargetFunctionName: r.ToolName, ArgsJson: resolvedArgs}
	var outcome durableCallbackOutcome
	err = h.store.GetJSON(BucketCallbackOutcomes, command.CommandId, &outcome)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	// A known receipt must be recovered even if its physical effect changed
	// the approved workspace. Delivered commands remain fenced against replay.
	alreadyDispatched := err == nil && (outcome.State == "completed" || outcome.State == "failed" || outcome.State == "executing" || outcome.State == "unknown")
	if !alreadyDispatched {
		if action.RequireHumanApproval || action.Approved {
			if err := policy.NewApprovalCrypto(h.store).Verify(ctx, r.XID, r.BranchID); err != nil {
				return err
			}
		}
		if h.policy != nil {
			session, err := h.store.GetSession(r.XID)
			if err != nil {
				return err
			}
			request := proto.Clone(current.Request).(*agenttxpb.ToolPreExecuteRequest)
			request.ForwardArgsJson = resolvedArgs
			if err := h.policy.CheckTool(ctx, request, session.Taints, action.Approved); err != nil {
				return err
			}
		}
	}
	response, err := executeDurableCallback(ctx, h.store, h.dispatcher, command, false)
	if err != nil {
		return err
	}
	if !response.Success {
		return fmt.Errorf("deferred confirm failed; automatic physical replay is disabled: %s", response.ErrorMessage)
	}
	if response.ResultJson != "" {
		if _, err := decodeSymbolicJSON(response.ResultJson); err != nil {
			return fmt.Errorf("deferred callback returned invalid JSON; physical replay is disabled: %w", err)
		}
	}
	if h.policy != nil {
		result := response.ResultJson
		if result == "" {
			result = "{}"
		}
		causalRecord := *current
		causalRecord.Request = proto.Clone(current.Request).(*agenttxpb.ToolPreExecuteRequest)
		causalRecord.Request.ForwardArgsJson = resolvedArgs
		causalRecord.ForwardArgsJSON = resolvedArgs
		if err := h.policy.RecordCausalResult(ctx, &causalRecord, result, current.Request.TaintTags); err != nil {
			return err
		}
	}
	if err := h.store.UpdateBranch(r.XID, r.IdempotencyKey, func(stored *store.BranchControlRecord) error {
		stored.ForwardResultJSON = response.ResultJson
		return nil
	}); err != nil {
		return err
	}
	// Retain ciphertext until the router durably commits this branch. If the
	// daemon crashes here, the acknowledged callback is read from its receipt.
	return nil
}

func (h *DeferredTccHandler) Cancel(ctx context.Context, r *store.BranchControlRecord) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.store == nil || r == nil {
		return errors.New("deferred branch and store are required")
	}
	return h.store.Update(func(tx *bolt.Tx) error {
		var global tc.GlobalSession
		if err := store.GetJSONTx(tx, store.BucketGlobalSessions, r.XID, &global); err == nil {
			if global.Decision == "commit" {
				return errors.New("cannot cancel a deferred action after the durable commit decision")
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		var outcome durableCallbackOutcome
		if err := store.GetJSONTx(tx, BucketCallbackOutcomes, CallbackCommandID(r.XID, r.BranchID, "confirm"), &outcome); err == nil {
			if outcome.State != "ready" {
				return ErrCallbackOutcomeUnknown
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return deleteDeferredPayloadTx(tx, r.XID, r.BranchID)
	})
}

// ResolveApproval consumes a one-shot approval while the global decision is
// still undecided. The approval and decision check share one bbolt transaction.
func (h *DeferredTccHandler) ResolveApproval(ctx context.Context, xid string, branchID int64, approved bool, approver, comment string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.store == nil || xid == "" || branchID <= 0 || approver == "" {
		return errors.New("approval requires xid, branch ID and approver")
	}
	if _, err := h.GetApprovalAudit(xid, branchID); err == nil {
		return ErrApprovalAlreadyResolved
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	staged, err := h.store.GetStaged(xid, branchID)
	if err != nil {
		return err
	}
	if !staged.RequireHumanApproval || staged.Approved || staged.Rejected {
		return ErrApprovalAlreadyResolved
	}
	approvedAt := time.Now().UnixMilli()
	var signature policy.ApprovalSignature
	if approved {
		var err error
		signature, err = policy.NewApprovalCrypto(h.store).Sign(ctx, xid, branchID, approver, approvedAt)
		if err != nil {
			if _, auditErr := h.GetApprovalAudit(xid, branchID); auditErr == nil {
				return ErrApprovalAlreadyResolved
			}
			return err
		}
	}
	return h.store.Update(func(tx *bolt.Tx) error {
		var global tc.GlobalSession
		if err := store.GetJSONTx(tx, store.BucketGlobalSessions, xid, &global); err != nil {
			return err
		}
		if global.Decision != "" || (global.Status != tc.StatusBegin && global.Status != tc.StatusAwaitingApproval) {
			return ErrApprovalAlreadyResolved
		}
		key := store.BranchIDKey(xid, branchID)
		audit, err := tx.CreateBucketIfNotExists([]byte(BucketApprovalAudit))
		if err != nil {
			return err
		}
		if audit.Get([]byte(key)) != nil {
			return ErrApprovalAlreadyResolved
		}
		var staged store.StagedActionRecord
		if err := store.GetJSONTx(tx, store.BucketStagedActions, key, &staged); err != nil {
			return err
		}
		if !staged.RequireHumanApproval || staged.Approved || staged.Rejected {
			return ErrApprovalAlreadyResolved
		}
		staged.Approved = approved
		staged.Rejected = !approved
		staged.Approver = approver
		staged.ApprovalComment = comment
		staged.ApprovedAtUnixMs = approvedAt
		staged.ApprovalStateDigest = signature.StateDigest
		staged.ApprovalMAC = signature.MAC
		fingerprint := sha256.New()
		_, _ = fingerprint.Write(staged.Nonce)
		_, _ = fingerprint.Write(staged.Ciphertext)
		receipt := &ApprovalAuditRecord{XID: xid, BranchID: branchID, SessionID: staged.SessionID, ToolName: staged.ToolName, Approved: approved, Approver: approver, Comment: comment, ResolvedAtUnixMS: staged.ApprovedAtUnixMs, PayloadSHA256: fmt.Sprintf("%x", fingerprint.Sum(nil)), StateDigest: staged.ApprovalStateDigest, ApprovalMAC: staged.ApprovalMAC}
		if err := store.PutJSONTx(tx, BucketApprovalAudit, key, receipt); err != nil {
			return err
		}
		return store.PutJSONTx(tx, store.BucketStagedActions, key, &staged)
	})
}

// CleanupCommitted removes both original and resolved encrypted arguments once
// the branch's committed status is durable. Successful output remains available
// in the branch record for subsequent FIFO consumers.
func (h *DeferredTccHandler) CleanupCommitted(xid string, branchID int64) error {
	return h.store.Update(func(tx *bolt.Tx) error { return deleteDeferredPayloadTx(tx, xid, branchID) })
}

func deleteDeferredPayloadTx(tx *bolt.Tx, xid string, branchID int64) error {
	key := []byte(store.BranchIDKey(xid, branchID))
	for _, name := range []string{store.BucketStagedActions, BucketResolvedDeferredArgs} {
		if bucket := tx.Bucket([]byte(name)); bucket != nil {
			if err := bucket.Delete(key); err != nil {
				return err
			}
		}
	}
	return nil
}
