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

// Package store persists the agent state machine and all recovery metadata.
package store

import (
	"fmt"

	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

const (
	BucketSequences      = "tc_sequences"
	BucketGlobalSessions = "tc_global_sessions"
	BucketBranchSessions = "tc_branch_sessions"
	BucketGlobalLocks    = "tc_global_locks"
	BucketAgentSessions  = "agent_tx_sessions"
	BucketBranchControl  = "agent_branch_control"
	BucketStagedActions  = "agent_staged_actions"
	BucketDLQ            = "agent_dlq_branches"
	BucketClaims         = "continuity_claims"
)

type AgentTxSession struct {
	XID                 string            `json:"xid"`
	SessionID           string            `json:"session_id"`
	TransactionName     string            `json:"transaction_name,omitempty"`
	ContextMessageIndex int32             `json:"context_message_index"`
	BranchKeys          []string          `json:"branch_keys,omitempty"`
	Taints              []string          `json:"taints,omitempty"`
	Metadata            map[string]string `json:"metadata,omitempty"`
	AbortReason         string            `json:"abort_reason,omitempty"`
	FailedToolName      string            `json:"failed_tool_name,omitempty"`
	AbortCode           string            `json:"abort_code,omitempty"`
	CreatedAtUnixMs     int64             `json:"created_at_unix_ms"`
	UpdatedAtUnixMs     int64             `json:"updated_at_unix_ms"`
}

type BranchControlRecord struct {
	XID                        string                           `json:"xid"`
	SessionID                  string                           `json:"session_id"`
	BranchID                   int64                            `json:"branch_id"`
	StepIndex                  int32                            `json:"step_index"`
	ToolName                   string                           `json:"tool_name"`
	Level                      taxonomy.SideEffectLevel         `json:"level"`
	IdempotencyKey             string                           `json:"idempotency_key"`
	RequestFingerprint         string                           `json:"request_fingerprint,omitempty"`
	Status                     taxonomy.BranchPhaseStatus       `json:"status"`
	Request                    *agenttxpb.ToolPreExecuteRequest `json:"request,omitempty"`
	ForwardAllowed             bool                             `json:"forward_allowed"`
	ForwardReported            bool                             `json:"forward_reported,omitempty"`
	ForwardSucceeded           bool                             `json:"forward_succeeded,omitempty"`
	ForwardReportError         string                           `json:"forward_report_error,omitempty"`
	OutputTaintTags            []string                         `json:"output_taint_tags,omitempty"`
	ReplayGeneration           uint64                           `json:"replay_generation,omitempty"`
	CompensateArgsOverrideJSON string                           `json:"compensate_args_override_json,omitempty"`
	ForwardArgsJSON            string                           `json:"forward_args_json,omitempty"`
	ForwardResultJSON          string                           `json:"forward_result_json,omitempty"`
	BeforeImageJSON            string                           `json:"before_image_json,omitempty"`
	AfterImageJSON             string                           `json:"after_image_json,omitempty"`
	SnapshotHash               string                           `json:"snapshot_hash,omitempty"`
	SnapshotIdentity           string                           `json:"snapshot_identity,omitempty"`
	AfterTreeHash              string                           `json:"after_tree_hash,omitempty"`
	WorkspaceDiffJSON          string                           `json:"workspace_diff_json,omitempty"`
	SQLDiffJSON                string                           `json:"sql_diff_json,omitempty"`
	PreExistingFiles           []string                         `json:"pre_existing_files,omitempty"`
	ExtractedResourceID        string                           `json:"extracted_resource_id,omitempty"`
	MockReceiptJSON            string                           `json:"mock_receipt_json,omitempty"`
	ErrorMessage               string                           `json:"error_message,omitempty"`
	RollbackRetryCount         int                              `json:"rollback_retry_count"`
	CommitRetryCount           int                              `json:"commit_retry_count"`
	ReversionSummary           string                           `json:"reversion_summary,omitempty"`
	CreatedAtUnixMs            int64                            `json:"created_at_unix_ms"`
	UpdatedAtUnixMs            int64                            `json:"updated_at_unix_ms"`
}

type PreExecuteCheckResult struct {
	Decision         agenttxpb.PreExecuteDecision
	Record           *BranchControlRecord
	CachedResultJSON string
	DenyReason       string
}

type StagedActionRecord struct {
	XID                  string `json:"xid"`
	BranchID             int64  `json:"branch_id"`
	SessionID            string `json:"session_id"`
	ToolName             string `json:"tool_name"`
	Ciphertext           []byte `json:"ciphertext"`
	Nonce                []byte `json:"nonce"`
	RequireHumanApproval bool   `json:"require_human_approval"`
	Approved             bool   `json:"approved"`
	Rejected             bool   `json:"rejected"`
	Approver             string `json:"approver,omitempty"`
	ApprovalComment      string `json:"approval_comment,omitempty"`
	ApprovedAtUnixMs     int64  `json:"approved_at_unix_ms,omitempty"`
	ApprovalStateDigest  string `json:"approval_state_digest,omitempty"`
	ApprovalMAC          string `json:"approval_mac,omitempty"`
	CreatedAtUnixMs      int64  `json:"created_at_unix_ms"`
}

type DLQRecord struct {
	XID             string               `json:"xid"`
	BranchID        int64                `json:"branch_id"`
	IdempotencyKey  string               `json:"idempotency_key"`
	Operation       string               `json:"operation"`
	RetryCount      int                  `json:"retry_count"`
	LastError       string               `json:"last_error"`
	ErrorStack      string               `json:"error_stack,omitempty"`
	Record          *BranchControlRecord `json:"record,omitempty"`
	CreatedAtUnixMs int64                `json:"created_at_unix_ms"`
}

type SecurityClaim struct {
	ClaimID         string            `json:"claim_id"`
	ClaimType       string            `json:"claim_type"`
	SessionID       string            `json:"session_id"`
	BranchID        int64             `json:"branch_id"`
	ProducedByXid   string            `json:"produced_by_xid"`
	ArtifactHashes  map[string]string `json:"artifact_hashes"`
	Invalidated     bool              `json:"invalidated"`
	CreatedAtUnixMs int64             `json:"created_at_unix_ms"`
}

func BranchKey(xid, idempotencyKey string) string   { return xid + ":" + idempotencyKey }
func BranchIDKey(xid string, branchID int64) string { return fmt.Sprintf("%s:%d", xid, branchID) }
