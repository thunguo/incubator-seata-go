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

// Package tc provides a durable embedded coordinator and native Seata transport.
package tc

import (
	"context"
	"errors"
	"time"

	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

const (
	StatusBegin            = "Begin"
	StatusCommitting       = "Committing"
	StatusAwaitingApproval = "AwaitingApproval"
	StatusCommitRetrying   = "CommitRetrying"
	StatusCommitted        = "Committed"
	StatusRollbacking      = "Rollbacking"
	StatusRollbackRetrying = "RollbackRetrying"
	StatusRollbacked       = "Rollbacked"
	StatusDLQ              = "DLQ"
)

var (
	ErrAwaitingApproval   = errors.New("transaction awaiting human approval")
	ErrLockConflict       = errors.New("global lock held by another transaction")
	ErrLockWaitTimeout    = errors.New("global lock wait timed out")
	ErrNotFound           = errors.New("transaction or branch not found")
	ErrInvalidState       = errors.New("invalid transaction state")
	ErrNoHandler          = errors.New("branch handler is not connected")
	ErrPending            = errors.New("transaction phase two is pending")
	ErrClosed             = errors.New("transaction coordinator closed")
	ErrValidationRejected = errors.New("independent commit validation rejected")
)

type Options struct {
	Address          string
	Mode             string
	RemoteAddress    string
	ApplicationID    string
	TxServiceGroup   string
	RecoveryInterval time.Duration
	CallbackTimeout  time.Duration
	MaxRetries       int
	// LockWaitTimeout enables FIFO waiting when positive; zero preserves the
	// original fail-fast registration behavior for embedded callers.
	LockWaitTimeout time.Duration
}

type GlobalSession struct {
	XID             string  `json:"xid"`
	Name            string  `json:"name"`
	Status          string  `json:"status"`
	StartedAtUnixMS int64   `json:"started_at_unix_ms"`
	DeadlineUnixMS  int64   `json:"deadline_unix_ms"`
	BranchIDs       []int64 `json:"branch_ids,omitempty"`
	LastError       string  `json:"last_error,omitempty"`
	Decision        string  `json:"decision,omitempty"`
}

type BranchSession struct {
	ExternalRM          bool                `json:"external_rm,omitempty"`
	RegistrationPending bool                `json:"registration_pending,omitempty"`
	XID                 string              `json:"xid"`
	BranchID            int64               `json:"branch_id"`
	RemoteBranchID      int64               `json:"remote_branch_id,omitempty"`
	BranchType          branch.BranchType   `json:"branch_type"`
	ResourceID          string              `json:"resource_id"`
	ApplicationData     string              `json:"application_data,omitempty"`
	LockKey             string              `json:"lock_key,omitempty"`
	Status              branch.BranchStatus `json:"status"`
	RetryCount          int                 `json:"retry_count"`
	LastError           string              `json:"last_error,omitempty"`
}

type GlobalLockEntry struct {
	Key       string  `json:"key"`
	XID       string  `json:"xid"`
	BranchIDs []int64 `json:"branch_ids"`
}

type BranchHandler interface {
	Commit(context.Context, *BranchSession) error
	Rollback(context.Context, *BranchSession) error
}

// HandlerFuncs adapts ordinary functions to a branch callback handler.
type HandlerFuncs struct {
	CommitFunc   func(context.Context, *BranchSession) error
	RollbackFunc func(context.Context, *BranchSession) error
}

func (h HandlerFuncs) Commit(ctx context.Context, b *BranchSession) error {
	if h.CommitFunc == nil {
		return ErrNoHandler
	}
	return h.CommitFunc(ctx, b)
}
func (h HandlerFuncs) Rollback(ctx context.Context, b *BranchSession) error {
	if h.RollbackFunc == nil {
		return ErrNoHandler
	}
	return h.RollbackFunc(ctx, b)
}

// CommitValidator checks all approvals and local constraints before the commit decision.
type CommitValidator interface {
	ValidateCommit(context.Context, []*BranchSession) error
}
