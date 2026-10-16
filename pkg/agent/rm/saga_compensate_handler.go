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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	"seata.apache.org/seata-go/v2/pkg/agent/celutil"
	agenttxpb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

const BucketCallbackOutcomes = "agent_callback_outcomes"

var ErrCallbackOutcomeUnknown = fmt.Errorf("%w: callback external outcome is unknown; waiting for an authenticated receipt before replay", tc.ErrPending)

type durableCallbackOutcome struct {
	CommandID                string `json:"command_id"`
	SessionID                string `json:"session_id"`
	XID                      string `json:"xid"`
	BranchID                 int64  `json:"branch_id"`
	RetryAcknowledgedFailure bool   `json:"retry_acknowledged_failure"`
	RequestHash              string `json:"request_hash"`
	NextCommandID            string `json:"next_command_id,omitempty"`
	State                    string `json:"state"`
	Ciphertext               []byte `json:"ciphertext,omitempty"`
	Nonce                    []byte `json:"nonce,omitempty"`
	UpdatedAtUnixMS          int64  `json:"updated_at_unix_ms"`
}

func decodeCallbackReceipt(s *store.Store, outcome *durableCallbackOutcome) (*agenttxpb.WorkerCallbackResponse, error) {
	plaintext, err := s.DecryptPayload(outcome.Ciphertext, outcome.Nonce)
	if err != nil {
		return nil, err
	}
	var response agenttxpb.WorkerCallbackResponse
	if err := proto.Unmarshal(plaintext, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// persistCallbackAcknowledgement also accepts replayed SDK outbox entries after
// a daemon restart. Identity is checked against the durable dispatch intent,
// and acknowledged outcomes are immutable.
func persistCallbackAcknowledgement(s *store.Store, sessionID string, response *agenttxpb.WorkerCallbackResponse) error {
	if response == nil || response.WorkerSessionId != sessionID {
		return ErrCallbackMismatch
	}
	responseBytes, err := (proto.MarshalOptions{Deterministic: true}).Marshal(response)
	if err != nil {
		return err
	}
	ciphertext, nonce, err := s.EncryptPayload(responseBytes)
	if err != nil {
		return err
	}
	return s.Update(func(tx *bolt.Tx) error {
		var outcome durableCallbackOutcome
		if err := store.GetJSONTx(tx, BucketCallbackOutcomes, response.CommandId, &outcome); err != nil {
			return err
		}
		if outcome.SessionID != sessionID || outcome.XID != response.Xid || outcome.BranchID != response.BranchId {
			return ErrCallbackMismatch
		}
		if outcome.State == "completed" || outcome.State == "failed" || outcome.State == "retryable" {
			previous, err := decodeCallbackReceipt(s, &outcome)
			if err != nil {
				return err
			}
			if !proto.Equal(previous, response) {
				return ErrCallbackMismatch
			}
			return nil
		}
		if outcome.State != "executing" && outcome.State != "unknown" {
			return ErrCallbackMismatch
		}
		outcome.State = "completed"
		if !response.Success {
			outcome.State = "failed"
			if outcome.RetryAcknowledgedFailure && response.Retryable {
				outcome.State = "retryable"
			}
		}
		outcome.Ciphertext = ciphertext
		outcome.Nonce = nonce
		outcome.UpdatedAtUnixMS = time.Now().UnixMilli()
		return store.PutJSONTx(tx, BucketCallbackOutcomes, response.CommandId, &outcome)
	})
}

// CallbackCommandID is stable across daemon restarts. Callback clients can
// additionally deduplicate execution against an external provider's receipt.
func CallbackCommandID(xid string, branchID int64, operation string) string {
	identity, _ := json.Marshal([]any{xid, branchID, operation})
	return fmt.Sprintf("seata-agent:%s:%x", operation, sha256.Sum256(identity))
}

// executeDurableCallback persists dispatch intent before invoking the worker.
// A missing acknowledgement never causes an automatic duplicate external call.
func executeDurableCallback(ctx context.Context, s *store.Store, d *CallbackDispatcher, cmd *agenttxpb.SidecarCallbackCommand, retryAcknowledgedFailure bool) (*agenttxpb.WorkerCallbackResponse, error) {
	if err := d.BindStore(s); err != nil {
		return nil, err
	}
	cmd = proto.Clone(cmd).(*agenttxpb.SidecarCallbackCommand)
	var outcome durableCallbackOutcome
	var cached bool
	err := s.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists([]byte(BucketCallbackOutcomes))
		if err != nil {
			return err
		}
		for attempts := 0; attempts < 10000; attempts++ {
			encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(cmd)
			if err != nil {
				return err
			}
			hash := fmt.Sprintf("%x", sha256.Sum256(encoded))
			if value := bucket.Get([]byte(cmd.CommandId)); value != nil {
				if err := json.Unmarshal(value, &outcome); err != nil {
					return err
				}
				if outcome.RequestHash != hash {
					return errors.New("stable callback ID reused with different request")
				}
				switch outcome.State {
				case "completed", "failed":
					cached = true
					return nil
				case "retryable":
					// Preserve the old immutable receipt. A distinct attempt ID
					// lets SDK outboxes replay it without completing this retry.
					next := cmd.CommandId + ":retry"
					if outcome.NextCommandID != "" && outcome.NextCommandID != next {
						return errors.New("corrupt callback retry chain")
					}
					if outcome.NextCommandID == "" {
						outcome.NextCommandID = next
						if err := store.PutJSONTx(tx, BucketCallbackOutcomes, cmd.CommandId, &outcome); err != nil {
							return err
						}
					}
					cmd.CommandId = next
					continue
				case "ready":
				default:
					return ErrCallbackOutcomeUnknown
				}
			}
			outcome = durableCallbackOutcome{CommandID: cmd.CommandId, SessionID: cmd.SessionId, XID: cmd.Xid, BranchID: cmd.BranchId, RetryAcknowledgedFailure: retryAcknowledgedFailure, RequestHash: hash, State: "executing", UpdatedAtUnixMS: time.Now().UnixMilli()}
			return store.PutJSONTx(tx, BucketCallbackOutcomes, cmd.CommandId, &outcome)
		}
		return errors.New("callback retry chain exceeds its safety limit")
	})
	if err != nil {
		return nil, err
	}
	if cached {
		return decodeCallbackReceipt(s, &outcome)
	}
	response, dispatchErr := d.Execute(ctx, cmd)
	if dispatchErr != nil {
		nextState := "unknown"
		var delivery *CallbackDispatchError
		if errors.As(dispatchErr, &delivery) && !delivery.Dispatched {
			nextState = "ready"
		}
		if err := s.Update(func(tx *bolt.Tx) error {
			if err := store.GetJSONTx(tx, BucketCallbackOutcomes, cmd.CommandId, &outcome); err != nil {
				return err
			}
			if outcome.State == "completed" || outcome.State == "failed" || outcome.State == "retryable" {
				cached = true
				return nil
			}
			outcome.State = nextState
			outcome.UpdatedAtUnixMS = time.Now().UnixMilli()
			return store.PutJSONTx(tx, BucketCallbackOutcomes, cmd.CommandId, &outcome)
		}); err != nil {
			return nil, fmt.Errorf("%w: persist callback failure: %v", ErrCallbackOutcomeUnknown, err)
		}
		if cached {
			return decodeCallbackReceipt(s, &outcome)
		}
		if outcome.State == "unknown" {
			return nil, fmt.Errorf("%w: %v", ErrCallbackOutcomeUnknown, dispatchErr)
		}
		if errors.Is(dispatchErr, ErrWorkerUnavailable) || errors.Is(dispatchErr, ErrWorkerDisconnected) || errors.Is(dispatchErr, ErrCallbackInProgress) {
			// No command was delivered. Waiting for a reconnect must not spend
			// the physical compensation failure budget or strand recovery in DLQ.
			return nil, fmt.Errorf("%w: %w", tc.ErrNoHandler, dispatchErr)
		}
		return nil, dispatchErr
	}
	if err := persistCallbackAcknowledgement(s, cmd.SessionId, response); err != nil {
		return nil, fmt.Errorf("%w: persist callback acknowledgement: %v", ErrCallbackOutcomeUnknown, err)
	}
	return response, nil
}

type SagaCompensateHandler struct {
	store      *store.Store
	dispatcher *CallbackDispatcher
	env        *cel.Env
}

func NewSagaCompensateHandler(s *store.Store, d *CallbackDispatcher) (*SagaCompensateHandler, error) {
	if s == nil || d == nil {
		return nil, errors.New("saga store and callback dispatcher are required")
	}
	if err := d.BindStore(s); err != nil {
		return nil, err
	}
	env, err := cel.NewEnv(
		cel.Variable("forward_args", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("forward_result", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("before_image", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("tx", cel.MapType(cel.StringType, cel.StringType)),
	)
	if err != nil {
		return nil, err
	}
	return &SagaCompensateHandler{store: s, dispatcher: d, env: env}, nil
}

func (h *SagaCompensateHandler) compile(expression string) (cel.Program, error) {
	ast, issues := h.env.Compile(expression)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("invalid compensation CEL %q: %w", expression, issues.Err())
	}
	return h.env.Program(ast, cel.CostLimit(100000))
}

// Prepare checks every expression before any forward tool is permitted. The
// optional read-only probe is executed and its complete result persisted first.
func (h *SagaCompensateHandler) Prepare(ctx context.Context, r *store.BranchControlRecord) error {
	if r == nil || r.Request == nil {
		return errors.New("saga branch request is missing")
	}
	if r.Request.CompensateToolName == "" {
		return errors.New("saga tools require a deterministic compensation tool")
	}
	for _, expressions := range []map[string]string{r.Request.CompensateArgCel, r.Request.BeforeProbeArgCel} {
		for _, expression := range expressions {
			if _, err := h.compile(expression); err != nil {
				return err
			}
		}
	}
	if r.Request.ResourceIdExtractorCel != "" {
		if _, err := h.compile(r.Request.ResourceIdExtractorCel); err != nil {
			return err
		}
	}
	if _, err := jsonObject(r.ForwardArgsJSON); err != nil {
		return fmt.Errorf("forward arguments: %w", err)
	}
	if r.Request.BeforeProbeToolName == "" || r.BeforeImageJSON != "" {
		return nil
	}
	args, err := h.evaluateArguments(ctx, r, r.Request.BeforeProbeArgCel)
	if err != nil {
		return fmt.Errorf("before probe arguments: %w", err)
	}
	command := &agenttxpb.SidecarCallbackCommand{CommandId: CallbackCommandID(r.XID, r.BranchID, "before_probe"), Xid: r.XID, BranchId: r.BranchID, SessionId: r.SessionID, CommandType: agenttxpb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_BEFORE_PROBE, TargetFunctionName: r.Request.BeforeProbeToolName, ArgsJson: args}
	response, err := executeDurableCallback(ctx, h.store, h.dispatcher, command, true)
	if err != nil {
		return err
	}
	if !response.Success {
		return fmt.Errorf("before probe failed: %s", response.ErrorMessage)
	}
	if _, err := jsonObject(response.ResultJson); err != nil {
		return fmt.Errorf("before probe result: %w", err)
	}
	if err := h.store.UpdateBranch(r.XID, r.IdempotencyKey, func(stored *store.BranchControlRecord) error {
		stored.BeforeImageJSON = response.ResultJson
		return nil
	}); err != nil {
		return err
	}
	r.BeforeImageJSON = response.ResultJson
	return nil
}

func jsonObject(value string) (map[string]any, error) {
	if value == "" || value == "null" {
		return map[string]any{}, nil
	}
	if !json.Valid([]byte(value)) {
		return nil, errors.New("invalid JSON")
	}
	var result map[string]any
	decoder := json.NewDecoder(bytes.NewBufferString(value))
	decoder.UseNumber()
	if err := decoder.Decode(&result); err != nil {
		return nil, errors.New("CEL namespaces require a JSON object")
	}
	if result == nil {
		result = map[string]any{}
	}
	for key, v := range result {
		normalized, err := normalizeJSONNumber(v)
		if err != nil {
			return nil, err
		}
		result[key] = normalized
	}
	return result, nil
}

func normalizeJSONNumber(value any) (any, error) {
	switch value := value.(type) {
	case json.Number:
		if integer, err := strconv.ParseInt(string(value), 10, 64); err == nil {
			return integer, nil
		}
		return strconv.ParseFloat(string(value), 64)
	case map[string]any:
		for key, item := range value {
			normalized, err := normalizeJSONNumber(item)
			if err != nil {
				return nil, err
			}
			value[key] = normalized
		}
	case []any:
		for i, item := range value {
			normalized, err := normalizeJSONNumber(item)
			if err != nil {
				return nil, err
			}
			value[i] = normalized
		}
	}
	return value, nil
}

func (h *SagaCompensateHandler) activation(r *store.BranchControlRecord) (map[string]any, error) {
	args, err := jsonObject(r.ForwardArgsJSON)
	if err != nil {
		return nil, err
	}
	result, err := jsonObject(r.ForwardResultJSON)
	if err != nil {
		return nil, err
	}
	before, err := jsonObject(r.BeforeImageJSON)
	if err != nil {
		return nil, err
	}
	return map[string]any{"forward_args": args, "forward_result": result, "before_image": before, "tx": map[string]string{"xid": r.XID, "session_id": r.SessionID, "branch_id": strconv.FormatInt(r.BranchID, 10), "tool_name": r.ToolName}}, nil
}

func (h *SagaCompensateHandler) evaluate(ctx context.Context, expression string, activation map[string]any) (any, error) {
	program, err := h.compile(expression)
	if err != nil {
		return nil, err
	}
	value, _, err := program.ContextEval(ctx, activation)
	if err != nil {
		return nil, err
	}
	if types.IsError(value) || types.IsUnknown(value) {
		return nil, fmt.Errorf("CEL result is not deterministic: %v", value)
	}
	return celutil.JSONValue(value)
}

func (h *SagaCompensateHandler) evaluateArguments(ctx context.Context, r *store.BranchControlRecord, expressions map[string]string) (string, error) {
	activation, err := h.activation(r)
	if err != nil {
		return "", err
	}
	args := make(map[string]any, len(expressions))
	keys := make([]string, 0, len(expressions))
	for key := range expressions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value, err := h.evaluate(ctx, expressions[key], activation)
		if err != nil {
			return "", fmt.Errorf("compensation argument %q: %w", key, err)
		}
		args[key] = value
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		return "", fmt.Errorf("serialize CEL compensation arguments: %w", err)
	}
	return string(encoded), nil
}

func (h *SagaCompensateHandler) ExtractResourceID(r *store.BranchControlRecord) (string, error) {
	if r == nil || r.Request == nil {
		return "", errors.New("saga branch request is missing")
	}
	if r.Request.ResourceIdExtractorCel == "" {
		return "", nil
	}
	activation, err := h.activation(r)
	if err != nil {
		return "", err
	}
	value, err := h.evaluate(context.Background(), r.Request.ResourceIdExtractorCel, activation)
	if err != nil {
		return "", err
	}
	id, ok := value.(string)
	if !ok || id == "" {
		return "", errors.New("resource ID CEL must produce a non-empty string")
	}
	return id, nil
}

func (h *SagaCompensateHandler) Compensate(ctx context.Context, r *store.BranchControlRecord) error {
	if r == nil || r.Request == nil || r.Request.CompensateToolName == "" {
		return errors.New("saga compensation tool is missing")
	}
	args := r.CompensateArgsOverrideJSON
	if args == "" {
		var err error
		args, err = h.evaluateArguments(ctx, r, r.Request.CompensateArgCel)
		if err != nil {
			return err
		}
	} else if _, err := jsonObject(args); err != nil {
		return err
	}
	operation := "compensate"
	if r.ReplayGeneration > 0 {
		operation = fmt.Sprintf("compensate:operator-replay:%d", r.ReplayGeneration)
	}
	command := &agenttxpb.SidecarCallbackCommand{CommandId: CallbackCommandID(r.XID, r.BranchID, operation), Xid: r.XID, BranchId: r.BranchID, SessionId: r.SessionID, CommandType: agenttxpb.SidecarCallbackCommand_COMMAND_TYPE_EXECUTE_COMPENSATION, TargetFunctionName: r.Request.CompensateToolName, ArgsJson: args}
	response, err := executeDurableCallback(ctx, h.store, h.dispatcher, command, true)
	if err != nil {
		return err
	}
	if !response.Success {
		return fmt.Errorf("saga compensation failed: %s", response.ErrorMessage)
	}
	return nil
}
