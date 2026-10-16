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

package policy

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/rego"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

//go:embed builtin_rules.rego
var builtinRules string

// CheckTool evaluates immutable, embedded Rego rules against the actual arguments
// and the transaction's accumulated read taints. Human approval only exempts the
// taint rule; destructive shell commands always remain prohibited.
func (e *Engine) CheckTool(ctx context.Context, request *pb.ToolPreExecuteRequest, taints []string, humanApproved bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if request == nil || request.ToolName == "" || !taxonomy.SideEffectLevel(request.Level).Valid() {
		return errors.New("tool policy requires a tool name and valid side-effect level")
	}
	args := make(map[string]any)
	if request.ForwardArgsJson != "" {
		if err := json.Unmarshal([]byte(request.ForwardArgsJson), &args); err != nil || args == nil {
			return errors.New("tool forward arguments must be a JSON object")
		}
	}
	policyName := canonicalPolicyToolName(request.ToolName)
	if policyName == "exec_shell" {
		if _, ok := args["command"].(string); !ok {
			return errors.New("exec_shell requires a string command")
		}
	}
	inferred, err := e.inferredCausalTaints(ctx, request)
	if err != nil {
		return err
	}
	allTaints := append(append(append([]string(nil), taints...), request.TaintTags...), inferred...)
	allTaints = append(allTaints, canonicalSecurityTaints(allTaints)...)
	canStageApproval := request.Level == pb.SideEffectLevel_SIDE_EFFECT_LEVEL_L3_DEFERRED_TCC && request.RequireHumanApproval
	if canStageApproval && request.Xid != "" && request.IdempotencyKey != "" {
		if _, err := e.store.GetBranch(request.Xid, request.IdempotencyKey); err == nil {
			canStageApproval = false
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	result, err := e.guard.Eval(ctx, rego.EvalInput(map[string]any{
		"tool_name":          policyName,
		"forward_args":       args,
		"level":              int32(request.Level),
		"session_taints":     allTaints,
		"human_approved":     humanApproved,
		"may_stage_approval": canStageApproval,
	}))
	if err != nil {
		return fmt.Errorf("evaluate OPA safety rules: %w", err)
	}
	if len(result) != 1 || len(result[0].Expressions) != 1 {
		return errors.New("OPA safety query did not produce a decision")
	}
	values, ok := result[0].Expressions[0].Value.([]any)
	if !ok {
		return errors.New("OPA safety query returned an invalid decision")
	}
	reasons := make([]string, 0, len(values))
	for _, value := range values {
		reason, ok := value.(string)
		if !ok {
			return errors.New("OPA safety query returned an invalid denial reason")
		}
		reasons = append(reasons, reason)
	}
	if len(reasons) != 0 {
		sort.Strings(reasons)
		return fmt.Errorf("%w: %s", ErrPolicyViolation, strings.Join(reasons, "; "))
	}
	return nil
}

// Aggregating MCP gateways namespace tool identifiers. Safety checks inspect
// the original operation without changing the callback or idempotency identity.
func canonicalPolicyToolName(name string) string {
	base := strings.ToLower(name)
	for _, separator := range []string{"__", ":", "."} {
		if index := strings.LastIndex(base, separator); index >= 0 {
			base = base[index+len(separator):]
		}
	}
	base = strings.ReplaceAll(base, "-", "_")
	switch base {
	case "exec_shell", "execute_shell", "run_shell", "exec_command", "execute_command", "run_command", "run_terminal_command", "bash", "shell":
		return "exec_shell"
	default:
		return name
	}
}
