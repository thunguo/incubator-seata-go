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

// Package policy enforces independent tool safety and execution continuity.
package policy

import (
	"context"
	"errors"

	"github.com/open-policy-agent/opa/rego"

	"seata.apache.org/seata-go/v2/pkg/agent/store"
)

var (
	ErrPolicyViolation     = errors.New("OPA Policy Violation")
	ErrContinuityViolation = errors.New("execution continuity validation failed")
)

// Engine evaluates embedded OPA rules and retains the durable evidence used at commit.
// A prepared OPA query can safely be evaluated by concurrent tool requests.
type Engine struct {
	store *store.Store
	guard rego.PreparedEvalQuery
}

func NewEngine(s *store.Store) (*Engine, error) {
	if s == nil {
		return nil, errors.New("policy engine requires an agent store")
	}
	guard, err := rego.New(
		rego.Query("data.seata.agent.guardrails.deny_reasons"),
		rego.Module("builtin_rules.rego", builtinRules),
		rego.StrictBuiltinErrors(true),
	).PrepareForEval(context.Background())
	if err != nil {
		return nil, err
	}
	if err := initializeReadArtifacts(s); err != nil {
		return nil, err
	}
	return &Engine{store: s, guard: guard}, nil
}
