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

package taxonomy

import (
	"encoding/json"
	"fmt"
)

const ApplicationDataVersion = 1
const ApplicationDataKind = "seata-agent"

// ApplicationData is the versioned routing envelope carried by Seata branch
// registrations. It contains references, never an L3 plaintext payload.
type ApplicationData struct {
	Kind           string          `json:"kind"`
	Version        int             `json:"version"`
	XID            string          `json:"xid,omitempty"`
	SessionID      string          `json:"session_id"`
	IdempotencyKey string          `json:"idempotency_key"`
	Level          SideEffectLevel `json:"level"`
	StepIndex      int32           `json:"step_index"`
	ToolName       string          `json:"tool_name,omitempty"`
	StateKey       string          `json:"state_key,omitempty"`
}

func (a ApplicationData) Marshal() (string, error) {
	if a.Version == 0 {
		a.Version = ApplicationDataVersion
	}
	if a.Kind == "" {
		a.Kind = ApplicationDataKind
	}
	if err := a.Validate(); err != nil {
		return "", err
	}
	b, err := json.Marshal(a)
	return string(b), err
}

func (a ApplicationData) Validate() error {
	if a.Kind != ApplicationDataKind {
		return fmt.Errorf("unsupported application data kind %q", a.Kind)
	}
	if a.Version != ApplicationDataVersion {
		return fmt.Errorf("unsupported agent application data version %d", a.Version)
	}
	if !a.Level.Valid() || a.IdempotencyKey == "" {
		return fmt.Errorf("agent application data requires a valid level and idempotency key")
	}
	return nil
}

func ParseApplicationData(data string) (*ApplicationData, error) {
	var a ApplicationData
	if err := json.Unmarshal([]byte(data), &a); err != nil {
		return nil, fmt.Errorf("decode agent application data: %w", err)
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return &a, nil
}
