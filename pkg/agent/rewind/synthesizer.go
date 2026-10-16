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

// Package rewind builds structured and XML rollback memories from durable outcomes.
package rewind

import (
	"encoding/xml"
	"errors"
	"fmt"
	"sort"

	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

const directive = `
      CRITICAL INSTRUCTION: Your previous tool execution trajectory was aborted and atomically rolled back by Seata-Agent.
      1. DO NOT reference or assume the existence of any resource IDs listed in <invalidated_resource_ids>.
      2. Security claims in <invalidated_security_claims> have been revoked due to state rollback.
      3. Do not repeat the action that caused <abort_summary>. Replan safely.
    `

type prompt struct {
	XMLName    xml.Name `xml:"seata_transaction_rewind"`
	XID        string   `xml:"xid,attr"`
	Checkpoint int32    `xml:"restored_checkpoint_index,attr"`
	Abort      struct {
		FailedTool string `xml:"failed_at_tool"`
		Reason     string `xml:"reason"`
	} `xml:"abort_summary"`
	Reverted struct {
		Steps []step `xml:"step"`
	} `xml:"reverted_side_effects"`
	Continuity struct {
		Resources []string `xml:"invalidated_resource_ids>id"`
		Claims    []string `xml:"invalidated_security_claims>claim"`
		Directive string   `xml:"directive"`
	} `xml:"execution_continuity_constraints"`
}

type step struct {
	Index  int32  `xml:"index,attr"`
	Tool   string `xml:"tool,attr"`
	Level  string `xml:"level,attr"`
	Action string `xml:"action,attr"`
}

// Synthesize reports only completed branch rollbacks in reverse branch order.
// It rejects a missing session identity or a rolled-back record from another
// transaction. Nil records and branches without a completed rollback are ignored.
// Stored reversion summaries are used verbatim; no compensation is inferred.
func Synthesize(session *store.AgentTxSession, records []*store.BranchControlRecord, invalidatedClaims []string) (*pb.RewindMemoryPayload, error) {
	if session == nil || session.XID == "" {
		return nil, errors.New("rewind requires a session xid")
	}
	rolledBack := make([]*store.BranchControlRecord, 0, len(records))
	for _, record := range records {
		if record == nil || record.Status != taxonomy.StatusRollbacked {
			continue
		}
		if record.XID != session.XID {
			return nil, fmt.Errorf("rewind branch %d belongs to a different transaction", record.BranchID)
		}
		rolledBack = append(rolledBack, record)
	}
	sort.SliceStable(rolledBack, func(i, j int) bool {
		return rolledBack[i].BranchID > rolledBack[j].BranchID
	})

	payload := &pb.RewindMemoryPayload{
		Xid:                       session.XID,
		RestoreToMessageIndex:     session.ContextMessageIndex,
		AbortReason:               session.AbortReason,
		FailedToolName:            session.FailedToolName,
		InvalidatedSecurityClaims: append([]string(nil), invalidatedClaims...),
	}
	var document prompt
	document.XID = payload.Xid
	document.Checkpoint = payload.RestoreToMessageIndex
	document.Abort.FailedTool = payload.FailedToolName
	document.Abort.Reason = payload.AbortReason
	seenResources := make(map[string]bool)
	for _, record := range rolledBack {
		payload.RevertedTools = append(payload.RevertedTools, &pb.RevertedToolEntry{
			StepIndex:              record.StepIndex,
			ToolName:               record.ToolName,
			Level:                  pb.SideEffectLevel(record.Level),
			ReversionActionSummary: record.ReversionSummary,
		})
		document.Reverted.Steps = append(document.Reverted.Steps, step{
			Index: record.StepIndex, Tool: record.ToolName,
			Level: record.Level.String(), Action: record.ReversionSummary,
		})
		if resource := record.ExtractedResourceID; resource != "" && compensatedEffect(record) && !seenResources[resource] {
			payload.InvalidatedResourceIds = append(payload.InvalidatedResourceIds, resource)
			seenResources[resource] = true
		}
	}
	document.Continuity.Resources = payload.InvalidatedResourceIds
	document.Continuity.Claims = payload.InvalidatedSecurityClaims
	document.Continuity.Directive = directive
	encoded, err := xml.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode rewind memory: %w", err)
	}
	payload.FormattedXmlPrompt = string(encoded)
	return payload, nil
}

// A successful rollback can also mean a read was closed, a staged action was
// discarded, or preparation failed before execution. None invalidates an
// externally created resource. Require the execution evidence retained by the
// corresponding handler as well as its recorded successful compensation.
func compensatedEffect(record *store.BranchControlRecord) bool {
	if record.ReversionSummary == "" {
		return false
	}
	switch record.Level {
	case taxonomy.L1SQLAT:
		return record.BeforeImageJSON != "" && record.AfterImageJSON != ""
	case taxonomy.L2SagaAPI, taxonomy.L2SandboxCoW:
		return record.ForwardAllowed
	default:
		return false
	}
}
