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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
)

type inspectedBranch struct {
	BranchID      int64           `json:"branch_id"`
	StepIndex     int32           `json:"step_index"`
	ToolName      string          `json:"tool_name"`
	Level         string          `json:"level"`
	Status        string          `json:"status"`
	ErrorMessage  string          `json:"error_message"`
	CreatedAt     int64           `json:"created_at_unix_ms"`
	UpdatedAt     int64           `json:"updated_at_unix_ms"`
	TaintTags     []string        `json:"taint_tags"`
	Request       json.RawMessage `json:"request"`
	WorkspaceDiff json.RawMessage `json:"workspace_diff"`
	SQLDiff       json.RawMessage `json:"sql_diff"`
	BeforeImage   json.RawMessage `json:"before_image"`
	AfterImage    json.RawMessage `json:"after_image"`
	Reversion     string          `json:"reversion_summary"`
	SnapshotHash  string          `json:"snapshot_hash"`
	AfterTreeHash string          `json:"after_tree_hash"`
}

type inspectedTransaction struct {
	XID          string            `json:"xid"`
	SessionID    string            `json:"session_id"`
	Name         string            `json:"tx_name"`
	Status       string            `json:"status"`
	Decision     string            `json:"decision"`
	Deadline     int64             `json:"deadline_unix_ms"`
	StartedAt    int64             `json:"started_at_ms"`
	AbortReason  string            `json:"abort_reason"`
	AbortCode    string            `json:"abort_code"`
	Taints       []string          `json:"taints"`
	Branches     []inspectedBranch `json:"branches"`
	Global       json.RawMessage   `json:"global"`
	Session      json.RawMessage   `json:"session"`
	CausalGraph  json.RawMessage   `json:"causal_graph"`
	Locks        json.RawMessage   `json:"locks"`
	WaitForGraph json.RawMessage   `json:"wait_for_graph"`
	Approvals    json.RawMessage   `json:"approvals"`
	Claims       json.RawMessage   `json:"claims"`
}

func terminalBlock(value string) string {
	var safe strings.Builder
	for _, r := range value {
		switch {
		case r == '\n':
			safe.WriteRune(r)
		case r == '\t':
			safe.WriteString("    ")
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&safe, "\\u%04x", r)
		default:
			safe.WriteRune(r)
		}
	}
	return safe.String()
}

func terminalWriter(out io.Writer) bool {
	file, ok := out.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ)
	return err == nil
}

func inspectTransaction(ctx context.Context, client *controlClient, out io.Writer, xid string) error {
	data, err := client.request(ctx, http.MethodGet, "/api/v1/transactions/"+url.PathEscape(xid), nil)
	if err != nil {
		return err
	}
	var detail inspectedTransaction
	if err := json.Unmarshal(data, &detail); err != nil {
		return err
	}
	if detail.XID != xid {
		return fmt.Errorf("transaction detail identity mismatch: requested %s", cleanCell(xid))
	}
	return renderTransactionInspection(out, detail, terminalWriter(out))
}

func renderTransactionInspection(out io.Writer, detail inspectedTransaction, color bool) error {
	fmt.Fprintf(out, "Transaction %s\n  Name: %s\n  Session: %s\n  Status: %s   Decision: %s\n", cleanCell(detail.XID), cleanCell(detail.Name), cleanCell(detail.SessionID), cleanCell(detail.Status), cleanCell(detail.Decision))
	if detail.StartedAt > 0 {
		fmt.Fprintf(out, "  Started: %s\n", time.UnixMilli(detail.StartedAt).UTC().Format(time.RFC3339Nano))
	}
	if detail.Deadline > 0 {
		fmt.Fprintf(out, "  Deadline: %s\n", time.UnixMilli(detail.Deadline).UTC().Format(time.RFC3339Nano))
	}
	if detail.AbortReason != "" || detail.AbortCode != "" {
		fmt.Fprintf(out, "  Abort: %s %s\n", cleanCell(detail.AbortCode), cleanCell(detail.AbortReason))
	}
	if len(detail.Taints) > 0 {
		fmt.Fprintf(out, "  Taints: %s\n", cleanCell(strings.Join(detail.Taints, ", ")))
	}
	for _, block := range []struct {
		name string
		data json.RawMessage
	}{{"Global lifecycle", detail.Global}, {"Session lifecycle", detail.Session}} {
		if err := inspectJSONBlock(out, block.name, block.data); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "Branches (FIFO commit / LIFO rollback):")
	sort.Slice(detail.Branches, func(i, j int) bool { return detail.Branches[i].BranchID < detail.Branches[j].BranchID })
	for index, branch := range detail.Branches {
		connector := "├─"
		if index == len(detail.Branches)-1 {
			connector = "└─"
		}
		fmt.Fprintf(out, "%s step %d · branch %d · %s [%s] %s", connector, branch.StepIndex, branch.BranchID, cleanCell(branch.ToolName), cleanCell(branch.Level), cleanCell(branch.Status))
		if branch.CreatedAt > 0 && branch.UpdatedAt >= branch.CreatedAt {
			fmt.Fprintf(out, " · elapsed %s", time.Duration(branch.UpdatedAt-branch.CreatedAt)*time.Millisecond)
		}
		fmt.Fprintln(out)
		if len(branch.TaintTags) > 0 {
			fmt.Fprintf(out, "   Taints: %s\n", cleanCell(strings.Join(branch.TaintTags, ", ")))
		}
		if branch.ErrorMessage != "" || branch.Reversion != "" {
			fmt.Fprintf(out, "   Outcome: %s %s\n", cleanCell(branch.ErrorMessage), cleanCell(branch.Reversion))
		}
		if err := inspectJSONBlock(out, "   Request", branch.Request); err != nil {
			return err
		}
		if err := inspectSQLDiff(out, branch.SQLDiff); err != nil {
			return err
		}
		for _, block := range []struct {
			name string
			data json.RawMessage
		}{{"   SQL before image", branch.BeforeImage}, {"   SQL after image", branch.AfterImage}} {
			if err := inspectJSONBlock(out, block.name, block.data); err != nil {
				return err
			}
		}
		if len(branch.WorkspaceDiff) > 0 && !bytes.Equal(branch.WorkspaceDiff, []byte("null")) {
			var diff rm.WorkspaceDiffSummary
			if err := json.Unmarshal(branch.WorkspaceDiff, &diff); err != nil {
				return fmt.Errorf("decode workspace audit: %w", err)
			}
			fmt.Fprintf(out, "   Workspace trees: %s -> %s\n", cleanCell(diff.BeforeTreeHash), cleanCell(diff.AfterTreeHash))
			for _, files := range []struct {
				kind  string
				paths []string
			}{{"Modified", diff.ModifiedFiles}, {"Added", diff.AddedFiles}, {"Deleted", diff.DeletedFiles}} {
				encoded, _ := json.Marshal(files.paths)
				fmt.Fprintf(out, "   %s: %s\n", files.kind, terminalBlock(string(encoded)))
			}
			if diff.Truncated {
				fmt.Fprintf(out, "   Diff truncated: %s\n", cleanCell(diff.TruncationReason))
			}
			writeInspectionDiff(out, diff.UnifiedDiff, color)
		}
	}
	for _, block := range []struct {
		name string
		data json.RawMessage
	}{{"Causal taint DAG", detail.CausalGraph}, {"Held global locks", detail.Locks}, {"Wait-for graph", detail.WaitForGraph}, {"Security claims", detail.Claims}} {
		if err := inspectJSONBlock(out, block.name, block.data); err != nil {
			return err
		}
	}
	return inspectApprovalSignatures(out, detail.Approvals)
}

func inspectJSONBlock(out io.Writer, title string, data json.RawMessage) error {
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, data, "  ", "  "); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "%s:\n  %s\n", title, terminalBlock(pretty.String()))
	return err
}

func inspectSQLDiff(out io.Writer, data json.RawMessage) error {
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil
	}
	var diff sqlproxy.RowDiffSummary
	if err := json.Unmarshal(data, &diff); err != nil {
		return err
	}
	fmt.Fprintf(out, "   SQL %s on %s · %d changed rows\n", cleanCell(diff.Operation), cleanCell(diff.Table), diff.ChangedRows)
	if !diff.Available {
		fmt.Fprintf(out, "   Row audit unavailable: %s\n", cleanCell(diff.Unavailable))
		return nil
	}
	writer := tabwriter.NewWriter(out, 3, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "   PRIMARY KEY\tCOLUMN\tBEFORE\tAFTER")
	for _, row := range diff.Rows {
		identity, _ := json.Marshal(row.PrimaryKey)
		for _, column := range row.Columns {
			if !column.Changed {
				continue
			}
			fmt.Fprintf(writer, "   %s\t%s\t%s\t%s\n", terminalBlock(string(identity)), cleanCell(column.Column), inspectionSQLValue(column.Before), inspectionSQLValue(column.After))
		}
	}
	return writer.Flush()
}

func inspectionSQLValue(value *sqlproxy.Value) string {
	if value == nil {
		return "<absent>"
	}
	if value.Kind == "null" {
		return "NULL"
	}
	if value.Kind == "string" || value.Kind == "time" {
		encoded, _ := json.Marshal(value.Text)
		return cleanCell(value.Kind) + "(" + terminalBlock(string(encoded)) + ")"
	}
	return cleanCell(value.Kind) + "(" + cleanCell(value.Text) + ")"
}

func writeInspectionDiff(out io.Writer, diff string, color bool) {
	for _, line := range strings.SplitAfter(terminalBlock(diff), "\n") {
		code := ""
		if color {
			switch {
			case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
				code = "\x1b[32m"
			case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
				code = "\x1b[31m"
			case strings.HasPrefix(line, "@@"):
				code = "\x1b[36m"
			}
		}
		if code == "" {
			fmt.Fprint(out, line)
		} else {
			fmt.Fprint(out, code, strings.TrimSuffix(line, "\n"), "\x1b[0m")
			if strings.HasSuffix(line, "\n") {
				fmt.Fprintln(out)
			}
		}
	}
}

func inspectApprovalSignatures(out io.Writer, data json.RawMessage) error {
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil
	}
	var approvals []map[string]json.RawMessage
	if err := json.Unmarshal(data, &approvals); err != nil {
		return err
	}
	fmt.Fprintln(out, "Cryptographic approvals:")
	for _, approval := range approvals {
		text := func(names ...string) string {
			for _, name := range names {
				var value string
				if json.Unmarshal(approval[name], &value) == nil && value != "" {
					return cleanCell(value)
				}
			}
			return ""
		}
		var branchID int64
		_ = json.Unmarshal(approval["branch_id"], &branchID)
		short := func(value string) string {
			if runes := []rune(value); len(runes) > 16 {
				return string(runes[:16]) + "…"
			}
			if value == "" {
				return "<unsigned>"
			}
			return value
		}
		fmt.Fprintf(out, "  Branch %d · approved=%s rejected=%s · approver %s · state digest %s · HMAC %s\n", branchID, cleanCell(string(approval["approved"])), cleanCell(string(approval["rejected"])), text("approver"), short(text("approval_state_digest", "state_digest")), short(text("approval_mac")))
	}
	return nil
}
