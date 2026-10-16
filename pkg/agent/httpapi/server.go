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

// Package httpapi serves the loopback-only Seata-Agent control plane.
package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/policy"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/sqlproxy"
	"seata.apache.org/seata-go/v2/pkg/agent/store"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
	"seata.apache.org/seata-go/v2/pkg/agent/telemetry"
	"seata.apache.org/seata-go/v2/pkg/protocol/branch"
)

const maxJSONBody = 1 << 20
const requestTimeout = 30 * time.Second

//go:embed ui_index.html
var indexHTML string

type server struct {
	c                      *coordinator.Coordinator
	metrics                http.Handler
	observer               *telemetry.Metrics
	lifetime               context.Context
	eventPollInterval      time.Duration
	eventHeartbeatInterval time.Duration
	operationTimeout       time.Duration
}

// New constructs a local control-plane handler. The daemon must also bind its
// listener to loopback. Host validation prevents DNS-rebinding requests; browser
// mutations additionally require a same-origin Origin and JSON content type.
func New(c *coordinator.Coordinator, metrics *telemetry.Metrics) http.Handler {
	return NewWithContext(context.Background(), c, metrics)
}

// NewWithContext also closes active event streams when the daemon is stopping,
// allowing http.Server.Shutdown to drain without waiting for every subscriber.
func NewWithContext(lifetime context.Context, c *coordinator.Coordinator, metrics *telemetry.Metrics) http.Handler {
	if lifetime == nil {
		lifetime = context.Background()
	}
	s := &server{c: c, observer: metrics, lifetime: lifetime, eventPollInterval: 250 * time.Millisecond, eventHeartbeatInterval: 10 * time.Second, operationTimeout: requestTimeout}
	if metrics != nil {
		s.metrics = metrics.Handler()
	}
	return s
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if !loopbackHost(r.Host) {
		writeError(w, http.StatusForbidden, "control plane requires a loopback Host")
		return
	}
	if s.c == nil {
		writeError(w, http.StatusServiceUnavailable, "coordinator is unavailable")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	if r.URL.Path != "/api/v1/events/stream" {
		cancel()
		ctx, cancel = context.WithTimeout(r.Context(), s.operationTimeout)
	}
	defer cancel()
	if s.observer != nil && strings.HasPrefix(r.URL.Path, "/api/") {
		operation := "Other"
		switch r.URL.Path {
		case "/api/v1/health", "/api/v1/transactions":
			operation = "ListTransactions"
		case "/api/v1/approvals/resolve":
			operation = "ResolveStagedApproval"
		case "/api/v1/dlq/replay":
			operation = "ReplayDeadLetterBranch"
		}
		var finish func(error)
		ctx, finish = s.observer.Start(ctx, operation)
		observed := &statusWriter{ResponseWriter: w}
		w = observed
		defer func() {
			if observed.status >= 400 {
				finish(errors.New("HTTP request failed"))
			} else {
				finish(nil)
			}
		}()
	}
	r = r.WithContext(ctx)
	switch r.URL.Path {
	case "/":
		if !method(w, r, http.MethodGet) {
			return
		}
		s.index(w, r)
	case "/api/v1/health":
		if !method(w, r, http.MethodGet) {
			return
		}
		if _, err := s.c.ListTransactions(ctx, &pb.ListTransactionsRequest{}); err != nil {
			reportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "tc_mode": s.c.TC.Mode(), "tc_addr": s.c.TC.Address()})
	case "/api/v1/transactions":
		if !method(w, r, http.MethodGet) {
			return
		}
		s.transactions(w, r)
	case "/api/v1/events/stream":
		if !method(w, r, http.MethodGet) || !sameOriginRequest(w, r) {
			return
		}
		s.events(w, r)
	case "/api/v1/approvals/pending":
		if !method(w, r, http.MethodGet) {
			return
		}
		s.pending(w, r)
	case "/api/v1/approvals/resolve":
		if !method(w, r, http.MethodPost) || !browserWrite(w, r) {
			return
		}
		s.resolve(w, r)
	case "/api/v1/dlq":
		if !method(w, r, http.MethodGet) {
			return
		}
		s.dlq(w, r)
	case "/api/v1/dlq/replay":
		if !method(w, r, http.MethodPost) || !browserWrite(w, r) {
			return
		}
		s.replay(w, r)
	case "/metrics":
		if !method(w, r, http.MethodGet) {
			return
		}
		if s.metrics == nil {
			writeError(w, http.StatusServiceUnavailable, "metrics are unavailable")
			return
		}
		s.metrics.ServeHTTP(w, r)
	default:
		if strings.HasPrefix(r.URL.Path, "/api/v1/transactions/") {
			if !method(w, r, http.MethodGet) || !sameOriginRequest(w, r) {
				return
			}
			s.transaction(w, r)
			return
		}
		writeError(w, http.StatusNotFound, "endpoint not found")
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *statusWriter) Write(value []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(value)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *statusWriter) Flush()                      { _ = w.FlushError() }
func (w *statusWriter) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func loopbackHost(authority string) bool {
	host := authority
	if strings.Contains(authority, ":") {
		var err error
		host, _, err = net.SplitHostPort(authority)
		if err != nil {
			if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
				host = strings.TrimSuffix(strings.TrimPrefix(authority, "["), "]")
			} else {
				return false
			}
		}
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func method(w http.ResponseWriter, r *http.Request, allowed string) bool {
	if r.Method != allowed {
		w.Header().Set("Allow", allowed)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	return true
}

func browserWrite(w http.ResponseWriter, r *http.Request) bool {
	if !sameOriginRequest(w, r) {
		return false
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	return true
}

func sameOriginRequest(w http.ResponseWriter, r *http.Request) bool {
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		origin, err := url.Parse(r.Header.Get("Origin"))
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if err != nil || len(origins) != 1 || origin.Scheme != scheme || origin.User != nil || origin.Opaque != "" || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || !strings.EqualFold(origin.Host, r.Host) {
			writeError(w, http.StatusForbidden, "browser requests require a same-origin Origin")
			return false
		}
	} else if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		writeError(w, http.StatusForbidden, "cross-site browser requests are prohibited")
		return false
	}
	return true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "JSON body exceeds 1 MiB")
		} else {
			writeError(w, http.StatusBadRequest, "read JSON body: "+err.Error())
		}
		return false
	}
	if err := uniqueJSONKeys(body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		writeError(w, http.StatusBadRequest, "JSON body must contain one object")
		return false
	}
	return true
}

// Reject duplicate keys as well as unknown fields; a human decision must have
// one unambiguous approved, xid, and branch_id value.
func uniqueJSONKeys(body []byte) error {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	var scan func() error
	scan = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok {
					return errors.New("invalid JSON object key")
				}
				if seen[name] {
					return fmt.Errorf("duplicate JSON field %q", name)
				}
				seen[name] = true
				if err := scan(); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := scan(); err != nil {
					return err
				}
			}
		default:
			return errors.New("invalid JSON delimiter")
		}
		_, err = decoder.Token()
		return err
	}
	return scan()
}

type BranchDetail struct {
	BranchID            int64                     `json:"branch_id"`
	StepIndex           int32                     `json:"step_index"`
	ToolName            string                    `json:"tool_name"`
	Level               string                    `json:"level"`
	Status              string                    `json:"status"`
	IdempotencyKey      string                    `json:"idempotency_key"`
	ForwardAllowed      bool                      `json:"forward_allowed"`
	ErrorMessage        string                    `json:"error_message,omitempty"`
	ExtractedResourceID string                    `json:"extracted_resource_id,omitempty"`
	ReversionSummary    string                    `json:"reversion_summary,omitempty"`
	RollbackRetryCount  int                       `json:"rollback_retry_count"`
	CommitRetryCount    int                       `json:"commit_retry_count"`
	SnapshotHash        string                    `json:"snapshot_hash,omitempty"`
	ResourceID          string                    `json:"resource_id,omitempty"`
	Request             *pb.ToolPreExecuteRequest `json:"request,omitempty"`
	AfterTreeHash       string                    `json:"after_tree_hash,omitempty"`
	WorkspaceDiff       json.RawMessage           `json:"workspace_diff,omitempty"`
	SQLDiff             json.RawMessage           `json:"sql_diff,omitempty"`
	BeforeImage         *sqlproxy.Image           `json:"before_image,omitempty"`
	AfterImage          *sqlproxy.Image           `json:"after_image,omitempty"`
	TaintTags           []string                  `json:"taint_tags,omitempty"`
	CreatedAtUnixMS     int64                     `json:"created_at_unix_ms,omitempty"`
	UpdatedAtUnixMS     int64                     `json:"updated_at_unix_ms,omitempty"`
}
type branchDetail = BranchDetail

type TransactionDetail struct {
	*pb.TransactionSummary
	Decision       string                 `json:"decision"`
	DeadlineUnixMS int64                  `json:"deadline_unix_ms"`
	AbortReason    string                 `json:"abort_reason,omitempty"`
	FailedToolName string                 `json:"failed_tool_name,omitempty"`
	Taints         []string               `json:"taints,omitempty"`
	Branches       []branchDetail         `json:"branches"`
	AbortCode      string                 `json:"abort_code,omitempty"`
	Global         *tc.GlobalSession      `json:"global,omitempty"`
	Session        *TransactionSession    `json:"session,omitempty"`
	CausalGraph    *policy.CausalTaintDAG `json:"causal_graph,omitempty"`
	Locks          []tc.GlobalLockEntry   `json:"locks"`
	WaitForGraph   []tc.WaitForEdge       `json:"wait_for_graph"`
	Approvals      []ApprovalDetail       `json:"approvals"`
	Claims         []*store.SecurityClaim `json:"claims"`
}
// TransactionSession excludes caller-defined metadata, which can contain API
// credentials unrelated to the transaction audit.
type TransactionSession struct {
	XID                 string   `json:"xid"`
	SessionID           string   `json:"session_id"`
	TransactionName     string   `json:"transaction_name,omitempty"`
	ContextMessageIndex int32    `json:"context_message_index"`
	Taints              []string `json:"taints,omitempty"`
	AbortReason         string   `json:"abort_reason,omitempty"`
	AbortCode           string   `json:"abort_code,omitempty"`
	CreatedAtUnixMS     int64    `json:"created_at_unix_ms"`
	UpdatedAtUnixMS     int64    `json:"updated_at_unix_ms"`
}

type ApprovalDetail struct {
	BranchID            int64  `json:"branch_id"`
	ToolName            string `json:"tool_name"`
	Required            bool   `json:"required"`
	Pending             bool   `json:"pending"`
	Approved            bool   `json:"approved"`
	Rejected            bool   `json:"rejected"`
	Approver            string `json:"approver,omitempty"`
	Comment             string `json:"comment,omitempty"`
	ApprovedAtUnixMS    int64  `json:"approved_at_unix_ms,omitempty"`
	ApprovalStateDigest string `json:"approval_state_digest,omitempty"`
	ApprovalMAC         string `json:"approval_mac,omitempty"`
}

func (s *server) transactions(w http.ResponseWriter, r *http.Request) {
	summaries, err := s.c.ListTransactions(r.Context(), &pb.ListTransactionsRequest{StatusFilter: r.URL.Query().Get("status")})
	if err != nil {
		reportError(w, err)
		return
	}
	details := make([]TransactionDetail, 0, len(summaries.Transactions))
	for _, summary := range summaries.Transactions {
		item, err := s.buildTransactionDetail(r.Context(), summary, false)
		if err != nil {
			reportError(w, err)
			return
		}
		details = append(details, *item)
	}
	sort.Slice(details, func(i, j int) bool { return details[i].StartedAtMs > details[j].StartedAtMs })
	writeJSON(w, http.StatusOK, map[string]any{"transactions": details})
}

func (s *server) transaction(w http.ResponseWriter, r *http.Request) {
	xid := strings.TrimPrefix(r.URL.Path, "/api/v1/transactions/")
	if xid == "" {
		writeError(w, http.StatusNotFound, "transaction not found")
		return
	}
	summaries, err := s.c.ListTransactions(r.Context(), &pb.ListTransactionsRequest{})
	if err != nil {
		reportError(w, err)
		return
	}
	for _, summary := range summaries.Transactions {
		if summary.Xid != xid {
			continue
		}
		detail, err := s.buildTransactionDetail(r.Context(), summary, true)
		if err != nil {
			reportError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, detail)
		return
	}
	writeError(w, http.StatusNotFound, "transaction not found")
}

func (s *server) buildTransactionDetail(ctx context.Context, summary *pb.TransactionSummary, audit bool) (*TransactionDetail, error) {
	global, err := s.c.TC.Get(ctx, summary.Xid)
	if err != nil {
		return nil, err
	}
	records, err := s.c.Store.ListBranches(summary.Xid)
	if err != nil {
		return nil, err
	}
	item := &TransactionDetail{TransactionSummary: summary, Decision: global.Decision, DeadlineUnixMS: global.DeadlineUnixMS, Branches: []BranchDetail{}, Locks: []tc.GlobalLockEntry{}, WaitForGraph: []tc.WaitForEdge{}, Approvals: []ApprovalDetail{}, Claims: []*store.SecurityClaim{}}
	session, err := s.c.Store.GetSession(summary.Xid)
	if err == nil {
		item.AbortReason, item.FailedToolName, item.AbortCode = session.AbortReason, session.FailedToolName, session.AbortCode
		item.Taints = append([]string(nil), session.Taints...)
		if audit {
			item.Session = &TransactionSession{XID: session.XID, SessionID: session.SessionID, TransactionName: session.TransactionName, ContextMessageIndex: session.ContextMessageIndex, Taints: item.Taints, AbortReason: session.AbortReason, AbortCode: session.AbortCode, CreatedAtUnixMS: session.CreatedAtUnixMs, UpdatedAtUnixMS: session.UpdatedAtUnixMs}
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	seen := map[int64]bool{}
	for _, record := range records {
		detail := BranchDetail{BranchID: record.BranchID, StepIndex: record.StepIndex, ToolName: record.ToolName, Level: record.Level.String(), Status: record.Status.String(), IdempotencyKey: record.IdempotencyKey, ForwardAllowed: record.ForwardAllowed, ErrorMessage: record.ErrorMessage, ExtractedResourceID: record.ExtractedResourceID, ReversionSummary: record.ReversionSummary, RollbackRetryCount: record.RollbackRetryCount, CommitRetryCount: record.CommitRetryCount, SnapshotHash: record.SnapshotHash, AfterTreeHash: record.AfterTreeHash, CreatedAtUnixMS: record.CreatedAtUnixMs, UpdatedAtUnixMS: record.UpdatedAtUnixMs}
		if record.Level == taxonomy.L3DeferredTCC && detail.ErrorMessage != "" {
			detail.ErrorMessage = "Deferred execution reported a failure; inspect protected worker logs."
		}
		tags := map[string]bool{}
		for _, tag := range record.OutputTaintTags {
			tags[tag] = true
		}
		if record.Request != nil {
			for _, tag := range record.Request.TaintTags {
				tags[tag] = true
			}
		}
		for tag := range tags {
			detail.TaintTags = append(detail.TaintTags, tag)
		}
		sort.Strings(detail.TaintTags)
		if audit {
			if record.Request != nil {
				detail.Request = proto.Clone(record.Request).(*pb.ToolPreExecuteRequest)
				if record.Level == taxonomy.L3DeferredTCC {
					detail.Request.ForwardArgsJson = ""
					detail.Request.CompensateArgCel = nil
					detail.Request.BeforeProbeArgCel = nil
					detail.Request.CustomMockReceiptJson = ""
				}
			}
			if record.WorkspaceDiffJSON != "" {
				if !json.Valid([]byte(record.WorkspaceDiffJSON)) {
					return nil, errors.New("invalid persisted workspace diff")
				}
				detail.WorkspaceDiff = json.RawMessage(record.WorkspaceDiffJSON)
			}
			if record.SQLDiffJSON != "" {
				if !json.Valid([]byte(record.SQLDiffJSON)) {
					return nil, errors.New("invalid persisted SQL diff")
				}
				detail.SQLDiff = json.RawMessage(record.SQLDiffJSON)
			}
			if record.Level == taxonomy.L1SQLAT && record.BeforeImageJSON != "" {
				var undo sqlproxy.UndoRecord
				if err := json.Unmarshal([]byte(record.BeforeImageJSON), &undo); err != nil {
					return nil, errors.New("invalid persisted SQL images")
				}
				detail.BeforeImage, detail.AfterImage = &undo.Before, &undo.After
			}
			if record.Level == taxonomy.L1SQLAT && record.AfterImageJSON != "" {
				var image sqlproxy.Image
				if err := json.Unmarshal([]byte(record.AfterImageJSON), &image); err != nil {
					return nil, errors.New("invalid persisted SQL after image")
				}
				detail.AfterImage = &image
			}
			if record.Level == taxonomy.L3DeferredTCC {
				approval := ApprovalDetail{BranchID: record.BranchID, ToolName: record.ToolName}
				hasApproval := false
				stage, stageErr := s.c.Store.GetStaged(record.XID, record.BranchID)
				if stageErr == nil {
					approval.Required = stage.RequireHumanApproval
					approval.Pending = stage.RequireHumanApproval && !stage.Approved && !stage.Rejected && global.Status == tc.StatusAwaitingApproval
					approval.Approved, approval.Rejected = stage.Approved, stage.Rejected
					approval.Approver, approval.Comment = stage.Approver, stage.ApprovalComment
					approval.ApprovedAtUnixMS = stage.ApprovedAtUnixMs
					approval.ApprovalStateDigest, approval.ApprovalMAC = stage.ApprovalStateDigest, stage.ApprovalMAC
					hasApproval = stage.RequireHumanApproval || stage.Approved || stage.Rejected
				} else if !errors.Is(stageErr, store.ErrNotFound) {
					return nil, stageErr
				}
				receipt, receiptErr := s.c.Router.Deferred.GetApprovalAudit(record.XID, record.BranchID)
				if receiptErr == nil {
					approval.Required = true
					approval.Pending = false
					approval.Approved, approval.Rejected = receipt.Approved, !receipt.Approved
					approval.Approver, approval.Comment = receipt.Approver, receipt.Comment
					approval.ApprovedAtUnixMS = receipt.ResolvedAtUnixMS
					approval.ApprovalStateDigest, approval.ApprovalMAC = receipt.StateDigest, receipt.ApprovalMAC
					hasApproval = true
				} else if !errors.Is(receiptErr, store.ErrNotFound) {
					return nil, receiptErr
				}
				if hasApproval {
					item.Approvals = append(item.Approvals, approval)
				}
			}
		}
		item.Branches = append(item.Branches, detail)
		seen[record.BranchID] = true
	}
	nativeBranches, err := s.c.TC.Branches(ctx, summary.Xid)
	if err != nil {
		return nil, err
	}
	for _, native := range nativeBranches {
		if seen[native.BranchID] {
			continue
		}
		name := map[branch.BranchType]string{branch.BranchTypeAT: "NATIVE_AT", branch.BranchTypeTCC: "NATIVE_TCC", branch.BranchTypeSAGA: "NATIVE_SAGA", branch.BranchTypeXA: "NATIVE_XA"}[native.BranchType]
		if name == "" {
			name = "NATIVE_UNKNOWN"
		}
		detail := BranchDetail{BranchID: native.BranchID, ToolName: name, Level: name, Status: native.Status.String(), ResourceID: safeResourceID(native.ResourceID)}
		if native.LastError != "" {
			detail.ErrorMessage = "Native resource reported a failure; inspect protected daemon logs."
		}
		item.Branches = append(item.Branches, detail)
	}
	sort.Slice(item.Branches, func(i, j int) bool { return item.Branches[i].BranchID < item.Branches[j].BranchID })
	item.BranchCount = int32(len(item.Branches))
	if !audit {
		return item, nil
	}
	globalCopy := *global
	globalCopy.LastError = ""
	item.Global = &globalCopy
	item.CausalGraph, err = s.c.Policy.CausalGraph(summary.Xid)
	if err != nil {
		return nil, err
	}
	if summary.SessionId != "" {
		item.Claims, err = s.c.Store.ListClaims(summary.SessionId)
		if err != nil {
			return nil, err
		}
		sort.Slice(item.Claims, func(i, j int) bool { return item.Claims[i].ClaimID < item.Claims[j].ClaimID })
	}
	values, err := s.c.Store.ListJSON(store.BucketGlobalLocks)
	if err != nil {
		return nil, err
	}
	for _, value := range values {
		var lock tc.GlobalLockEntry
		if err = json.Unmarshal(value, &lock); err != nil {
			return nil, err
		}
		if lock.XID == summary.Xid {
			lock.Key = safeLockKey(lock.Key)
			item.Locks = append(item.Locks, lock)
		}
	}
	sort.Slice(item.Locks, func(i, j int) bool { return item.Locks[i].Key < item.Locks[j].Key })
	graph, err := s.c.TC.WaitForGraphSnapshot()
	if err != nil {
		return nil, err
	}
	for _, edge := range graph {
		if edge.FromXID == summary.Xid || edge.ToXID == summary.Xid {
			edge.LockKey = safeLockKey(edge.LockKey)
			item.WaitForGraph = append(item.WaitForGraph, edge)
		}
	}
	return item, nil
}

func safeResourceID(value string) string {
	lower := strings.ToLower(value)
	if strings.Contains(value, "://") || strings.Contains(value, "@") || strings.Contains(lower, "password=") || strings.Contains(lower, "user=") || strings.Contains(lower, "tcp(") {
		return fmt.Sprintf("resource-sha256:%x", sha256.Sum256([]byte(value)))
	}
	return value
}
func safeLockKey(key string) string {
	parts := strings.SplitN(key, ":", 3)
	if len(parts) == 3 && (parts[0] == "sql" || parts[0] == "agent") {
		resource, err := url.QueryUnescape(parts[1])
		if err == nil {
			parts[1] = url.QueryEscape(safeResourceID(resource))
			return strings.Join(parts, ":")
		}
	}
	return key
}

// EventSnapshot is the current durable control-plane state, not an event-log
// replay. Every connection (including Last-Event-ID reconnects) receives a full
// latest snapshot. IDs are stable content hashes; intermediate states may be
// coalesced between polls and callers reconcile details from the REST endpoint.
type EventSnapshot struct {
	Cursor             string                   `json:"cursor"`
	Transactions       []*pb.TransactionSummary `json:"transactions"`
	PendingApprovals   int                      `json:"pending_approvals"`
	DeadLetterBranches int                      `json:"dead_letter_branches"`
	WaitForGraph       []tc.WaitForEdge         `json:"wait_for_graph"`
}

func (s *server) eventSnapshot(ctx context.Context) (*EventSnapshot, error) {
	snapshot := &EventSnapshot{Transactions: []*pb.TransactionSummary{}, WaitForGraph: []tc.WaitForEdge{}}
	graph, err := s.c.TC.WaitForGraphSnapshot()
	if err != nil {
		return nil, err
	}
	for _, edge := range graph {
		edge.LockKey = safeLockKey(edge.LockKey)
		snapshot.WaitForGraph = append(snapshot.WaitForGraph, edge)
	}
	stateHash := sha256.New()
	part := func(value []byte) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(value)))
		_, _ = stateHash.Write(length[:])
		_, _ = stateHash.Write(value)
	}
	graphJSON, _ := json.Marshal(snapshot.WaitForGraph)
	part(graphJSON)
	err = s.c.Store.View(func(tx *bolt.Tx) error {
		for _, name := range []string{store.BucketGlobalSessions, store.BucketAgentSessions, store.BucketBranchControl, store.BucketGlobalLocks, store.BucketClaims, store.BucketStagedActions, store.BucketDLQ, rm.BucketApprovalAudit, policy.BucketCausalGraphs} {
			if err := ctx.Err(); err != nil {
				return err
			}
			part([]byte(name))
			bucket := tx.Bucket([]byte(name))
			if bucket == nil {
				continue
			}
			if err := bucket.ForEach(func(key, value []byte) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				part(key)
				part(value)
				return nil
			}); err != nil {
				return err
			}
		}
		globals := map[string]*tc.GlobalSession{}
		if err := tx.Bucket([]byte(store.BucketGlobalSessions)).ForEach(func(_, value []byte) error {
			var global tc.GlobalSession
			if err := json.Unmarshal(value, &global); err != nil {
				return err
			}
			globals[global.XID] = &global
			var session store.AgentTxSession
			err := store.GetJSONTx(tx, store.BucketAgentSessions, global.XID, &session)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			status := strings.ToUpper(global.Status)
			switch global.Status {
			case tc.StatusBegin:
				status = "ACTIVE"
			case tc.StatusAwaitingApproval:
				status = "AWAITING_APPROVAL"
			case tc.StatusCommitRetrying:
				status = "COMMIT_RETRYING"
			case tc.StatusRollbackRetrying:
				status = "ROLLBACK_RETRYING"
			case tc.StatusRollbacked:
				if session.AbortCode != "" {
					status = session.AbortCode
				}
			}
			snapshot.Transactions = append(snapshot.Transactions, &pb.TransactionSummary{Xid: global.XID, SessionId: session.SessionID, TxName: global.Name, Status: status, StartedAtMs: global.StartedAtUnixMS, BranchCount: int32(len(global.BranchIDs))})
			return nil
		}); err != nil {
			return err
		}
		if err := tx.Bucket([]byte(store.BucketStagedActions)).ForEach(func(_, value []byte) error {
			var stage store.StagedActionRecord
			if err := json.Unmarshal(value, &stage); err != nil {
				return err
			}
			global := globals[stage.XID]
			if stage.RequireHumanApproval && !stage.Approved && !stage.Rejected && global != nil && global.Status == tc.StatusAwaitingApproval {
				snapshot.PendingApprovals++
			}
			return nil
		}); err != nil {
			return err
		}
		snapshot.DeadLetterBranches = tx.Bucket([]byte(store.BucketDLQ)).Stats().KeyN
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(snapshot.Transactions, func(i, j int) bool { return snapshot.Transactions[i].Xid < snapshot.Transactions[j].Xid })
	snapshot.Cursor = fmt.Sprintf("%x", stateHash.Sum(nil))
	return snapshot, nil
}

func (s *server) events(w http.ResponseWriter, r *http.Request) {
	// Inspect through wrappers rather than falsely claiming Flush support when
	// the original transport cannot stream.
	transport := w
	for {
		unwrapper, ok := transport.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		transport = unwrapper.Unwrap()
	}
	if _, ok := transport.(http.Flusher); !ok {
		writeError(w, http.StatusNotImplemented, "transport does not support streaming")
		return
	}
	snapshot, err := s.eventSnapshot(r.Context())
	if err != nil {
		reportError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no")
	controller := http.NewResponseController(w)
	defer controller.SetWriteDeadline(time.Time{})
	send := func(event string, value any, id string) error {
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		_ = controller.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err = fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", id, event, encoded); err != nil {
			return err
		}
		return controller.Flush()
	}
	if _, err = io.WriteString(w, "retry: 1000\n\n"); err != nil {
		return
	}
	if err = send("snapshot", snapshot, snapshot.Cursor); err != nil {
		return
	}
	cursor := snapshot.Cursor
	poll := time.NewTicker(s.eventPollInterval)
	defer poll.Stop()
	heartbeat := time.NewTicker(s.eventHeartbeatInterval)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.lifetime.Done():
			return
		case <-poll.C:
			snapshot, err = s.eventSnapshot(r.Context())
			if err != nil {
				return
			}
			if snapshot.Cursor != cursor {
				if err = send("state_changed", snapshot, snapshot.Cursor); err != nil {
					return
				}
				cursor = snapshot.Cursor
			}
		case <-heartbeat.C:
			_ = controller.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err = fmt.Fprintf(w, ": heartbeat %d\n\n", time.Now().UnixMilli()); err != nil {
				return
			}
			if err = controller.Flush(); err != nil {
				return
			}
		}
	}
}

type pendingApproval struct {
	XID             string          `json:"xid"`
	SessionID       string          `json:"session_id"`
	BranchID        int64           `json:"branch_id"`
	ToolName        string          `json:"tool_name"`
	StepIndex       int32           `json:"step_index"`
	ForwardArgs     json.RawMessage `json:"forward_args"`
	CreatedAtUnixMS int64           `json:"created_at_unix_ms"`
}

func (s *server) pending(w http.ResponseWriter, r *http.Request) {
	approvals := make([]pendingApproval, 0)
	err := s.c.Store.View(func(tx *bolt.Tx) error {
		controls := map[string]*store.BranchControlRecord{}
		if err := tx.Bucket([]byte(store.BucketBranchControl)).ForEach(func(_, value []byte) error {
			if err := r.Context().Err(); err != nil {
				return err
			}
			var control store.BranchControlRecord
			if err := json.Unmarshal(value, &control); err != nil {
				return err
			}
			if control.Level == taxonomy.L3DeferredTCC && control.Status == taxonomy.StatusAwaitingApproval {
				controls[store.BranchIDKey(control.XID, control.BranchID)] = &control
			}
			return nil
		}); err != nil {
			return err
		}
		return tx.Bucket([]byte(store.BucketStagedActions)).ForEach(func(key, value []byte) error {
			control := controls[string(key)]
			if control == nil {
				return nil
			}
			var stage store.StagedActionRecord
			if err := json.Unmarshal(value, &stage); err != nil {
				return err
			}
			if !stage.RequireHumanApproval || stage.Approved || stage.Rejected {
				return nil
			}
			var global tc.GlobalSession
			if err := store.GetJSONTx(tx, store.BucketGlobalSessions, stage.XID, &global); err != nil {
				return err
			}
			if global.Status != tc.StatusAwaitingApproval || global.Decision != "" {
				return nil
			}
			payload, err := s.c.Store.DecryptPayload(stage.Ciphertext, stage.Nonce)
			if err != nil {
				return err
			}
			if !json.Valid(payload) {
				return errors.New("staged arguments are not valid JSON")
			}
			approvals = append(approvals, pendingApproval{XID: stage.XID, SessionID: stage.SessionID, BranchID: stage.BranchID, ToolName: stage.ToolName, StepIndex: control.StepIndex, ForwardArgs: json.RawMessage(payload), CreatedAtUnixMS: stage.CreatedAtUnixMs})
			return nil
		})
	})
	if err != nil {
		reportError(w, err)
		return
	}
	sort.Slice(approvals, func(i, j int) bool { return approvals[i].BranchID < approvals[j].BranchID })
	writeJSON(w, http.StatusOK, map[string]any{"approvals": approvals})
}

func (s *server) resolve(w http.ResponseWriter, r *http.Request) {
	var request struct {
		XID      string `json:"xid"`
		BranchID int64  `json:"branch_id"`
		Approved *bool  `json:"approved"`
		Approver string `json:"approver"`
		Comment  string `json:"comment"`
	}
	if !decodeJSON(w, r, &request) {
		return
	}
	if strings.TrimSpace(request.XID) == "" || request.BranchID <= 0 || request.Approved == nil || strings.TrimSpace(request.Approver) == "" {
		writeError(w, http.StatusBadRequest, "approval requires xid, positive branch_id, approved, and approver")
		return
	}
	response, err := s.c.ResolveStagedApproval(r.Context(), &pb.ResolveApprovalRequest{Xid: request.XID, BranchId: request.BranchID, Approved: *request.Approved, Approver: strings.TrimSpace(request.Approver), Comment: request.Comment})
	if err != nil {
		reportError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *server) dlq(w http.ResponseWriter, r *http.Request) {
	if err := r.Context().Err(); err != nil {
		reportError(w, err)
		return
	}
	values, err := s.c.Store.ListJSON(store.BucketDLQ)
	if err != nil {
		reportError(w, err)
		return
	}
	branches := make([]*store.DLQRecord, 0, len(values))
	for _, value := range values {
		var record store.DLQRecord
		if err := json.Unmarshal(value, &record); err != nil {
			reportError(w, err)
			return
		}
		branches = append(branches, &record)
	}
	sort.Slice(branches, func(i, j int) bool { return branches[i].CreatedAtUnixMs > branches[j].CreatedAtUnixMs })
	writeJSON(w, http.StatusOK, map[string]any{"branches": branches})
}

func (s *server) replay(w http.ResponseWriter, r *http.Request) {
	var request pb.ReplayDLQRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	if strings.TrimSpace(request.Xid) == "" || request.BranchId <= 0 {
		writeError(w, http.StatusBadRequest, "replay requires xid and positive branch_id")
		return
	}
	if request.OverrideCompensateArgsJson != "" {
		var args map[string]json.RawMessage
		if err := json.Unmarshal([]byte(request.OverrideCompensateArgsJson), &args); err != nil || args == nil {
			writeError(w, http.StatusBadRequest, "override_compensate_args_json must contain a JSON object")
			return
		}
	}
	response, err := s.c.ReplayDeadLetterBranch(r.Context(), &request)
	if err != nil {
		reportError(w, err)
		return
	}
	if !response.ReplayedSuccessfully {
		writeJSON(w, http.StatusConflict, map[string]any{"error": response.ErrorMessage, "replayed_successfully": false, "error_message": response.ErrorMessage})
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	nonceBytes := make([]byte, 18)
	if _, err := rand.Read(nonceBytes); err != nil {
		reportError(w, err)
		return
	}
	nonce := base64.RawStdEncoding.EncodeToString(nonceBytes)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, strings.ReplaceAll(indexHTML, "__CSP_NONCE__", nonce))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
func reportError(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, tc.ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, coordinator.ErrOwnership):
		code = http.StatusForbidden
	case errors.Is(err, tc.ErrClosed):
		code = http.StatusServiceUnavailable
	case errors.Is(err, context.DeadlineExceeded):
		code = http.StatusGatewayTimeout
	case errors.Is(err, context.Canceled):
		code = http.StatusRequestTimeout
	case errors.Is(err, tc.ErrInvalidState), errors.Is(err, tc.ErrValidationRejected), errors.Is(err, tc.ErrPending), errors.Is(err, tc.ErrAwaitingApproval), errors.Is(err, store.ErrInvalidTransition), errors.Is(err, rm.ErrApprovalAlreadyResolved), errors.Is(err, rm.ErrApprovalRejected), errors.Is(err, policy.ErrPolicyViolation), errors.Is(err, policy.ErrContinuityViolation):
		code = http.StatusConflict
	}
	writeError(w, code, err.Error())
}
