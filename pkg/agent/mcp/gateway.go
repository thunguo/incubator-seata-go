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

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"text/template"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"

	"seata.apache.org/seata-go/v2/pkg/agent/celutil"
	"seata.apache.org/seata-go/v2/pkg/agent/coordinator"
	pb "seata.apache.org/seata-go/v2/pkg/agent/grpcserver/pb"
	"seata.apache.org/seata-go/v2/pkg/agent/rm"
	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
	"seata.apache.org/seata-go/v2/pkg/agent/tc"
)

const bucketMCPClients = "agent_mcp_clients"

type clientRecord struct {
	Token       string   `json:"token"`
	UpstreamID  string   `json:"upstream_id"`
	XID         string   `json:"xid,omitempty"`
	NextStep    int32    `json:"next_step"`
	Pending     bool     `json:"pending"`
	Taints      []string `json:"taints,omitempty"`
	Version     string   `json:"version"`
	Initialized bool     `json:"initialized"`
}

type gatewayClient struct {
	mu sync.Mutex
	clientRecord
}

type Gateway struct {
	coordinator *coordinator.Coordinator
	manifest    *Manifest
	upstream    Upstream
	dispatcher  *rm.CallbackDispatcher
	sessionID   string
	allowed     map[string]bool
	clientsMu   sync.Mutex
	clients     map[string]*gatewayClient
	streamsMu   sync.Mutex
	streams     map[string]chan []byte
	unregister  map[string]func()
	ctx         context.Context
	cancel      context.CancelFunc
	closeOnce   sync.Once
}

func NewGateway(c *coordinator.Coordinator, d *rm.CallbackDispatcher, manifest *Manifest, upstream Upstream) (*Gateway, error) {
	if c == nil || c.Store == nil || d == nil || manifest == nil || upstream == nil {
		return nil, errors.New("MCP gateway requires coordinator, dispatcher, manifest and upstream")
	}
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	for name, cfg := range manifest.Tools {
		var err error
		if cfg.CompensateArgCEL, err = sagaExpressions(cfg.CompensateArgCEL); err != nil {
			return nil, err
		}
		if cfg.BeforeProbeArgCEL, err = sagaExpressions(cfg.BeforeProbeArgCEL); err != nil {
			return nil, err
		}
		if cfg.ResourceIDExtractorCEL, err = sagaExpression(cfg.ResourceIDExtractorCEL); err != nil {
			return nil, err
		}
		manifest.Tools[name] = cfg
	}
	if err := c.Store.Update(func(tx *bolt.Tx) error { _, err := tx.CreateBucketIfNotExists([]byte(bucketMCPClients)); return err }); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &Gateway{coordinator: c, manifest: manifest, upstream: upstream, dispatcher: d, sessionID: "mcp:" + manifest.Upstream.ID, clients: make(map[string]*gatewayClient), streams: make(map[string]chan []byte), allowed: make(map[string]bool), unregister: make(map[string]func()), ctx: ctx, cancel: cancel}
	for name, cfg := range manifest.Tools {
		g.allowed[name] = true
		if cfg.CompensateTool != "" {
			g.allowed[cfg.CompensateTool] = true
		}
		if cfg.BeforeProbeTool != "" {
			g.allowed[cfg.BeforeProbeTool] = true
		}
	}
	values, err := c.Store.ListJSON(bucketMCPClients)
	if err != nil {
		cancel()
		return nil, err
	}
	for _, raw := range values {
		var record clientRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			_ = g.Close()
			return nil, err
		}
		if record.UpstreamID == manifest.Upstream.ID {
			if _, err := g.client(record.Token, false); err != nil {
				_ = g.Close()
				return nil, err
			}
		}
	}
	return g, nil
}

func (g *Gateway) Close() error {
	var err error
	g.closeOnce.Do(func() {
		g.cancel()
		g.clientsMu.Lock()
		for _, unregister := range g.unregister {
			unregister()
		}
		g.clientsMu.Unlock()
		err = g.upstream.Close()
	})
	return err
}

func (g *Gateway) callback(ctx context.Context, cmd *pb.SidecarCallbackCommand) (*pb.WorkerCallbackResponse, error) {
	session, err := g.coordinator.Store.GetSession(cmd.Xid)
	if err != nil || session.SessionID != cmd.SessionId || session.Metadata["mcp_upstream"] != g.manifest.Upstream.ID || !g.allowed[cmd.TargetFunctionName] {
		return nil, errors.New("MCP callback target is not declared in the manifest")
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(cmd.ArgsJson), &args); err != nil {
		return nil, err
	}
	result, err := g.upstream.Call(ctx, "tools/call", map[string]any{"name": cmd.TargetFunctionName, "arguments": args, "_meta": map[string]any{"seata/command_id": cmd.CommandId, "seata/xid": cmd.Xid, "seata/branch_id": cmd.BranchId}})
	if err != nil {
		return nil, err
	}
	failed := resultIsError(result)
	response := &pb.WorkerCallbackResponse{WorkerSessionId: cmd.SessionId, CommandId: cmd.CommandId, Xid: cmd.Xid, BranchId: cmd.BranchId, Success: !failed, ResultJson: string(result)}
	if failed {
		response.ErrorMessage = "upstream MCP tool returned isError"
	}
	return response, nil
}

func (g *Gateway) client(token string, create bool) (*gatewayClient, error) {
	g.clientsMu.Lock()
	defer g.clientsMu.Unlock()
	if token == "" {
		if !create {
			return nil, errors.New("MCP session is required")
		}
		token = uuid.NewString()
		c := &gatewayClient{clientRecord: clientRecord{Token: token, UpstreamID: g.manifest.Upstream.ID}}
		if err := g.save(c); err != nil {
			return nil, err
		}
		if err := g.registerClient(c); err != nil {
			return nil, err
		}
		g.clients[token] = c
		return c, nil
	}
	if len(token) > 128 {
		return nil, errors.New("invalid MCP session")
	}
	if c := g.clients[token]; c != nil {
		return c, nil
	}
	var record clientRecord
	if err := g.coordinator.Store.GetJSON(bucketMCPClients, token, &record); err != nil {
		return nil, errors.New("MCP session does not exist")
	}
	if record.Token != token || record.UpstreamID != g.manifest.Upstream.ID {
		return nil, errors.New("MCP session ownership mismatch")
	}
	// Recover the small crash window between Begin's durable metadata and the
	// ownership-reference write. Terminal transactions cannot be adopted again.
	if record.XID == "" {
		globals, err := g.coordinator.TC.List(g.ctx)
		if err != nil {
			return nil, err
		}
		for _, global := range globals {
			if global.Status == tc.StatusCommitted || global.Status == tc.StatusRollbacked {
				continue
			}
			session, err := g.coordinator.Store.GetSession(global.XID)
			if err == nil && session.Metadata["mcp_owner"] == token && session.Metadata["mcp_upstream"] == record.UpstreamID {
				record.XID = global.XID
				record.Pending = true
			}
		}
	}
	c := &gatewayClient{clientRecord: record}
	if err := g.registerClient(c); err != nil {
		return nil, err
	}
	g.clients[token] = c
	return c, nil
}

func (g *Gateway) workerSession(token string) string { return g.sessionID + ":" + token }

// Called under clientsMu. The upstream ID and persisted client token make the
// callback session stable across daemon restarts and isolate independent clients.
func (g *Gateway) registerClient(c *gatewayClient) error {
	unregister, err := g.dispatcher.RegisterLocalExecutor(g.workerSession(c.Token), g.callback)
	if err != nil {
		return err
	}
	g.unregister[c.Token] = unregister
	return nil
}

func (g *Gateway) save(c *gatewayClient) error {
	return g.coordinator.Store.PutJSON(bucketMCPClients, c.Token, &c.clientRecord)
}

func (g *Gateway) process(ctx context.Context, token string, raw []byte) ([]byte, string) {
	select {
	case <-g.ctx.Done():
		out, _ := json.Marshal(rpcMessage{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &RPCError{Code: -32000, Message: "MCP gateway is closed"}})
		return out, token
	default:
	}
	var msg rpcMessage
	if len(raw) > MaxMessageBytes || json.Unmarshal(raw, &msg) != nil || msg.JSONRPC != "2.0" || msg.Method == "" {
		out, _ := json.Marshal(rpcMessage{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &RPCError{Code: -32600, Message: "invalid JSON-RPC request"}})
		return out, token
	}
	var result json.RawMessage
	var callErr error
	if msg.Method == "initialize" {
		var args struct {
			ProtocolVersion string `json:"protocolVersion"`
			Meta            struct {
				SeataSession string `json:"seataSession"`
			} `json:"_meta"`
		}
		if err := json.Unmarshal(msg.Params, &args); err != nil || !supportedProtocol(args.ProtocolVersion) {
			callErr = &RPCError{Code: -32602, Message: "unsupported MCP protocol version"}
		} else if token != "" && args.Meta.SeataSession != "" && token != args.Meta.SeataSession {
			callErr = errors.New("MCP resume token does not match transport session")
		} else {
			if args.Meta.SeataSession != "" {
				token = args.Meta.SeataSession
			}
			c, err := g.client(token, true)
			if err != nil {
				callErr = err
			} else {
				c.mu.Lock()
				c.Version, c.Initialized = args.ProtocolVersion, true
				callErr = g.save(c)
				token = c.Token
				c.mu.Unlock()
				result, _ = json.Marshal(map[string]any{"protocolVersion": args.ProtocolVersion, "capabilities": map[string]any{"tools": map[string]bool{"listChanged": false}}, "serverInfo": map[string]string{"name": "seata-agent-gateway", "version": "1.0.0"}, "_meta": map[string]string{"seataSession": token}})
			}
		}
	} else if msg.Method == "notifications/initialized" || msg.Method == "notifications/cancelled" {
		return nil, token
	} else if !hasID(msg.ID) {
		// Mutations are never accepted as notifications without a response channel.
		return nil, token
	} else {
		c, err := g.client(token, false)
		if err != nil {
			callErr = err
		} else {
			c.mu.Lock()
			if !c.Initialized {
				callErr = errors.New("MCP session has not initialized")
			} else {
				result, callErr = g.request(ctx, c, msg.Method, msg.Params)
			}
			c.mu.Unlock()
		}
	}
	if !hasID(msg.ID) {
		return nil, token
	}
	response := rpcMessage{JSONRPC: "2.0", ID: msg.ID, Result: result}
	if callErr != nil {
		var rpcErr *RPCError
		if !errors.As(callErr, &rpcErr) {
			rpcErr = &RPCError{Code: -32000, Message: callErr.Error()}
		}
		response.Error, response.Result = rpcErr, nil
	}
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > MaxMessageBytes {
		encoded, _ = json.Marshal(rpcMessage{JSONRPC: "2.0", ID: msg.ID, Error: &RPCError{Code: -32000, Message: "MCP response exceeds size limit"}})
	}
	return encoded, token
}

func (g *Gateway) request(ctx context.Context, c *gatewayClient, method string, params json.RawMessage) (json.RawMessage, error) {
	switch method {
	case "ping":
		return json.RawMessage(`{}`), nil
	case "tools/list":
		return g.listTools(ctx, params)
	case "tools/call":
		var args struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
			Meta      map[string]any `json:"_meta"`
		}
		if err := json.Unmarshal(params, &args); err != nil || args.Name == "" {
			return nil, &RPCError{Code: -32602, Message: "invalid tools/call parameters"}
		}
		if args.Arguments == nil {
			args.Arguments = map[string]any{}
		}
		switch args.Name {
		case "seata_begin_tx", "seata_commit_tx", "seata_rollback_tx":
			return g.control(ctx, c, args.Name, args.Arguments)
		default:
			cfg, exists := g.manifest.Tools[args.Name]
			if !exists {
				return nil, &RPCError{Code: -32602, Message: "tool is not classified in the Seata manifest"}
			}
			return g.tool(ctx, c, args.Name, args.Arguments, args.Meta, cfg)
		}
	default:
		return nil, &RPCError{Code: -32601, Message: "MCP method is not supported"}
	}
}

func toolResult(value any) (json.RawMessage, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var object map[string]any
	if json.Unmarshal(encoded, &object) != nil || object == nil {
		object = map[string]any{"value": value}
	}
	return json.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": string(encoded)}}, "structuredContent": object})
}

func (g *Gateway) control(ctx context.Context, c *gatewayClient, name string, args map[string]any) (json.RawMessage, error) {
	if requested, _ := args["xid"].(string); requested != "" && requested != c.XID {
		return nil, errors.New("transaction belongs to another MCP client")
	}
	switch name {
	case "seata_begin_tx":
		if c.XID != "" {
			return nil, errors.New("MCP client already has an active transaction")
		}
		name, _ := args["name"].(string)
		timeout, _ := args["timeout_ms"].(float64)
		if timeout < 0 || timeout > math.MaxInt32 || math.Trunc(timeout) != timeout {
			return nil, errors.New("invalid transaction timeout")
		}
		response, err := g.coordinator.BeginTransaction(ctx, &pb.BeginTransactionRequest{SessionId: g.workerSession(c.Token), TransactionName: name, TimeoutMs: int32(timeout), Metadata: map[string]string{"mcp_owner": c.Token, "mcp_upstream": g.manifest.Upstream.ID}})
		if err != nil {
			return nil, err
		}
		c.XID, c.NextStep, c.Pending = response.Xid, 0, false
		if err := g.save(c); err != nil {
			return nil, err
		}
		if err := g.coordinator.Store.AddSessionTaints(c.XID, c.Taints); err != nil {
			return nil, err
		}
		return toolResult(response)
	case "seata_commit_tx":
		if c.XID == "" || c.Pending {
			return nil, errors.New("no committable transaction; a tool outcome may be unresolved")
		}
		final, _ := args["final_response"].(string)
		response, err := g.coordinator.CommitTransaction(ctx, &pb.CommitTransactionRequest{Xid: c.XID, FinalAgentResponse: final})
		if err != nil {
			return nil, err
		}
		if response.Committed || response.AutoRolledBack {
			c.XID, c.Pending = "", false
			if err := g.save(c); err != nil {
				return nil, err
			}
		}
		return toolResult(response)
	default:
		if c.XID == "" {
			return nil, errors.New("MCP client has no active transaction")
		}
		reason, _ := args["reason"].(string)
		response, err := g.coordinator.RollbackTransaction(ctx, &pb.RollbackTransactionRequest{Xid: c.XID, AbortReason: reason})
		if err != nil {
			return nil, err
		}
		if response.RolledBack {
			c.XID, c.Pending = "", false
			if err := g.save(c); err != nil {
				return nil, err
			}
		}
		return toolResult(response)
	}
}

func (g *Gateway) tool(ctx context.Context, c *gatewayClient, name string, args, meta map[string]any, cfg ToolConfig) (json.RawMessage, error) {
	level, err := cfg.SideEffectLevel()
	if err != nil {
		return nil, err
	}
	if c.Pending {
		return nil, errors.New("previous tool outcome is unresolved; automatic mutation retries are disabled")
	}
	if c.XID == "" {
		if level != taxonomy.L0ReadOnly {
			return nil, errors.New("mutating tools require seata_begin_tx")
		}
		result, err := g.upstream.Call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
		if err == nil {
			c.Taints = appendUnique(c.Taints, cfg.Taints...)
			err = g.save(c)
		}
		return result, err
	}
	if c.NextStep == math.MaxInt32 {
		return nil, errors.New("MCP transaction step sequence exhausted")
	}
	step := c.NextStep
	c.NextStep++
	c.Pending = true
	if err := g.save(c); err != nil {
		return nil, err
	}
	authorized := false
	defer func() {
		if !authorized && c.Pending {
			c.Pending = false
			_ = g.save(c)
		}
	}()
	if level == taxonomy.L1SQLAT {
		authorized = true
		return g.sql(ctx, c, step, args, cfg)
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	lockKey, err := renderTemplate(cfg.LockKeyTemplate, args)
	if err != nil {
		return nil, err
	}
	workspace, err := renderTemplate(cfg.WorkspaceTemplate, args)
	if err != nil {
		return nil, err
	}
	if err := validateWrappedWorkspacePaths(workspace, args, cfg.FilePathArgs); err != nil {
		return nil, err
	}
	key := fmt.Sprintf("mcp:%s:%d", c.Token, step)
	pre, err := g.coordinator.InterceptToolPreExecute(ctx, &pb.ToolPreExecuteRequest{Xid: c.XID, SessionId: g.workerSession(c.Token), StepIndex: step, ToolName: name, Level: pb.SideEffectLevel(level), IdempotencyKey: key, ForwardArgsJson: string(encoded), CompensateToolName: cfg.CompensateTool, CompensateArgCel: cfg.CompensateArgCEL, BeforeProbeToolName: cfg.BeforeProbeTool, BeforeProbeArgCel: cfg.BeforeProbeArgCEL, ResourceIdExtractorCel: cfg.ResourceIDExtractorCEL, LockKey: lockKey, WorkspaceDir: workspace, RequireHumanApproval: cfg.RequireHumanApproval, TaintTags: cfg.Taints})
	if err != nil {
		c.Pending = false
		_ = g.save(c)
		return nil, err
	}
	switch pre.Decision {
	case pb.PreExecuteDecision_PRE_EXECUTE_DECISION_STAGED_MOCK:
		c.Pending = false
		if err := g.save(c); err != nil {
			return nil, err
		}
		receipt, err := mcpStagedReceipt(pre.MockOrCachedResultJson, pre.BranchId)
		if err != nil {
			return nil, err
		}
		return toolResult(receipt)
	case pb.PreExecuteDecision_PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT:
		c.Pending = false
		if err := g.save(c); err != nil {
			return nil, err
		}
		return json.RawMessage(pre.MockOrCachedResultJson), nil
	case pb.PreExecuteDecision_PRE_EXECUTE_DECISION_PROCEED:
		authorized = true
	default:
		c.Pending = false
		_ = g.save(c)
		return nil, errors.New(pre.DenyReason)
	}
	if meta == nil {
		meta = map[string]any{}
	}
	meta["seata/command_id"], meta["seata/xid"], meta["seata/branch_id"] = key, c.XID, pre.BranchId
	result, callErr := g.upstream.Call(ctx, "tools/call", map[string]any{"name": name, "arguments": args, "_meta": meta})
	var unknown *OutcomeUnknownError
	if errors.As(callErr, &unknown) {
		return nil, callErr
	}
	failed := callErr != nil || resultIsError(result)
	message := ""
	if callErr != nil {
		message = callErr.Error()
		result, _ = json.Marshal(map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": message}}})
	} else if failed {
		message = "upstream MCP tool returned isError"
	}
	post, err := g.coordinator.ReportToolPostExecute(ctx, &pb.ToolPostExecuteRequest{Xid: c.XID, BranchId: pre.BranchId, IdempotencyKey: key, ExecutionSucceeded: !failed, ForwardResultJson: string(result), ErrorMessage: message, OutputTaintTags: cfg.Taints})
	if err != nil {
		return nil, &OutcomeUnknownError{Cause: err}
	}
	c.Pending = false
	c.Taints = appendUnique(c.Taints, cfg.Taints...)
	if err := g.save(c); err != nil {
		return nil, err
	}
	if post.TriggerImmediateRollback && !failed {
		return nil, errors.New(post.PolicyViolationReason)
	}
	return result, nil
}

func (g *Gateway) sql(ctx context.Context, c *gatewayClient, step int32, args map[string]any, cfg ToolConfig) (json.RawMessage, error) {
	dispatched := false
	defer func() {
		if !dispatched {
			c.Pending = false
			_ = g.save(c)
		}
	}()
	statement, err := evaluateCEL(ctx, cfg.SQL.StatementCEL, args)
	if err != nil {
		return nil, err
	}
	text, ok := statement.(string)
	if !ok || text == "" {
		return nil, errors.New("SQL statement CEL must return a nonempty string")
	}
	var binds []string
	for _, expression := range cfg.SQL.BindArgsCEL {
		value, err := evaluateCEL(ctx, expression, args)
		if err != nil {
			return nil, err
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		binds = append(binds, string(encoded))
	}
	dispatched = true
	response, err := g.coordinator.ExecuteTransactionalSQL(ctx, &pb.TransactionalSQLRequest{Xid: c.XID, SessionId: g.workerSession(c.Token), StepIndex: step, DsnName: cfg.SQL.DSNName, SqlStatement: text, BindArgsJson: binds, IsQuery: cfg.SQL.IsQuery})
	if err != nil {
		return nil, err
	}
	c.Pending = false
	if err := g.save(c); err != nil {
		return nil, err
	}
	return toolResult(response)
}

func evaluateCEL(ctx context.Context, expression string, args map[string]any) (any, error) {
	env, err := cel.NewEnv(cel.Variable("args", cel.DynType))
	if err != nil {
		return nil, err
	}
	ast, issues := env.Compile(expression)
	if issues.Err() != nil {
		return nil, issues.Err()
	}
	program, err := env.Program(ast, cel.CostLimit(100000))
	if err != nil {
		return nil, err
	}
	value, _, err := program.ContextEval(ctx, map[string]any{"args": args})
	if err != nil {
		return nil, err
	}
	if types.IsError(value) || types.IsUnknown(value) {
		return nil, errors.New("CEL mapping did not produce a deterministic value")
	}
	return celutil.JSONValue(value)
}

func renderTemplate(source string, args map[string]any) (string, error) {
	if source == "" {
		return "", nil
	}
	t, err := template.New("manifest").Option("missingkey=error").Parse(source)
	if err != nil {
		return "", err
	}
	var out boundedBuffer
	if err := t.Execute(&out, map[string]any{"args": args}); err != nil {
		return "", err
	}
	if out.Len() > MaxMessageBytes || strings.ContainsRune(out.String(), '\x00') {
		return "", errors.New("manifest template produced invalid output")
	}
	return out.String(), nil
}

type boundedBuffer struct{ bytes.Buffer }

func (b *boundedBuffer) Write(data []byte) (int, error) {
	if b.Len()+len(data) > MaxMessageBytes {
		return 0, errors.New("manifest template output exceeds size limit")
	}
	return b.Buffer.Write(data)
}

func (b *boundedBuffer) WriteString(value string) (int, error) { return b.Write([]byte(value)) }

func appendUnique(values []string, extra ...string) []string {
	for _, value := range extra {
		found := false
		for _, existing := range values {
			found = found || existing == value
		}
		if !found {
			values = append(values, value)
		}
	}
	return values
}

func resultIsError(result json.RawMessage) bool {
	var parsed struct {
		IsError bool `json:"isError"`
	}
	return json.Unmarshal(result, &parsed) == nil && parsed.IsError
}

func (g *Gateway) listTools(ctx context.Context, params json.RawMessage) (json.RawMessage, error) {
	var arguments any = map[string]any{}
	if len(params) != 0 {
		if err := json.Unmarshal(params, &arguments); err != nil {
			return nil, err
		}
	}
	result, err := g.upstream.Call(ctx, "tools/list", arguments)
	if err != nil {
		return nil, err
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(result, &object); err != nil {
		return nil, err
	}
	var discovered []map[string]any
	if err := json.Unmarshal(object["tools"], &discovered); err != nil {
		return nil, err
	}
	tools := make([]map[string]any, 0, len(discovered)+3)
	seen := make(map[string]bool)
	for _, tool := range discovered {
		name, _ := tool["name"].(string)
		if cfg, exists := g.manifest.Tools[name]; exists {
			seen[name] = true
			level, _ := cfg.SideEffectLevel()
			annotations, _ := tool["annotations"].(map[string]any)
			if annotations == nil {
				annotations = map[string]any{}
			}
			annotations["readOnlyHint"] = level == taxonomy.L0ReadOnly
			tool["annotations"] = annotations
			tools = append(tools, tool)
		}
	}
	var virtual []string
	for name, cfg := range g.manifest.Tools {
		level, _ := cfg.SideEffectLevel()
		if !seen[name] && level == taxonomy.L1SQLAT {
			virtual = append(virtual, name)
		}
	}
	sort.Strings(virtual)
	for _, name := range virtual {
		tools = append(tools, map[string]any{"name": name, "description": "Execute declared SQL through Seata AT.", "inputSchema": map[string]string{"type": "object"}})
	}
	for _, name := range []string{"seata_begin_tx", "seata_commit_tx", "seata_rollback_tx"} {
		tools = append(tools, map[string]any{"name": name, "description": "Control this MCP client's Seata transaction.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"xid": map[string]string{"type": "string"}, "name": map[string]string{"type": "string"}, "reason": map[string]string{"type": "string"}, "final_response": map[string]string{"type": "string"}, "timeout_ms": map[string]string{"type": "integer"}}, "additionalProperties": false}})
	}
	object["tools"], err = json.Marshal(tools)
	if err != nil {
		return nil, err
	}
	return json.Marshal(object)
}

func (g *Gateway) ServeStdio(ctx context.Context, reader io.Reader, writer io.Writer) error {
	var writeMu sync.Mutex
	var calls sync.WaitGroup
	var token string
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), MaxMessageBytes)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := append([]byte(nil), scanner.Bytes()...)
		var msg rpcMessage
		_ = json.Unmarshal(line, &msg)
		if msg.Method == "initialize" {
			response, next := g.process(ctx, token, line)
			token = next
			writeMu.Lock()
			_, err := writer.Write(append(response, '\n'))
			writeMu.Unlock()
			if err != nil {
				return err
			}
			continue
		}
		calls.Add(1)
		go func(token string) {
			defer calls.Done()
			response, _ := g.process(ctx, token, line)
			if response == nil {
				return
			}
			writeMu.Lock()
			_, _ = writer.Write(append(response, '\n'))
			writeMu.Unlock()
		}(token)
	}
	calls.Wait()
	return scanner.Err()
}
