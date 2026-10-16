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

package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

const maxDiscoveredTools = 2048

type upstreamRoute struct{ server, name string }

// MultiUpstream presents all servers to one transaction gateway. Routing is
// explicit and never derives a physical server from ambiguous string prefixes.
type MultiUpstream struct {
	servers   map[string]Upstream
	order     []string
	mu        sync.RWMutex
	routes    map[string]upstreamRoute
	closeOnce sync.Once
	closeErr  error
}

func namespacedToolName(server, name string) string {
	combined := server + "__" + name
	compatible := len(combined) <= 64
	for _, c := range combined {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			compatible = false
			break
		}
	}
	if compatible {
		return combined
	}
	digest := sha256.Sum256([]byte(combined))
	suffix := "tool"
	base := strings.ToLower(name)
	for _, separator := range []string{"__", ":", "."} {
		if i := strings.LastIndex(base, separator); i >= 0 {
			base = base[i+len(separator):]
		}
	}
	switch base {
	case "exec_shell", "execute_shell", "run_shell", "exec_command", "execute_command", "run_command", "run_terminal_command", "bash", "shell":
		suffix = base
	}
	prefix := strings.ReplaceAll(server, ".", "_")
	limit := 64 - 1 - 32 - 2 - len(suffix)
	if len(prefix) > limit {
		prefix = prefix[:limit]
	}
	return fmt.Sprintf("%s_%x__%s", prefix, digest[:16], suffix)
}

// StartUpstream starts a version-1 transport or a version-2 aggregate. Discovery
// happens without invoking tools; partial startup closes every owned connection.
func StartUpstream(ctx context.Context, manifest *Manifest, stderr io.Writer) (Upstream, error) {
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	start := func(cfg UpstreamConfig) (Upstream, error) {
		if cfg.Transport == "stdio" {
			return StartStdioClient(ctx, cfg, stderr)
		}
		return NewHTTPClient(ctx, cfg, nil)
	}
	if manifest.Version == 1 {
		return start(manifest.Upstream)
	}
	aggregate := &MultiUpstream{servers: make(map[string]Upstream), routes: make(map[string]upstreamRoute)}
	for _, cfg := range manifest.Upstreams {
		client, err := start(cfg)
		if err != nil {
			_ = aggregate.Close()
			return nil, fmt.Errorf("initialize aggregate server %q: %w", cfg.ID, err)
		}
		aggregate.servers[cfg.ID] = client
		aggregate.order = append(aggregate.order, cfg.ID)
	}
	sort.Strings(aggregate.order)
	if _, err := aggregate.list(ctx); err != nil {
		_ = aggregate.Close()
		return nil, err
	}
	return aggregate, nil
}

func discoverTools(ctx context.Context, upstream Upstream) ([]map[string]any, error) {
	var tools []map[string]any
	cursors := map[string]bool{}
	seen := map[string]bool{}
	cursor := ""
	budget := 0
	for page := 0; page < 128; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		result, err := upstream.Call(ctx, "tools/list", params)
		if err != nil {
			return nil, err
		}
		budget += len(result)
		if budget > MaxMessageBytes {
			return nil, errors.New("MCP paginated discovery exceeds aggregate byte limit")
		}
		var object struct {
			Tools      []map[string]any `json:"tools"`
			NextCursor string           `json:"nextCursor"`
		}
		if err := json.Unmarshal(result, &object); err != nil || object.Tools == nil {
			return nil, errors.New("MCP tools/list returned invalid tools")
		}
		for _, tool := range object.Tools {
			name, ok := tool["name"].(string)
			if !ok || !validDiscoveredToolName(name) || seen[name] {
				return nil, errors.New("MCP discovery returned an invalid or duplicate tool name")
			}
			if _, ok := tool["inputSchema"].(map[string]any); !ok {
				return nil, errors.New("MCP discovery omitted tool inputSchema")
			}
			seen[name] = true
			tools = append(tools, tool)
			if len(tools) > maxDiscoveredTools {
				return nil, errors.New("MCP discovery exceeds tool limit")
			}
		}
		if object.NextCursor == "" {
			return tools, nil
		}
		if cursors[object.NextCursor] {
			return nil, errors.New("MCP discovery repeated a pagination cursor")
		}
		cursors[object.NextCursor] = true
		cursor = object.NextCursor
	}
	return nil, errors.New("MCP discovery exceeds pagination limit")
}

func validDiscoveredToolName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for _, c := range name {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func (m *MultiUpstream) list(ctx context.Context) (json.RawMessage, error) {
	var tools []map[string]any
	routes := make(map[string]upstreamRoute)
	budget := 0
	for _, id := range m.order {
		discovered, err := discoverTools(ctx, m.servers[id])
		if err != nil {
			return nil, fmt.Errorf("discover aggregate server %q: %w", id, err)
		}
		for _, tool := range discovered {
			original := tool["name"].(string)
			name := namespacedToolName(id, original)
			if _, exists := routes[name]; exists {
				return nil, errors.New("aggregate tool namespace collision")
			}
			routes[name] = upstreamRoute{server: id, name: original}
			tool["name"] = name
			encoded, err := json.Marshal(tool)
			if err != nil {
				return nil, err
			}
			budget += len(encoded) + 1
			if budget > MaxMessageBytes-64 {
				return nil, errors.New("aggregate tool metadata exceeds byte limit")
			}
			tools = append(tools, tool)
			if len(tools) > maxDiscoveredTools {
				return nil, errors.New("aggregate exceeds tool limit")
			}
		}
	}
	m.mu.Lock()
	for name, route := range routes {
		if previous, exists := m.routes[name]; exists && previous != route {
			m.mu.Unlock()
			return nil, errors.New("aggregate route identity changed")
		}
		m.routes[name] = route
	}
	m.mu.Unlock()
	result, err := json.Marshal(map[string]any{"tools": tools})
	if len(result) > MaxMessageBytes {
		return nil, errors.New("aggregate tool list exceeds message limit")
	}
	return result, err
}

func (m *MultiUpstream) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch method {
	case "ping":
		return json.RawMessage(`{}`), nil
	case "tools/list":
		encoded, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		var object map[string]any
		if json.Unmarshal(encoded, &object) != nil {
			return nil, &RPCError{Code: -32602, Message: "invalid aggregate list parameters"}
		}
		if cursor, exists := object["cursor"]; exists && cursor != "" && cursor != nil {
			return nil, &RPCError{Code: -32602, Message: "aggregate list does not expose per-server pagination cursors"}
		}
		return m.list(ctx)
	case "tools/call":
		encoded, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(encoded, &object) != nil {
			return nil, &RPCError{Code: -32602, Message: "invalid aggregate tool parameters"}
		}
		var name string
		if json.Unmarshal(object["name"], &name) != nil {
			return nil, &RPCError{Code: -32602, Message: "aggregate tool name is required"}
		}
		m.mu.RLock()
		route, exists := m.routes[name]
		m.mu.RUnlock()
		if !exists {
			return nil, &RPCError{Code: -32602, Message: "tool is not discovered in aggregate gateway"}
		}
		object["name"], _ = json.Marshal(route.name)
		// Exactly one physical request is sent. Unknown outcomes are propagated
		// to the existing durable callback fence without cross-server retries.
		return m.servers[route.server].Call(ctx, method, object)
	default:
		return nil, &RPCError{Code: -32601, Message: "aggregate method is not supported"}
	}
}
func (m *MultiUpstream) Notify(ctx context.Context, method string, params any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch method {
	case "notifications/initialized", "notifications/cancelled":
		return nil
	default:
		return &RPCError{Code: -32601, Message: "aggregate notification is not supported"}
	}
}
func (m *MultiUpstream) Close() error {
	m.closeOnce.Do(func() {
		for _, client := range m.servers {
			m.closeErr = errors.Join(m.closeErr, client.Close())
		}
	})
	return m.closeErr
}
