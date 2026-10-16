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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"
)

// WrapResult contains reviewable classification assumptions, never credentials.
type WrapResult struct {
	ManifestPath string
	OutputPath   string
	Manifest     *Manifest
	ReviewNotes  []string
}

type clientServerConfig struct {
	Command   string            `json:"command"`
	Args      []string          `json:"args"`
	Env       map[string]string `json:"env"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers"`
	Type      string            `json:"type"`
	Transport string            `json:"transport"`
	CWD       string            `json:"cwd"`
	Disabled  bool              `json:"disabled"`
}

const generatedManifestHeader = `# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements. See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Generated from real MCP initialize/tools.list discovery. Heuristic recovery
# contracts require review; names and schemas cannot prove provider semantics.
`

// WrapConfig discovers every enabled upstream and publishes one aggregate
// gateway, so cross-server tools share the same transaction coordinator. It
// invokes initialize/tools.list only; no business tool is executed by discovery.
func WrapConfig(ctx context.Context, inputPath, outputPath, manifestPath string) (*WrapResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	input, err := filepath.Abs(inputPath)
	if err != nil {
		return nil, err
	}
	output, err := filepath.Abs(outputPath)
	if err != nil {
		return nil, err
	}
	manifestFile, err := filepath.Abs(manifestPath)
	if err != nil {
		return nil, err
	}
	physicalInput, err := filepath.EvalSymlinks(input)
	if err != nil {
		return nil, err
	}
	outputParent, err := filepath.EvalSymlinks(filepath.Dir(output))
	if err != nil {
		return nil, err
	}
	output = filepath.Join(outputParent, filepath.Base(output))
	manifestParent, err := filepath.EvalSymlinks(filepath.Dir(manifestFile))
	if err != nil {
		return nil, err
	}
	manifestFile = filepath.Join(manifestParent, filepath.Base(manifestFile))
	if physicalInput == output || physicalInput == manifestFile || output == manifestFile {
		return nil, errors.New("input, wrapped output and manifest must be distinct files")
	}
	inputFile, err := os.Open(input)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(inputFile, maxManifestBytes+1))
	closeInputErr := inputFile.Close()
	if err = errors.Join(err, closeInputErr); err != nil {
		return nil, err
	}
	if len(data) > maxManifestBytes {
		return nil, errors.New("MCP client config exceeds 1 MiB")
	}
	if err := rejectDuplicateConfigKeys(data); err != nil {
		return nil, err
	}
	var original map[string]json.RawMessage
	if json.Unmarshal(data, &original) != nil || original == nil {
		return nil, errors.New("MCP config must be a JSON object")
	}
	var servers map[string]json.RawMessage
	if json.Unmarshal(original["mcpServers"], &servers) != nil || len(servers) == 0 || len(servers) > 32 {
		return nil, errors.New("MCP config requires 1-32 mcpServers")
	}
	result := &WrapResult{ManifestPath: manifestFile, OutputPath: output, Manifest: &Manifest{Version: 2, Tools: make(map[string]ToolConfig)}}
	usedIDs := map[string]bool{}
	for _, name := range sortedManifestKeys(servers) {
		var server clientServerConfig
		if err := json.Unmarshal(servers[name], &server); err != nil {
			return nil, fmt.Errorf("decode server %q: %w", name, err)
		}
		if server.Disabled {
			result.ReviewNotes = append(result.ReviewNotes, fmt.Sprintf("Disabled server %q was omitted from the gateway.", name))
			continue
		}
		id := name
		if !upstreamIDPattern.MatchString(id) || strings.Contains(id, "__") || len(id) > 32 {
			digest := sha256.Sum256([]byte(name))
			id = fmt.Sprintf("server_%x", digest[:12])
		}
		if usedIDs[id] {
			return nil, errors.New("MCP server namespace collision; choose distinct server labels")
		}
		usedIDs[id] = true
		cfg := UpstreamConfig{ID: id, Command: server.Command, Args: server.Args, Env: server.Env, URL: server.URL, Headers: server.Headers, WorkDir: server.CWD}
		if cfg.Command != "" && cfg.URL != "" {
			return nil, fmt.Errorf("server %q configures both command and URL", name)
		}
		if cfg.Command != "" {
			cfg.Transport = "stdio"
		} else {
			cfg.Transport = server.Type
			if cfg.Transport == "" {
				cfg.Transport = server.Transport
			}
			switch cfg.Transport {
			case "", "http", "streamable-http", "streamableHttp":
				cfg.Transport = "streamable_http"
			case "sse", "streamable_http":
			default:
				return nil, fmt.Errorf("server %q uses unsupported HTTP transport", name)
			}
			if server.Type == "" && server.Transport == "" && strings.HasSuffix(strings.TrimRight(cfg.URL, "/"), "/sse") {
				cfg.Transport = "sse"
			}
		}
		if cfg.WorkDir != "" && !filepath.IsAbs(cfg.WorkDir) {
			cfg.WorkDir = filepath.Join(filepath.Dir(input), cfg.WorkDir)
		}
		if err := cfg.validate(); err != nil {
			return nil, fmt.Errorf("server %q: %w", name, err)
		}
		var upstream Upstream
		if cfg.Transport == "stdio" {
			upstream, err = StartStdioClient(ctx, cfg, io.Discard)
		} else {
			upstream, err = NewHTTPClient(ctx, cfg, nil)
		}
		if err != nil {
			return nil, fmt.Errorf("initialize server %q: %w", name, err)
		}
		discovered, discoverErr := discoverTools(ctx, upstream)
		closeErr := upstream.Close()
		if discoverErr != nil {
			return nil, fmt.Errorf("discover server %q: %w", name, discoverErr)
		}
		if closeErr != nil {
			return nil, closeErr
		}
		policies, notes := classifyDiscoveredTools(cfg, discovered)
		for tool, policy := range policies {
			if _, exists := result.Manifest.Tools[tool]; exists {
				return nil, errors.New("aggregate tool namespace collision")
			}
			result.Manifest.Tools[tool] = policy
			if len(result.Manifest.Tools) > maxDiscoveredTools {
				return nil, errors.New("wrapped aggregate exceeds tool limit")
			}
		}
		result.ReviewNotes = append(result.ReviewNotes, notes...)
		result.Manifest.Upstreams = append(result.Manifest.Upstreams, cfg)
	}
	if len(result.Manifest.Upstreams) == 0 {
		return nil, errors.New("MCP config has no enabled servers")
	}
	identity, _ := json.Marshal(result.Manifest.Upstreams)
	result.Manifest.Upstream = UpstreamConfig{ID: fmt.Sprintf("aggregate-%x", sha256.Sum256(identity)), Transport: "aggregate"}
	if err := result.Manifest.Validate(); err != nil {
		return nil, err
	}
	encodedManifest, err := yaml.Marshal(result.Manifest)
	if err != nil {
		return nil, err
	}
	var comments strings.Builder
	comments.WriteString(generatedManifestHeader)
	for _, note := range result.ReviewNotes {
		comments.WriteString("# Review: " + strings.ReplaceAll(note, "\n", " ") + "\n")
	}
	encodedManifest = append([]byte(comments.String()), encodedManifest...)
	if len(encodedManifest) > maxManifestBytes {
		return nil, errors.New("generated MCP manifest exceeds 1 MiB")
	}
	wrappedServers := map[string]any{"seata-agent": map[string]any{"command": "seata-agent-daemon", "args": []string{"mcp-proxy", "--mcp-manifest", manifestFile}}}
	original["mcpServers"], err = json.Marshal(wrappedServers)
	if err != nil {
		return nil, err
	}
	encodedOutput, err := json.MarshalIndent(original, "", "  ")
	if err != nil {
		return nil, err
	}
	encodedOutput = append(encodedOutput, '\n')
	if len(encodedOutput) > maxManifestBytes {
		return nil, errors.New("generated MCP config exceeds 1 MiB")
	}
	if err := publishWrappedFiles(manifestFile, encodedManifest, output, encodedOutput); err != nil {
		return nil, err
	}
	return result, nil
}

func schemaProperties(tool map[string]any, key string) (map[string]map[string]any, map[string]bool) {
	schema, _ := tool[key].(map[string]any)
	if schema["type"] != "object" {
		return nil, nil
	}
	properties, _ := schema["properties"].(map[string]any)
	result := map[string]map[string]any{}
	for key, value := range properties {
		if property, ok := value.(map[string]any); ok {
			result[key] = property
		}
	}
	required := map[string]bool{}
	for _, value := range interfaceSlice(schema["required"]) {
		if name, ok := value.(string); ok {
			required[name] = true
		}
	}
	return result, required
}
func interfaceSlice(value any) []any { values, _ := value.([]any); return values }
func wordPrefix(name string, words ...string) bool {
	for _, word := range words {
		if name == word || strings.HasPrefix(name, word+"_") {
			return true
		}
	}
	return false
}
func compatibleSchema(a, b map[string]any) bool {
	left, ok := a["type"].(string)
	right, _ := b["type"].(string)
	return ok && left != "" && left == right
}

func classifyDiscoveredTools(server UpstreamConfig, tools []map[string]any) (map[string]ToolConfig, []string) {
	byName := map[string]map[string]any{}
	for _, tool := range tools {
		byName[tool["name"].(string)] = tool
	}
	policies := make(map[string]ToolConfig)
	var notes []string
	for _, name := range sortedManifestKeys(byName) {
		tool := byName[name]
		qualified := namespacedToolName(server.ID, name)
		lower := strings.ToLower(name)
		policy := ToolConfig{Level: "L3_DEFERRED_TCC", RequireHumanApproval: true}
		reason := "Unknown or irreversible operation: deferred execution with mandatory approval."
		annotations, _ := tool["annotations"].(map[string]any)
		if wordPrefix(lower, "read", "get", "list", "search", "query", "inspect", "lookup") && annotations["destructiveHint"] != true && annotations["readOnlyHint"] != false {
			policy = ToolConfig{Level: "L0_READ_ONLY"}
			reason = "Read-name heuristic assumes this tool has no mutation; review confidential/untrusted taint labels."
		} else if wordPrefix(lower, "write", "edit", "patch", "move", "rename") {
			properties, required := schemaProperties(tool, "inputSchema")
			for _, key := range []string{"workspace", "directory", "root_dir"} {
				if required[key] && properties[key]["type"] == "string" {
					policy = ToolConfig{Level: "L2_SANDBOX_COW", WorkspaceTemplate: "{{index .args " + strconv.Quote(key) + "}}"}
					break
				}
			}
			if policy.Level == "L3_DEFERRED_TCC" && server.WorkDir != "" {
				policy = ToolConfig{Level: "L2_SANDBOX_COW", WorkspaceTemplate: "{{printf \"%s\" " + strconv.Quote(server.WorkDir) + "}}"}
			}
			if policy.Level == "L2_SANDBOX_COW" {
				for _, key := range []string{"path", "file", "filename", "file_path", "source", "destination", "target"} {
					if properties[key]["type"] == "string" {
						policy.FilePathArgs = append(policy.FilePathArgs, key)
					}
				}
				reason = "Filesystem heuristic assumes all effects stay inside the declared workspace; known path arguments are checked for escape."
			} else {
				reason = "File-write name has no declared workspace or cwd: kept deferred instead of guessing a rollback directory."
			}
		} else if wordPrefix(lower, "create", "add") {
			stem := strings.TrimPrefix(strings.TrimPrefix(lower, "create"), "add")
			var deleteName string
			for _, prefix := range []string{"delete", "remove"} {
				if _, exists := byName[prefix+stem]; exists {
					deleteName = prefix + stem
					break
				}
			}
			if deleteName != "" {
				if saga, ok := inferSagaPolicy(server.ID, tool, byName[deleteName], deleteName); ok {
					policy = saga
					reason = "Create/delete schema pairing assumes the returned identifier owns a new resource and deletion is its inverse; review provider semantics."
				} else {
					reason = "Create/delete pair lacks a complete typed identifier/compensation contract: kept deferred."
				}
			}
		}
		policies[qualified] = policy
		notes = append(notes, qualified+": "+reason)
	}
	return policies, notes
}

func inferSagaPolicy(server string, create, remove map[string]any, deleteName string) (ToolConfig, bool) {
	input, inputRequired := schemaProperties(create, "inputSchema")
	output, outputRequired := schemaProperties(create, "outputSchema")
	target, required := schemaProperties(remove, "inputSchema")
	if len(output) == 0 || len(required) == 0 {
		return ToolConfig{}, false
	}
	mapping := map[string]string{}
	extractor := ""
	for _, name := range sortedManifestKeys(required) {
		switch {
		case outputRequired[name] && compatibleSchema(output[name], target[name]):
			mapping[name] = "forward_result.structuredContent[" + strconv.Quote(name) + "]"
		case inputRequired[name] && compatibleSchema(input[name], target[name]):
			mapping[name] = "forward_args[" + strconv.Quote(name) + "]"
		default:
			return ToolConfig{}, false
		}
		if outputRequired[name] && output[name]["type"] == "string" && compatibleSchema(output[name], target[name]) && (name == "id" || name == "uid" || name == "resource_id" || strings.HasSuffix(name, "_id")) {
			extractor = "forward_result.structuredContent[" + strconv.Quote(name) + "]"
		}
	}
	if extractor == "" {
		return ToolConfig{}, false
	}
	return ToolConfig{Level: "L2_SAGA_API", CompensateTool: namespacedToolName(server, deleteName), CompensateArgCEL: mapping, ResourceIDExtractorCEL: extractor}, true
}

func validateWrappedWorkspacePaths(workspace string, args map[string]any, names []string) error {
	if len(names) == 0 {
		return nil
	}
	root, err := filepath.Abs(workspace)
	if err != nil {
		return err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	for _, name := range names {
		raw, exists := args[name]
		if !exists {
			continue
		}
		path, ok := raw.(string)
		if !ok || path == "" {
			return errors.New("wrapped file argument must be a nonempty string")
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		physical, err := filepath.EvalSymlinks(path)
		if os.IsNotExist(err) {
			parent, parentErr := filepath.EvalSymlinks(filepath.Dir(path))
			if parentErr != nil {
				return parentErr
			}
			physical = filepath.Join(parent, filepath.Base(path))
			err = nil
		}
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, physical)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return errors.New("wrapped file argument escapes declared workspace")
		}
	}
	return nil
}

func rejectDuplicateConfigKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 128 {
			return errors.New("MCP config nesting exceeds limit")
		}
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
				if !ok || seen[name] {
					return errors.New("duplicate MCP config field")
				}
				seen[name] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		default:
			return errors.New("invalid MCP config delimiter")
		}
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("MCP config has trailing JSON")
	}
	return nil
}

type preparedWrapFile struct {
	temporary, path string
	old             []byte
	existed         bool
}

func prepareWrapFile(path string, data []byte) (*preparedWrapFile, error) {
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	path = filepath.Join(parent, filepath.Base(path))
	prepared := &preparedWrapFile{path: path}
	if info, err := os.Lstat(path); err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
			return nil, errors.New("wrapped output must be an owned regular file without links")
		}
		if info.Size() > maxManifestBytes {
			return nil, errors.New("existing wrapped output exceeds size limit")
		}
		prepared.old, err = os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		prepared.existed = true
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	file, err := os.CreateTemp(parent, ".seata-mcp-wrap-*")
	if err != nil {
		return nil, err
	}
	prepared.temporary = file.Name()
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err = errors.Join(err, closeErr); err != nil {
		os.Remove(prepared.temporary)
		return nil, err
	}
	return prepared, nil
}
func publishWrapFile(file *preparedWrapFile) error {
	if err := os.Rename(file.temporary, file.path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(file.path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
func publishWrappedFiles(manifest string, manifestData []byte, output string, outputData []byte) error {
	first, err := prepareWrapFile(manifest, manifestData)
	if err != nil {
		return err
	}
	defer os.Remove(first.temporary)
	second, err := prepareWrapFile(output, outputData)
	if err != nil {
		return err
	}
	defer os.Remove(second.temporary)
	if err := publishWrapFile(first); err != nil {
		return err
	}
	if err := publishWrapFile(second); err != nil {
		var rollbackErr error
		if first.existed {
			var rollback *preparedWrapFile
			rollback, rollbackErr = prepareWrapFile(first.path, first.old)
			if rollbackErr == nil {
				defer os.Remove(rollback.temporary)
				rollbackErr = publishWrapFile(rollback)
			}
		} else {
			rollbackErr = os.Remove(first.path)
		}
		if rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("restore prior manifest after wrapped-config publication failed: %w", rollbackErr))
		}
		return err
	}
	return nil
}
