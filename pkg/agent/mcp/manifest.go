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

// Package mcp wraps upstream MCP tools in durable Seata-Agent transactions.
package mcp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/template"

	"github.com/google/cel-go/cel"
	"gopkg.in/yaml.v3"

	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

const maxManifestBytes = 1 << 20

var upstreamIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// Manifest maps explicitly classified upstream tools to their recovery policy.
type Manifest struct {
	Version   int                   `yaml:"version"`
	Upstream  UpstreamConfig        `yaml:"upstream"`
	Upstreams []UpstreamConfig      `yaml:"upstreams,omitempty"`
	Tools     map[string]ToolConfig `yaml:"tools"`
}

type UpstreamConfig struct {
	ID              string            `yaml:"id"`
	WorkDir         string            `yaml:"cwd,omitempty"`
	Transport       string            `yaml:"transport"`
	Command         string            `yaml:"command"`
	Args            []string          `yaml:"args"`
	Env             map[string]string `yaml:"env"`
	URL             string            `yaml:"url"`
	Headers         map[string]string `yaml:"headers"`
	ProtocolVersion string            `yaml:"protocol_version"`
}

type ToolConfig struct {
	Level                  string            `yaml:"level"`
	FilePathArgs           []string          `yaml:"file_path_args,omitempty"`
	CompensateTool         string            `yaml:"compensate_tool"`
	CompensateArgCEL       map[string]string `yaml:"compensate_arg_cel"`
	BeforeProbeTool        string            `yaml:"before_probe_tool"`
	BeforeProbeArgCEL      map[string]string `yaml:"before_probe_arg_cel"`
	ResourceIDExtractorCEL string            `yaml:"resource_id_extractor_cel"`
	LockKeyTemplate        string            `yaml:"lock_key_template"`
	WorkspaceTemplate      string            `yaml:"workspace_template"`
	RequireHumanApproval   bool              `yaml:"require_human_approval"`
	Taints                 []string          `yaml:"taints"`
	SQL                    *SQLConfig        `yaml:"sql"`
}

type SQLConfig struct {
	DSNName      string   `yaml:"dsn_name"`
	StatementCEL string   `yaml:"statement_cel"`
	BindArgsCEL  []string `yaml:"bind_args_cel"`
	IsQuery      bool     `yaml:"is_query"`
}

func LoadManifest(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open MCP manifest: %w", err)
	}
	defer f.Close()
	return ParseManifest(f)
}

// ParseManifest accepts one strict YAML document, bounded before decoding.
func ParseManifest(r io.Reader) (*Manifest, error) {
	if r == nil {
		return nil, errors.New("MCP manifest reader is required")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read MCP manifest: %w", err)
	}
	if len(data) > maxManifestBytes {
		return nil, errors.New("MCP manifest exceeds 1 MiB")
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	var m Manifest
	if err := d.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode MCP manifest: %w", err)
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("decode trailing MCP manifest document: %w", err)
		}
		return nil, errors.New("MCP manifest must contain exactly one YAML document")
	}
	if m.Version == 1 {
		if err := rejectVersionOneExtensions(data); err != nil {
			return nil, err
		}
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func (t ToolConfig) SideEffectLevel() (taxonomy.SideEffectLevel, error) {
	switch t.Level {
	case "L0_READ_ONLY":
		return taxonomy.L0ReadOnly, nil
	case "L1_SQL_AT":
		return taxonomy.L1SQLAT, nil
	case "L2_SAGA_API":
		return taxonomy.L2SagaAPI, nil
	case "L2_SANDBOX_COW":
		return taxonomy.L2SandboxCoW, nil
	case "L3_DEFERRED_TCC":
		return taxonomy.L3DeferredTCC, nil
	default:
		return 0, fmt.Errorf("unsupported side effect level %q", t.Level)
	}
}

// Validate checks the complete configuration before any upstream process starts.
// An omitted protocol version is filled with the transport's supported default.
func (m *Manifest) Validate() error {
	if m == nil {
		return errors.New("MCP manifest is required")
	}
	if m.Version == 1 {
		if m.Upstreams != nil || m.Upstream.WorkDir != "" {
			return errors.New("version 1 cannot configure aggregate upstreams or cwd")
		}
		if err := m.Upstream.validate(); err != nil {
			return fmt.Errorf("upstream: %w", err)
		}
	} else if m.Version == 2 {
		if !upstreamIDPattern.MatchString(m.Upstream.ID) || m.Upstream.Transport != "aggregate" || m.Upstream.Command != "" || m.Upstream.URL != "" || len(m.Upstream.Args) != 0 || len(m.Upstream.Env) != 0 || len(m.Upstream.Headers) != 0 || m.Upstream.WorkDir != "" {
			return errors.New("version 2 requires a single aggregate identity without transport credentials")
		}
		if len(m.Upstreams) == 0 || len(m.Upstreams) > 32 {
			return errors.New("aggregate requires 1-32 upstream servers")
		}
		seen := make(map[string]bool)
		for i := range m.Upstreams {
			u := &m.Upstreams[i]
			if seen[u.ID] {
				return errors.New("duplicate aggregate upstream ID")
			}
			seen[u.ID] = true
			if err := u.validate(); err != nil {
				return fmt.Errorf("aggregate upstream %q: %w", u.ID, err)
			}
		}
		if m.Upstream.ProtocolVersion == "" {
			m.Upstream.ProtocolVersion = "2025-11-25"
		}
		if !supportedProtocol(m.Upstream.ProtocolVersion) {
			return errors.New("unsupported aggregate protocol version")
		}
	} else {
		return fmt.Errorf("unsupported MCP manifest version %d; expected 1 or 2", m.Version)
	}
	if len(m.Tools) == 0 {
		return errors.New("MCP manifest requires at least one classified tool")
	}
	env, err := cel.NewEnv(
		cel.Variable("args", cel.DynType),
		cel.Variable("result", cel.DynType),
		cel.Variable("forward_args", cel.DynType),
		cel.Variable("forward_result", cel.DynType),
		cel.Variable("before_image", cel.DynType),
		cel.Variable("tx", cel.MapType(cel.StringType, cel.StringType)),
	)
	if err != nil {
		return fmt.Errorf("create manifest CEL environment: %w", err)
	}
	for _, name := range sortedManifestKeys(m.Tools) {
		if strings.TrimSpace(name) == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, "\x00\r\n") {
			return fmt.Errorf("invalid tool name %q", name)
		}
		switch name {
		case "seata_begin_tx", "seata_commit_tx", "seata_rollback_tx":
			return fmt.Errorf("tool name %q is reserved for gateway transaction controls", name)
		}
		if m.Version == 1 && m.Tools[name].FilePathArgs != nil {
			return errors.New("file_path_args requires manifest version 2")
		}
		if err := m.Tools[name].validate(env); err != nil {
			return fmt.Errorf("tool %q: %w", name, err)
		}
	}
	return nil
}

func (u *UpstreamConfig) validate() error {
	if !upstreamIDPattern.MatchString(u.ID) {
		return errors.New("id must contain 1-128 ASCII letters, digits, dots, underscores or hyphens and begin with a letter or digit")
	}
	switch u.Transport {
	case "stdio":
		if u.WorkDir != "" {
			if !filepath.IsAbs(u.WorkDir) {
				return errors.New("cwd must be absolute")
			}
			info, err := os.Stat(u.WorkDir)
			if err != nil || !info.IsDir() {
				return errors.New("cwd must be an existing directory")
			}
		}
		if strings.TrimSpace(u.Command) == "" || strings.ContainsRune(u.Command, '\x00') {
			return errors.New("stdio transport requires a nonempty command without NUL bytes")
		}
		if u.URL != "" || len(u.Headers) != 0 {
			return errors.New("stdio transport cannot configure url or headers")
		}
		for _, arg := range u.Args {
			if strings.ContainsRune(arg, '\x00') {
				return errors.New("stdio args cannot contain NUL bytes")
			}
		}
		for _, key := range sortedManifestKeys(u.Env) {
			if key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(u.Env[key], '\x00') {
				return fmt.Errorf("invalid environment entry %q", key)
			}
		}
	case "sse", "streamable_http":
		if u.Command != "" || len(u.Args) != 0 || len(u.Env) != 0 || u.WorkDir != "" {
			return errors.New("HTTP transports cannot configure command, args or env")
		}
		parsed, err := url.Parse(u.URL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.Opaque != "" || parsed.User != nil || parsed.Fragment != "" {
			return errors.New("HTTP transport requires an absolute http or https url without userinfo or fragment")
		}
		for _, key := range sortedManifestKeys(u.Headers) {
			if !validManifestHeaderName(key) || strings.ContainsAny(u.Headers[key], "\x00\r\n") {
				return fmt.Errorf("invalid HTTP header %q", key)
			}
		}
	default:
		return fmt.Errorf("unsupported transport %q; expected stdio, sse or streamable_http", u.Transport)
	}
	if u.ProtocolVersion == "" {
		u.ProtocolVersion = "2025-11-25"
		if u.Transport == "sse" {
			u.ProtocolVersion = "2024-11-05"
		}
	}
	switch u.ProtocolVersion {
	case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
		return nil
	default:
		return fmt.Errorf("unsupported protocol_version %q", u.ProtocolVersion)
	}
}

func (t ToolConfig) validate(env *cel.Env) error {
	level, err := t.SideEffectLevel()
	if err != nil {
		return err
	}
	if len(t.FilePathArgs) > 0 {
		if level != taxonomy.L2SandboxCoW {
			return errors.New("file_path_args requires SandboxCoW")
		}
		for _, name := range t.FilePathArgs {
			if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\x00\r\n") {
				return errors.New("invalid file path argument")
			}
		}
	}
	if level == taxonomy.L2SagaAPI && strings.TrimSpace(t.CompensateTool) == "" {
		return errors.New("L2_SAGA_API requires compensate_tool")
	}
	if level == taxonomy.L2SandboxCoW && strings.TrimSpace(t.WorkspaceTemplate) == "" {
		return errors.New("L2_SANDBOX_COW requires workspace_template")
	}
	if len(t.BeforeProbeArgCEL) != 0 && strings.TrimSpace(t.BeforeProbeTool) == "" {
		return errors.New("before_probe_arg_cel requires before_probe_tool")
	}
	if level == taxonomy.L1SQLAT && t.SQL == nil {
		return errors.New("L1_SQL_AT requires sql mapping")
	}
	if t.SQL != nil {
		if level != taxonomy.L1SQLAT {
			return errors.New("sql mapping requires level L1_SQL_AT")
		}
		if strings.TrimSpace(t.SQL.DSNName) == "" || strings.TrimSpace(t.SQL.StatementCEL) == "" {
			return errors.New("sql requires dsn_name and statement_cel")
		}
		if err := compileManifestCEL(env, "sql.statement_cel", t.SQL.StatementCEL); err != nil {
			return err
		}
		for i, expression := range t.SQL.BindArgsCEL {
			if err := compileManifestCEL(env, fmt.Sprintf("sql.bind_args_cel[%d]", i), expression); err != nil {
				return err
			}
		}
	}
	for _, item := range []struct {
		name        string
		expressions map[string]string
	}{{"compensate_arg_cel", t.CompensateArgCEL}, {"before_probe_arg_cel", t.BeforeProbeArgCEL}} {
		for _, key := range sortedManifestKeys(item.expressions) {
			if strings.TrimSpace(key) == "" {
				return fmt.Errorf("%s requires nonempty argument names", item.name)
			}
			if err := compileManifestCEL(env, item.name+"."+key, item.expressions[key]); err != nil {
				return err
			}
		}
	}
	if t.ResourceIDExtractorCEL != "" {
		if err := compileManifestCEL(env, "resource_id_extractor_cel", t.ResourceIDExtractorCEL); err != nil {
			return err
		}
	}
	for _, item := range []struct{ name, value string }{{"lock_key_template", t.LockKeyTemplate}, {"workspace_template", t.WorkspaceTemplate}} {
		if item.value != "" {
			if _, err := template.New(item.name).Option("missingkey=error").Parse(item.value); err != nil {
				return fmt.Errorf("invalid %s: %w", item.name, err)
			}
		}
	}
	return nil
}

func compileManifestCEL(env *cel.Env, name, expression string) error {
	ast, issues := env.Compile(expression)
	if issues != nil && issues.Err() != nil {
		return fmt.Errorf("invalid %s CEL: %w", name, issues.Err())
	}
	if _, err := env.Program(ast, cel.CostLimit(100000)); err != nil {
		return fmt.Errorf("invalid %s CEL program: %w", name, err)
	}
	return nil
}

func sortedManifestKeys[T any](values map[string]T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func validManifestHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c) {
			continue
		}
		return false
	}
	return true
}

// Strict version-one YAML keeps rejecting fields introduced by the bundle
// format, including explicit null and empty values that decode to zero values.
func rejectVersionOneExtensions(data []byte) error {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 {
		return nil
	}
	root := document.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		key, value := root.Content[i].Value, root.Content[i+1]
		if key == "upstreams" {
			return errors.New("upstreams requires MCP manifest version 2")
		}
		if key == "upstream" {
			for j := 0; j+1 < len(value.Content); j += 2 {
				if value.Content[j].Value == "cwd" {
					return errors.New("cwd requires MCP manifest version 2")
				}
			}
		}
		if key == "tools" {
			for j := 1; j < len(value.Content); j += 2 {
				tool := value.Content[j]
				for k := 0; k+1 < len(tool.Content); k += 2 {
					if tool.Content[k].Value == "file_path_args" {
						return errors.New("file_path_args requires MCP manifest version 2")
					}
				}
			}
		}
	}
	return nil
}
