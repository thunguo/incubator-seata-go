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
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"seata.apache.org/seata-go/v2/pkg/agent/taxonomy"
)

const validManifestYAML = `version: 1
upstream:
  id: cloud-tools
  transport: stdio
  command: example-mcp
  args: [--stdio]
  env:
    MCP_MODE: test
tools:
  inspect:
    level: L0_READ_ONLY
  query:
    level: L1_SQL_AT
    sql:
      dsn_name: primary
      statement_cel: '"SELECT balance FROM accounts WHERE id = ?"'
      bind_args_cel: ['args.id']
      is_query: true
  create:
    level: L2_SAGA_API
    compensate_tool: delete
    compensate_arg_cel:
      id: forward_result.id
      original: before_image.value
      owner: forward_args.owner
      xid: tx.xid
    before_probe_tool: inspect
    before_probe_arg_cel:
      id: args.id
    resource_id_extractor_cel: result.id
    lock_key_template: 'resource:{{.args.id}}'
    taints: [external-write]
  edit:
    level: L2_SANDBOX_COW
    workspace_template: '/work/{{.args.project}}'
  email:
    level: L3_DEFERRED_TCC
    require_human_approval: true
`

func TestManifestLoadAndLevelMappings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := os.WriteFile(path, []byte(validManifestYAML), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := LoadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Upstream.ProtocolVersion != "2025-11-25" || m.Upstream.ID != "cloud-tools" || len(m.Tools) != 5 || !m.Tools["query"].SQL.IsQuery || !m.Tools["email"].RequireHumanApproval {
		t.Fatalf("manifest fields or defaults lost: %+v", m)
	}
	for name, want := range map[string]taxonomy.SideEffectLevel{"inspect": taxonomy.L0ReadOnly, "query": taxonomy.L1SQLAT, "create": taxonomy.L2SagaAPI, "edit": taxonomy.L2SandboxCoW, "email": taxonomy.L3DeferredTCC} {
		got, err := m.Tools[name].SideEffectLevel()
		if err != nil || got != want {
			t.Fatalf("tool %s level %v, %v; want %v", name, got, err, want)
		}
	}
	if _, err := LoadManifest(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing manifest accepted")
	}
}

func TestManifestStrictYAML(t *testing.T) {
	for name, input := range map[string]string{
		"empty":                "",
		"unknown_root":         validManifestYAML + "unknown: true\n",
		"unknown_nested":       strings.Replace(validManifestYAML, "  command:", "  unknown: true\n  command:", 1),
		"unknown_tool":         strings.Replace(validManifestYAML, "    level: L0", "    typo: true\n    level: L0", 1),
		"unknown_sql":          strings.Replace(validManifestYAML, "      dsn_name:", "      typo: true\n      dsn_name:", 1),
		"duplicate_root":       validManifestYAML + "version: 1\n",
		"duplicate_tool":       validManifestYAML + "  inspect:\n    level: L0_READ_ONLY\n",
		"duplicate_expression": strings.Replace(validManifestYAML, "      id: forward_result.id", "      id: forward_result.id\n      id: forward_result.other", 1),
		"extra_document":       validManifestYAML + "---\nversion: 1\n",
		"empty_extra_document": validManifestYAML + "---\n",
		"malformed_trailing":   validManifestYAML + "---\n[broken\n",
		"malformed":            "version: [\n",
		"oversized":            validManifestYAML + "#" + strings.Repeat("x", maxManifestBytes),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseManifest(strings.NewReader(input)); err == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
	if _, err := ParseManifest(nil); err == nil {
		t.Fatal("nil reader accepted")
	}
	if _, err := ParseManifest(manifestErrorReader{}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("reader error lost: %v", err)
	}
	// Exactly 1 MiB is accepted, including harmless padding comments.
	input := validManifestYAML + "#" + strings.Repeat("x", maxManifestBytes-len(validManifestYAML)-1)
	if _, err := ParseManifest(strings.NewReader(input)); err != nil {
		t.Fatalf("manifest at byte limit rejected: %v", err)
	}
}

type manifestErrorReader struct{}

func (manifestErrorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestManifestTransportAndProtocolValidation(t *testing.T) {
	for _, transport := range []string{"stdio", "sse", "streamable_http"} {
		t.Run(transport, func(t *testing.T) {
			m := minimalManifest()
			m.Upstream.Transport = transport
			if transport != "stdio" {
				m.Upstream.Command = ""
				m.Upstream.URL = "https://example.test/mcp"
			}
			if err := m.Validate(); err != nil {
				t.Fatal(err)
			}
			want := "2025-11-25"
			if transport == "sse" {
				want = "2024-11-05"
			}
			if m.Upstream.ProtocolVersion != want {
				t.Fatalf("default protocol = %q; want %q", m.Upstream.ProtocolVersion, want)
			}
			for _, protocol := range []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"} {
				m.Upstream.ProtocolVersion = protocol
				if err := m.Validate(); err != nil {
					t.Fatalf("supported protocol %s: %v", protocol, err)
				}
			}
		})
	}
	for name, change := range map[string]func(*Manifest){
		"version":          func(m *Manifest) { m.Version = 2 },
		"empty_id":         func(m *Manifest) { m.Upstream.ID = "" },
		"unsafe_id":        func(m *Manifest) { m.Upstream.ID = "../upstream" },
		"long_id":          func(m *Manifest) { m.Upstream.ID = strings.Repeat("a", 129) },
		"transport":        func(m *Manifest) { m.Upstream.Transport = "SSE" },
		"command":          func(m *Manifest) { m.Upstream.Command = " " },
		"nul_command":      func(m *Manifest) { m.Upstream.Command = "bad\x00" },
		"nul_arg":          func(m *Manifest) { m.Upstream.Args = []string{"\x00"} },
		"bad_env":          func(m *Manifest) { m.Upstream.Env = map[string]string{"A=B": "c"} },
		"stdio_url":        func(m *Manifest) { m.Upstream.URL = "https://example.test" },
		"stdio_headers":    func(m *Manifest) { m.Upstream.Headers = map[string]string{"Authorization": "token"} },
		"unknown_protocol": func(m *Manifest) { m.Upstream.ProtocolVersion = "2026-01-01" },
		"http_command":     func(m *Manifest) { m.Upstream.Transport = "sse"; m.Upstream.URL = "https://example.test" },
		"http_args": func(m *Manifest) {
			m.Upstream = UpstreamConfig{ID: "test", Transport: "sse", URL: "https://example.test", Args: []string{"arg"}}
		},
		"http_env": func(m *Manifest) {
			m.Upstream = UpstreamConfig{ID: "test", Transport: "sse", URL: "https://example.test", Env: map[string]string{"A": "b"}}
		},
		"relative_url": func(m *Manifest) { m.Upstream = UpstreamConfig{ID: "test", Transport: "sse", URL: "/mcp"} },
		"non_http":     func(m *Manifest) { m.Upstream = UpstreamConfig{ID: "test", Transport: "sse", URL: "file:///tmp/mcp"} },
		"url_userinfo": func(m *Manifest) {
			m.Upstream = UpstreamConfig{ID: "test", Transport: "sse", URL: "https://user:pass@example.test/mcp"}
		},
		"bad_header": func(m *Manifest) {
			m.Upstream = UpstreamConfig{ID: "test", Transport: "sse", URL: "https://example.test", Headers: map[string]string{"X-Test": "a\r\nb"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := minimalManifest()
			change(m)
			if err := m.Validate(); err == nil {
				t.Fatal("invalid upstream accepted")
			}
		})
	}
}

func TestManifestRejectsUnsafeToolConfigurationsBeforeStartup(t *testing.T) {
	for name, tool := range map[string]ToolConfig{
		"unknown_level":                {Level: "L4_DANGEROUS"},
		"numeric_level":                {Level: "3"},
		"saga_without_compensation":    {Level: "L2_SAGA_API"},
		"sandbox_without_workspace":    {Level: "L2_SANDBOX_COW"},
		"sql_without_mapping":          {Level: "L1_SQL_AT"},
		"sql_without_source":           {Level: "L1_SQL_AT", SQL: &SQLConfig{StatementCEL: `"SELECT 1"`}},
		"sql_without_statement":        {Level: "L1_SQL_AT", SQL: &SQLConfig{DSNName: "db"}},
		"sql_other_level":              {Level: "L0_READ_ONLY", SQL: &SQLConfig{DSNName: "db", StatementCEL: `"SELECT 1"`}},
		"invalid_statement_cel":        {Level: "L1_SQL_AT", SQL: &SQLConfig{DSNName: "db", StatementCEL: `args.`}},
		"invalid_bind_cel":             {Level: "L1_SQL_AT", SQL: &SQLConfig{DSNName: "db", StatementCEL: `"SELECT ?"`, BindArgsCEL: []string{"undeclared.id"}}},
		"invalid_compensation_cel":     {Level: "L2_SAGA_API", CompensateTool: "delete", CompensateArgCEL: map[string]string{"id": "forward_result."}},
		"empty_argument":               {Level: "L2_SAGA_API", CompensateTool: "delete", CompensateArgCEL: map[string]string{"": "1"}},
		"probe_arguments_without_tool": {Level: "L2_SAGA_API", CompensateTool: "delete", BeforeProbeArgCEL: map[string]string{"id": "args.id"}},
		"invalid_probe_cel":            {Level: "L2_SAGA_API", CompensateTool: "delete", BeforeProbeTool: "get", BeforeProbeArgCEL: map[string]string{"id": "args."}},
		"invalid_extractor_cel":        {Level: "L2_SAGA_API", CompensateTool: "delete", ResourceIDExtractorCEL: "missing.id"},
		"invalid_lock_template":        {Level: "L0_READ_ONLY", LockKeyTemplate: "{{.args.id"},
		"invalid_workspace_template":   {Level: "L2_SANDBOX_COW", WorkspaceTemplate: "{{unknown .args.id}}"},
	} {
		t.Run(name, func(t *testing.T) {
			m := minimalManifest()
			m.Tools["tool"] = tool
			if err := m.Validate(); err == nil {
				t.Fatal("invalid tool accepted")
			}
		})
	}
	for _, name := range []string{"", " ", " tool", "seata_begin_tx", "seata_commit_tx", "seata_rollback_tx"} {
		m := minimalManifest()
		m.Tools = map[string]ToolConfig{name: {Level: "L0_READ_ONLY"}}
		if err := m.Validate(); err == nil {
			t.Fatalf("unsafe or reserved tool name %q accepted", name)
		}
	}
	m := minimalManifest()
	m.Tools = nil
	if err := m.Validate(); err == nil {
		t.Fatal("empty tools accepted")
	}
	if err := (*Manifest)(nil).Validate(); err == nil {
		t.Fatal("nil manifest accepted")
	}
}

func minimalManifest() *Manifest {
	return &Manifest{Version: 1, Upstream: UpstreamConfig{ID: "test", Transport: "stdio", Command: "example-mcp"}, Tools: map[string]ToolConfig{"tool": {Level: "L0_READ_ONLY"}}}
}
