# Seata-Agent

Seata-Agent wraps tool execution in a durable transaction with SQL undo, deterministic API compensation, workspace snapshots, deferred external actions, policy checks, and context rewind. Development and verification status, including measured limitations, is recorded in [implementation-status.md](implementation-status.md).

The [Python SDK guide](../../sdks/python/README.md) covers decorators, context rewind, callback recovery, and LangGraph, PydanticAI and MCP adapters.

## Build and run

From the repository root:

```sh
mkdir -p bin
go build -o bin/seata-agent-daemon ./cmd/seata-agent-daemon
go build -o bin/seata-agent-ctl ./cmd/seata-agent-ctl
bin/seata-agent-daemon --config docs/agent/config.example.yaml
```

The example creates a local SQLite datasource named `app`. Create its business tables before invoking transactional SQL. Configure MySQL/PostgreSQL datasource driver names `mysql`/`pgx` for the generic image engine, or `seata-at-mysql`/`seata-at-postgres` for the existing Seata AT bridge. Native AT sources additionally require the existing Seata `undo_log` schema.

The daemon exposes a mode-0600 Unix socket, a loopback Seata wire listener on port 18091, and an HTTP dashboard on [127.0.0.1:18092](http://127.0.0.1:18092). Optional TCP gRPC also requires a loopback address. The control plane is intended for the local user; it has no remote authentication layer. Browser mutations require the same origin and JSON content type.

Use `--socket-path`, `--store-path`, `--master-key-path`, `--shadow-dir`, `--tc-address`, `--http-address`, `--grpc-address`, `--tc-mode`, and `--mcp-manifest` to override YAML. An empty HTTP address disables that listener. A port of zero requests an ephemeral port, logged to stderr.

## Operate and approve

```sh
bin/seata-agent-ctl status
bin/seata-agent-ctl list --status AWAITING_APPROVAL
bin/seata-agent-ctl top
bin/seata-agent-ctl approve XID BRANCH_ID --approver operator --comment reviewed
bin/seata-agent-ctl reject XID BRANCH_ID --approver operator --reason rejected
bin/seata-agent-ctl dlq list
bin/seata-agent-ctl dlq replay XID BRANCH_ID
```

Use `--addr http://127.0.0.1:18092` for a different control-plane address. `top --once` prints one snapshot. Manual Saga replay accepts an optional JSON object through `--args-json`; the override is recorded with a new execution generation and an audit hash. Approval decisions are single-use and audited independently of encrypted staged payload cleanup.

## Recovery contract

Back up the bbolt database and master key together while the daemon is stopped. Losing the key makes encrypted pending actions and callback receipts unrecoverable. Keep the SQL business database and its source undo table: the business mutation and source undo marker commit in one physical SQL transaction; the bbolt mirror is reconciled after restart.

A successful forward result is durably recorded before phase two. API compensation runs in reverse registration order. SQL row locks and semantic tool locks remain held until their phase-two result is durable. Deferred calls never leave the daemon during preparation; approval and independent policy validation precede physical confirmation.

An unknown external outcome remains pending. The daemon does not repeat a delivered callback merely because its acknowledgement was lost. Callback workers must durably cache results by the exact command ID and replay completed receipts on reconnection. The callback stream sends an `UNSPECIFIED` command with the same command/session/XID/branch identifiers only after a receipt is durably accepted; an empty command ID acknowledges initial worker registration. Acknowledged retryable Saga failures use a new command ID. Operators should investigate unresolved physical outcomes before changing recovery state.

Once a commit decision is durable, a temporary failure means commit recovery is pending. It cannot safely be converted to rollback. A rollback response permits message truncation and rewind injection only when `rolled_back` is true. Claims bind canonical regular-file paths and are revoked on rollback; SDK callers should resolve paths before registration.

## MCP gateway

Supply a version-1 manifest with `--mcp-manifest PATH`. Add `--mcp-stdio` to serve newline-delimited JSON-RPC on stdin/stdout; daemon logs and upstream diagnostics use stderr. Otherwise the HTTP listener mounts `/mcp` (Streamable HTTP) and `/sse` with `/messages` (legacy SSE).

The manifest explicitly classifies every exposed tool. Unclassified upstream tools are hidden. It maps compensation/probe functions and CEL arguments, resource ID extraction, lock/workspace templates, approval flags, and taint labels. SQL tools require an explicit datasource and SQL mapping. The gateway injects transaction begin, commit, and rollback tools and preserves upstream MCP result content. Supported transport revisions are selected explicitly; unsupported 2026 protocol changes and resumable tool-input requests are rejected.

## Verify locally

```sh
go test -v -race ./pkg/agent/... ./cmd/seata-agent-daemon/... ./cmd/seata-agent-ctl/...
go test -gcflags=all=-l -timeout=5m ./...
cd sdks/python
. .venv/bin/activate
python -m pip install -e '.[dev,langgraph,pydantic-ai,mcp]'
python -m pytest -v
```

The repository regression disables inlining for its existing gomonkey tests. Optional MySQL/PostgreSQL cases need their documented datasource environment variables. The Python chaos suite uses real local files, SQLite, Unix sockets and daemon processes, including a real SIGKILL during rollback; it needs no external credentials or model calls.
