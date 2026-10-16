<!--
Licensed to the Apache Software Foundation (ASF) under one or more
contributor license agreements. See the NOTICE file distributed with
this work for additional information regarding copyright ownership.
The ASF licenses this file to You under the Apache License, Version 2.0
(the "License"); you may not use this file except in compliance with
the License. You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# Seata-Agent Python SDK

Seata Agent is a transaction runtime for AI agents that work with databases,
files, and external APIs. It coordinates declared tool side effects, supports
rollback and compensation, and rewinds conversation history after confirmed
recovery. This SDK exposes those capabilities through `agent_tx` and adapters
for LangChain, LangGraph, PydanticAI, and MCP.

```python
from seata_agent import agent_tx, SideEffectLevel

@agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
def hello(name: str) -> str:
    return f"Hello, {name}"

with agent_tx.sync_transaction(context_messages=[]):
    print(hello("world"))
```

`agent_tx` is the SDK's default client. Its first transaction connects to or
starts the local Go daemon. Importing the module and registering tools are
memory-only operations: they open no sockets, callback journals, or subprocesses.
The SDK manages transaction boundaries around agent tools; the daemon persists
transaction decisions, locks, SQL images, workspace snapshots, and staged actions.
Successful context exit commits automatically. On business failure, the declared
recovery mechanisms restore effects before conversation rewind.
Recovery depends on the SQL operations, workspaces, and business callbacks registered
with the SDK.

This guide covers two ways to connect:

| Mode | Startup and connection | Typical use |
| --- | --- | --- |
| Local automatic startup | Import `agent_tx` and enter a transaction | Development, scripts, local agents |
| Independently managed daemon | Start the daemon externally, then connect with `SeataAgentClient(socket_path=..., auto_start_daemon=False)` | Same-host services, supervised processes, sidecars sharing a socket |

The Python SDK communicates with the daemon through a **Unix domain socket (UDS)**.
An independently deployed daemon must share access to that socket with the Python
worker; the client currently has no remote TCP/HTTP connection parameter.
SQL executes in the daemon. Python tools, Saga compensation, and L3 confirmation
functions execute in the Python worker.

Contents:

- [Installation and builds](#installation)
- [Local usage and lifecycle](#local-usage)
- [Independent deployment](#deployment)
- [SDK API reference](#api-reference)
- [Tool levels, Saga, and L3](#tool-contracts)
- [SQL, idempotency, and security claims](#sql-and-security)
- [Rollback, replanning, and recovery](#recovery)
- [LangChain, LangGraph, PydanticAI, and MCP](#integrations)
- [Verification, development, and benchmarks](#verification)
- [Troubleshooting](#troubleshooting)

<a id="install"></a>
<a id="installation"></a>

## Installation and builds

### Requirements

| Component | Requirement |
| --- | --- |
| Python | 3.11+; the complete framework integration suite runs on Python 3.12 |
| OS and architecture | Linux / macOS, x86_64 / arm64; native packaging currently does not support Windows |
| Installing a prebuilt native wheel | No Go or C compiler needed; the wheel must match the OS, CPU, and system runtime |
| Source, editable, or sdist installation | Go 1.20+, a working C compiler, `CGO_ENABLED=1`, and network access or caches for build dependencies |
| Database and model | Embedded SQLite and a native TC by default; basic examples need no model API, Java Seata Server, or Nacos |

The current CoW implementation reads and writes an isolated Git-format object
store directly. Normal snapshot and restore operations need no external `git`
executable and leave the application's own `.git` repository intact.

### Install from the complete source checkout

Start at the repository root. Subsequent Python examples assume this virtual
environment:

```sh
cd sdks/python
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

Python 3.11 also supports the core SDK. During installation, the
[Hatch build hook](hatch_build.py) builds `seata-agent-daemon` and `seata-agent-ctl`
into `seata_agent/bin/`. Use the complete repository; copying only `sdks/python`
does not supply the required Go module.

Install optional framework adapters and development tools as needed, still from
`sdks/python`:

```sh
python -m pip install -e '.[langchain]'
# Choose other integrations individually or combine them:
python -m pip install -e '.[langgraph,pydantic-ai,mcp]'
# pytest, Ruff, build tools, and protobuf generation:
python -m pip install -e '.[dev]'
```

Optional framework modules are imported only when used. The core SDK does not
require these extras.

### Install a native wheel

If you have a build artifact for your platform, install the actual file in a
Python virtual environment:

```sh
python -m pip install /path/to/seata_agent-0.1.0-py3-none-PLATFORM.whl
# Append an extra to the actual wheel path when using LangChain:
python -m pip install '/path/to/seata_agent-0.1.0-py3-none-PLATFORM.whl[langchain]'
```

Replace `PLATFORM` with the artifact's actual platform tag. Current Linux wheels
use `linux_x86_64` / `linux_aarch64` and must match the host's libc and runtime;
they do not claim `manylinux` / `musllinux` portability. macOS tags reflect the
binary's actual deployment target. These instructions do not assume that this
version is published on PyPI.

Wheels include the SDK, both native binaries, and their Python command entry
points. Repository `examples/`, `tests/`, and `generate.sh` are not installed by
the wheel. Use a complete source checkout for the repository examples and tests.

### Build distributions and check the installation

In a source virtual environment with the `dev` extra installed:

```sh
python -m build --wheel --sdist
python -c 'from seata_agent import agent_tx, SeataAgentClient; print(type(agent_tx).__name__)'
seata-agent-daemon --help
seata-agent-ctl --help
```

Artifacts are written to `dist/`. The sdist includes the required Go source;
installing it still compiles native binaries locally. Installing a native wheel
requires no such compilation. The build hook rejects `GOOS` / `GOARCH` values
that differ from the host and rejects `CGO_ENABLED=0`.

<a id="local-usage"></a>

## Local usage and lifecycle

### Synchronous scripts

Save the opening example as `hello.py` and run `python hello.py` to
print `Hello, world`. `sync_transaction()` uses a dedicated background event
loop. Inside the scope, call plain `def` tools and `agent_tx.sql` methods directly,
without `await`. A normally completed synchronous scope closes its SDK transport.

```python
from seata_agent import agent_tx, SideEffectLevel

@agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
def status() -> dict:
    return {"status": "ready"}

with agent_tx.sync_transaction(transaction_name="sync-status") as tx:
    print(tx.xid, status())

agent_tx.close_sync()  # Optional: normal scope exit already closes the transport.
```

Do not call `sync_transaction()` on a thread with an active event loop.
Tools defined with `async def` retain their await calling convention; async
applications should use the interface below.

### Asynchronous applications

Save this standalone program as `async_hello.py` and run it:

```python
import asyncio
from seata_agent import agent_tx, SideEffectLevel

@agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
async def status() -> dict:
    return {"status": "ready"}

async def main():
    async with agent_tx:
        async with agent_tx.transaction(context_messages=[]) as tx:
            print(tx.xid, await status())

asyncio.run(main())
```

`async with agent_tx` manages `start()` / `close()`. Transactions also connect on
demand, so explicit `start()` (or its alias `connect()`) is optional. In async
code, calls to decorated plain `def` tools also require `await`; the SDK schedules
their execution.

A live client belongs to its event loop. Close it with `await client.close()` on
that loop before reusing it on another. A cleanly closed global `agent_tx` can be
used sequentially in synchronous scopes and subsequent `asyncio.run()` calls.
Transaction state is context-local; independent async tasks can own separate
transactions. One client permits one synchronous scope at a time. Avoid nested
transactions and recursive SDK tool calls from a tool or compensation function.

If `SeataRecoveryPendingError` occurs, retain the original worker, event loop,
and resources as described under [recovery](#recovery). Exiting the process does
not establish that rollback completed.

### Default daemon and persistent state

`agent_tx` is equivalent to `SeataAgentClient(auto_start_daemon=True)`.
The default socket is `/tmp/seata-agent-<uid>.sock`; clients under the same user
reuse one local daemon. The native TC and HTTP console use available loopback
ports, with actual addresses recorded in runtime metadata.

```text
~/.seata-agent/
├── master.key                       # Persistent encryption key
├── data/seata_agent.db               # Transaction, branch, and receipt state
├── data/business.sqlite              # Default SQL datasource: default
├── shadow/                          # Workspace snapshots
├── logs/daemon.log
├── run/daemon.json                   # PID, socket, and bound addresses
├── run/daemon.pid
└── python/<client-identity>/callbacks.sqlite  # Python callback journal
```

If the home directory is unavailable or unwritable, the SDK and daemon use a
private `/tmp/seata-agent-<uid>/` fallback. Locate default state with
`seata_agent.daemon_supervisor.runtime_state_directory()` rather than hard-coding
the home path.

SDK `close()` closes only its connection and callback worker. The shared UID
daemon remains running after Python exits; idle daemon reaping is not currently
implemented. Keep the daemon and Python callback owner available until commit,
compensation, or subsequent recovery has been confirmed.

<a id="deployment"></a>

## Independent daemon deployment

Here, “independent” means a service manager or operator starts the daemon, and the
Python SDK connects to it. The same transaction and tool APIs apply; replace the
global `agent_tx` with your own `client`.

### 1. Prepare the daemon and client

If you installed a native wheel or the SDK from source, your virtual environment
already provides both commands:

```sh
seata-agent-daemon --help
seata-agent-ctl --help
```

Alternatively, build the Go commands from the complete repository on the daemon's
host. Run these commands from the repository root:

```sh
CGO_ENABLED=1 go build -o bin/seata-agent-daemon ./cmd/seata-agent-daemon
CGO_ENABLED=1 go build -o bin/seata-agent-ctl ./cmd/seata-agent-ctl
```

In the steps below, replace `seata-agent-daemon` / `seata-agent-ctl` with the
absolute paths to those binaries. The Python worker still needs the Python SDK.

### 2. Create persistent directories, configuration, and application tables

Run this in the daemon's terminal. Private directories and a short UDS path help
avoid Unix socket path length limits:

```sh
export SEATA_SERVICE_DIR="$HOME/seata-agent-service"
export SEATA_SERVICE_SOCKET="/tmp/seata-agent-service-$(id -u)/agent.sock"
umask 077
mkdir -p "$SEATA_SERVICE_DIR/state" "$SEATA_SERVICE_DIR/shadow" "$(dirname "$SEATA_SERVICE_SOCKET")"
cd "$SEATA_SERVICE_DIR"

cat > agent.yaml <<EOF
store_path: state/transactions.db
master_key_path: state/master.key
shadow_dir: shadow
socket_path: ${SEATA_SERVICE_SOCKET}
grpc_address: ""
http_address: 127.0.0.1:18092
tc:
  mode: standalone
  address: 127.0.0.1:18091
  recovery_interval: 1s
  max_retries: 10
callback_timeout: 30s
transaction_timeout: 1m
sql_data_sources:
  app:
    driver: sqlite3
    dsn: state/business.sqlite
mcp_manifest: ""
EOF

python - <<'PY'
import sqlite3
with sqlite3.connect("state/business.sqlite") as db:
    db.execute("CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, balance INTEGER)")
    db.execute("INSERT OR IGNORE INTO accounts VALUES(1, 1000)")
PY
```

Relative paths in this configuration resolve from the **daemon process's working
directory**, not the YAML file's directory. Set `WorkingDirectory` in your service
manager, or use absolute paths throughout. If another local service uses `18091`
or `18092`, change the configuration and the control-plane address accordingly.
See [config.example.yaml](../../docs/agent/config.example.yaml) for the full configuration.

### 3. Start the daemon

Start it in the foreground from the directory above and keep the terminal open:

```sh
seata-agent-daemon --config "$SEATA_SERVICE_DIR/agent.yaml"
```

Startup creates a missing master key and opens the persistent state.
`--silent-daemon` only redirects output to the runtime log; it does not background
the process. Use systemd, launchd, or your existing process manager for a persistent
service. In configuration mode, explicitly provide the datasource and HTTP settings
you need. Supplying startup overrides such as `--socket-path` does not preserve all
the settings injected by zero-config mode.

### 4. Connect Python to the independent daemon

Open another terminal and activate the virtual environment containing the SDK.
Save the following program as `service_client.py` and run it. Its `socket_path`
must match the server configuration; `app` refers to `sql_data_sources.app` in the YAML:

```python
import asyncio
import json
import os
from pathlib import Path

from seata_agent import SeataAgentClient, SideEffectLevel

client = SeataAgentClient(
    socket_path=f"/tmp/seata-agent-service-{os.getuid()}/agent.sock",
    auto_start_daemon=False,
    session_id="service-demo-worker",
    journal_path=Path.home() / ".seata-agent" / "clients" / "service-demo.sqlite",
    rpc_timeout=30,
    recovery_timeout=10,
)

@client.tool(level=SideEffectLevel.L0_READ_ONLY)
def worker_status() -> dict:
    return {"worker": "service-demo-worker", "status": "ready"}

async def main():
    async with client:  # Connect only; an unavailable daemon raises a connection error.
        async with client.transaction(transaction_name="service-debit") as tx:
            print(tx.xid, await worker_status())
            await client.sql.execute(
                "app", "UPDATE accounts SET balance=balance-? WHERE id=?", [25, 1],
            )
            rows = await client.sql.query("app", "SELECT * FROM accounts WHERE id=?", [1])
            print(json.loads(rows.query_rows_json))
        states = await client.list_transactions(status_filter="COMMITTED")
        print([(item.xid, item.status) for item in states.transactions])

asyncio.run(main())
```

The balance is `975` after the first run. Each run creates a new XID and deducts
another `25`. A stable session and journal let the same logical worker reconnect
its callbacks after a restart; they do not make the business operation idempotent
across transactions. Different active workers should use separate `session_id`
values and journal files. The independent daemon keeps running after the client
closes or exits.

### 5. Inspect and stop the service

For a configured daemon, specify its HTTP address explicitly rather than relying
on discovery metadata for the default UID daemon:

```sh
seata-agent-ctl --addr http://127.0.0.1:18092 status
seata-agent-ctl --addr http://127.0.0.1:18092 list
seata-agent-ctl --addr http://127.0.0.1:18092 list --status COMMITTED
# Replace XID with the actual transaction ID:
seata-agent-ctl --addr http://127.0.0.1:18092 inspect XID
```

Open `http://127.0.0.1:18092` in a browser to view transactions, SQL/file diffs,
locks, and approvals. Once the relevant transactions have reached terminal states,
press Ctrl+C in the daemon's foreground terminal, or use your service manager's
stop command. Stopping the Python client does not stop the daemon.

### Deployment constraints and persistence

- Run Python and the daemon as the same user. The UDS has private permissions;
  a sidecar must share the socket directory and use compatible UIDs, file
  permissions, and socket paths.
- File snapshots and file claims use actual paths accessible to the daemon.
  In containers, mount the application workspace at the same absolute path for
  both processes. Sharing only the socket is insufficient to restore Python file writes.
- SQLite and other SQL connections open in the daemon. `dsn_name` is a configuration
  key; the SDK does not upload DSNs or expose a Python API for dynamically
  registering datasources.
- HTTP and optional TCP gRPC listeners currently support loopback only and provide
  no remote authentication. Setting `grpc_address` does not switch the Python SDK
  to TCP. A remote TC and the SDK-to-daemon connection are separate layers; see the
  [daemon deployment guide](../../docs/agent/README.md) for TC modes and database drivers.
- Persist the transaction store, master key, shadow snapshots, application database
  and undo data, and every worker's callback journal. Encrypted state depends on
  the original master key; do not replace it with a new key and continue reading
  old state. Back up a consistent set of state and keys. A socket or PID backup
  alone cannot restore the service.
- Saga/L3 functions still execute in the Python worker. A surviving daemon cannot
  replace missing Python callbacks or application connections. See
  [exception recovery](#recovery) for handling unconfirmed transactions.

<a id="api-reference"></a>

## SDK API and parameters

### Default entry point and explicit clients

```python
from seata_agent import agent_tx, SeataAgentClient, SideEffectLevel, ToolSpec
```

`agent_tx` is the default `SeataAgentClient` instance. Both expose the same API.
Construction and tool registration are lazy: the first `start()`, transaction, or
transaction-list request establishes the connection.

| `SeataAgentClient(...)` parameter | Default / purpose |
| --- | --- |
| `socket_path` | `None` → `/tmp/seata-agent-<uid>.sock`; sets the UDS path |
| `auto_start_daemon` | Uses `auto_start=True` when omitted; set to `False` for a separately managed daemon |
| `auto_start` | Compatibility option; `auto_start_daemon` takes precedence when both are supplied |
| `daemon_bin` | Path to the native executable used for automatic startup; does not select the connection address |
| `session_id` | Random UUID by default; configure a stable logical worker ID for callback reconnection, up to 512 UTF-8 bytes |
| `journal_path` | Private callback SQLite path derived from the socket and session identity by default |
| `rpc_timeout` | Timeout for one RPC, in seconds; default `30` |
| `lease_interval` | Renewal interval derived from the transaction timeout by default; accepts a positive number of seconds |
| `recovery_timeout` | Window for waiting for commit/rollback confirmation, in seconds; default `5`; expiration does not establish that rollback completed |

Native executable lookup order: `daemon_bin` → `SEATA_AGENT_DAEMON_BIN` → bundled
`seata_agent/bin/` → repository `bin/` → `PATH`. When a nondefault socket permits
SDK-managed startup, it uses a private supervisor and persistent state under
`~/.seata-agent/sdk/<socket-hash>/`. This compatibility mode does not configure
the default SQL datasource or HTTP console. Its private supervisor stops only
processes it owns when Python exits. Use the explicit YAML deployment described
above when you need SQL, a console, or an externally managed process lifecycle.
The SDK does not stop a reused external daemon.

### Client methods

Async callers must `await` the asynchronous methods below. Plain Python tools
and `sql` methods also support dispatch within a synchronous transaction scope.

| API | Purpose |
| --- | --- |
| `transaction(**options)` | Create an asynchronous transaction context |
| `sync_transaction(**options)` | Create a synchronous transaction context |
| `tool(function=None, *, name=None, spec=None, compensate_fn=None, **options)` | Register/wrap a transactional tool; choose either `spec` or individual ToolSpec options |
| `await start()` / `await connect()` | Start the connection and callback worker; aliases normally called automatically when needed |
| `async with client` | Start/close the connection on the current event loop; pending outcomes require resources to remain available |
| `await close(force=False)` / `await aclose(force=False)` / `close_sync(force=False)` | Close this client; nonterminal transactions prevent closure by default, while `force=True` explicitly abandons local ownership |
| `await list_transactions(status_filter="")` | Return a protobuf response with records in `.transactions`; status values are uppercase, such as `COMMITTED` |
| `register_callback(name, function, *, takes_mapping=False, xid=None)` | Register a forward, probe, or compensation callback; receives keyword arguments by default, or the complete argument mapping with `takes_mapping=True` |
| `await execute_tool(name, args, spec, executor=None, *, idempotency_key=None, output_taint_tags=(), staged_result_transform=None)` | Submit an explicitly classified tool step; `executor` receives an argument mapping; decorators are usually more convenient |
| `await sql.execute(dsn_name, statement, bind_args=(), *, step_index=None)` | Execute transactional DML against a named daemon datasource |
| `await sql.query(dsn_name, statement, bind_args=(), *, step_index=None)` | Execute a transactional query; `.query_rows_json` contains a JSON string |
| `await run_with_autoreplan(agent_fn, context_messages, max_attempts=3, **options)` | Replan in a new transaction after confirmed rollback |
| `autoreplan(max_attempts=3, **options)` | Async function decorator providing the same replanning behavior |
| `await register_security_claim(claim_id, bound_file_paths, *, branch_id=None, claim_type="validation")` | Bind a completed producer branch to canonical file hashes |
| `register_transaction_cleanup(xid, cleanup)` | Release synchronous/asynchronous resources held by this client's transaction after terminal confirmation |
| `await recover_transaction(xid)` | Continue recovery of a pending-commit or aborted transaction still retained by this client; returns its Transaction |

`current_transaction` is the transaction belonging to the current context.
During an actual callback, `current_callback_command` supplies its `command_id`,
XID, branch, command type, and other identifiers. `unknown_callbacks` exposes
unknown executions recorded in the local journal. `session_id` and `journal_path`
are useful for diagnosis. `stub` is the underlying protobuf stub available after
connection; ordinary applications do not need to bypass the transaction APIs.

Each `list_transactions()` record contains `xid`, `session_id`, `tx_name`,
`status`, `started_at_ms`, and `branch_count`. Security claim responses expose
`.registered` and `.captured_artifact_hashes`. These responses and rewind memory
are protobuf objects.

### Transaction options and objects

`transaction()`, `sync_transaction()`, and autoreplan transaction configuration
accept these options:

| Parameter | Default / behavior |
| --- | --- |
| `context_messages` | `None`; supply a mutable message list to enable conversation rewind after confirmed rollback |
| `context_message_index` | Message-list length on entry by default; may select an earlier valid checkpoint |
| `rewind_message_factory` | Creates a dictionary system message by default; frameworks can supply their own message constructor |
| `transaction_name` | `"agent-transaction"`; identifies the transaction in audit views |
| `timeout_ms` | `60000`, a positive int32 in milliseconds; active transactions renew their leases |
| `swallow_rollback_exception` | `False`; `True` suppresses only the confirmed-rollback exception; autoreplan rejects this option |
| `metadata` | Empty mapping by default; string metadata sent to the daemon |

The object returned by `async with client.transaction() as tx` exposes `xid`,
`aborted`, `failure`, `commit_pending`, `last_branch_id`, and `rewind_memory`.
`tx.abort(error)` marks the transaction aborted and leaves physical rollback to
the context owner. `await tx.rollback(reason, failed_tool_name)` explicitly
requests rollback and returns its rewind payload. `await tx.commit()` explicitly
commits; normally the context can handle this automatically. A synchronous scope
returns the same transaction object. Use an asynchronous scope when calling
these asynchronous control methods manually.

`timeout_ms` is a renewable protocol lease, not a hard wall-clock limit for the
entire agent run. Applications can use `asyncio.timeout(...)` to limit elapsed
runtime, but must still confirm the physical commit/recovery outcome after
cancellation. `rpc_timeout` and `recovery_timeout` configure different layers,
both in seconds.

### Low-level calls, cleanup, explicit commit, and abort

This standalone program calls a tool without a decorator. The second call with
the same XID and key replays the stored result:

```python
import asyncio
from tempfile import TemporaryFile
from seata_agent import agent_tx, SideEffectLevel, ToolSpec

calls = 0

def raw_read(prefix: str) -> str:
    global calls
    calls += 1
    return prefix + "ready"

agent_tx.register_callback("raw_read", raw_read)

async def main():
    await agent_tx.connect()
    async with agent_tx.transaction() as tx:
        resource = TemporaryFile(mode="w+")
        agent_tx.register_transaction_cleanup(tx.xid, resource.close)
        for _ in range(2):
            result = await agent_tx.execute_tool(
                "raw_read", {"prefix": "status="},
                ToolSpec(level=SideEffectLevel.L0_READ_ONLY),
                idempotency_key="read-once",
            )
        assert result == "status=ready" and calls == 1
        await tx.commit()
    assert resource.closed

    async with agent_tx.transaction() as tx:
        tx.abort(ValueError("Operation cancelled by the application"))
        recovered = await agent_tx.recover_transaction(tx.xid)
        memory = await tx.rollback()  # Already rolled back; returns the same confirmed result.
        assert recovered.rewind_memory.xid == memory.xid
    await agent_tx.close()

asyncio.run(main())
```

Without an explicit `xid`, callbacks registered inside a transaction bind to
that transaction; callbacks registered outside a scope belong to the client.
Prepared branches retain the callback bindings captured at preparation time.
Cleanup functions must belong to a nonterminal transaction still owned by this
client. Normal completion/recovery runs cleanup after terminal confirmation.
`close(force=True)` also releases these local resources and abandons ownership;
it does not confirm a physical terminal outcome. This hook can extend the
lifetime of resources such as HTTP or MCP sessions.

<a id="tool-contracts"></a>

## Tool levels, Saga, and L3

| `SideEffectLevel` | Execution and recovery contract |
| --- | --- |
| `L0_READ_ONLY` | Execute reads immediately; outputs may carry source taints |
| `L1_SQL_AT` | Use `client.sql`; ordinary SQL functions cannot be classified through `ToolSpec` / `@tool` |
| `L2_SAGA_API` | Execute an external API immediately; recover a failed transaction through an actual compensation function |
| `L2_SANDBOX_COW` | Snapshot the declared workspace first; rollback restores file contents, modes, symbolic links, and other supported state |
| `L3_DEFERRED_TCC` | Stage encrypted arguments and return a staged receipt; invoke the physical function during commit |

CoW snapshots cover business files inside the declared workspace, excluding
`.git` and `.seata-agent` management directories. Business orchestration calls
tools in sequence from the outer scope; wrapped tools call ordinary business
functions internally. Undeclared database connections, writes outside the
workspace, and third-party actions without compensation do not have these
recovery contracts.

### `ToolSpec` and decorator parameters

`compensate_fn`, `name`, and `spec` are decorator parameters. Other individual
classification options correspond to `ToolSpec(...)` fields:

| Parameter | Usage |
| --- | --- |
| `level` | Required side-effect classification |
| `compensate_fn` | Python Saga compensation function; registered automatically with inferred arguments |
| `compensate_tool_name` / `compensate_arg_cel` | Registered callback name and explicit argument expressions |
| `before_probe_tool_name` / `before_probe_arg_cel` | Read an actual before image before an update-style Saga action |
| `resource_id_extractor_cel` | Override extraction of the returned resource ID |
| `workspace_dir` | Required for CoW; actual business directory, optionally `lambda args: ...` |
| `lock_key` | String or `lambda args: ...` declaring a semantic lock across transactions |
| `require_human_approval` | Require human review before L3 commit; default `False` |
| `custom_mock_receipt_json` | Explicit staged JSON template; may also be inferred from the return type |
| `taint_tags` | Tuple of source labels attached to tool output |

A directly constructed Saga `ToolSpec` requires `compensate_tool_name`.
For automatically registered Python compensation, pass `compensate_fn` to
`@client.tool(...)`.

### Automatic Saga arguments and before probes

For a create/delete pair, a compensation function such as
`delete_resource(resource_id: str)` can be supplied with
`compensate_fn=delete_resource`. When the forward function returns an `id`, the
SDK automatically binds `forward_result.id` to the `resource_id` argument.
Each parameter checks the actual `forward_result`, then `before_image`, then
`forward_args`. ID aliases such as `vm_id` are supported; `id` also checks `uid`
and `resource_id`. Missing values can use finite, JSON-compatible Python defaults.
A missing required value fails before compensation dispatch and leaves recovery
pending. `*args` and `**kwargs` are not synthesized.

Compensation parameters named `forward_args` / `args`, `forward_result` / `result`,
and `before_image` / `before` receive the complete corresponding mapping.
Explicit CEL mappings override individual fields. Resource ID inference prefers
result `id`, `uid`, and `resource_id`; physical integer provider IDs are recorded
as strings in rewind memory.

Update APIs can explicitly register probes and compensation. This configuration
fragment assumes actual `inspect_account`, `restore_account`, and `update_account`
functions, with an existing outer transaction:

```python
from seata_agent import SideEffectLevel, ToolSpec

client.register_callback("inspect_account", inspect_account)
client.register_callback("restore_account", restore_account)
spec = ToolSpec(
    level=SideEffectLevel.L2_SAGA_API,
    before_probe_tool_name="inspect_account",
    before_probe_arg_cel={"account": "forward_args.account"},
    compensate_tool_name="restore_account",
    compensate_arg_cel={
        "account": "forward_args.account",
        "previous_quota": "before_image.quota",
    },
    resource_id_extractor_cel="forward_result.id",
    lock_key=lambda args: f"agent_lock:account:{args['account']}",
)
# update_account receives an argument mapping and calls the actual provider.
result = await client.execute_tool("update_account", {"account": "demo", "quota": 20}, spec,
                                   executor=update_account)
```

Compensation functions must actually delete, refund, or restore configuration.
The SDK cannot infer a provider's physical outcome from a function name.
`current_callback_command.command_id` can serve as a stable idempotency key when
the provider supports it.

### Typed L3 receipts and symbolic binding

Annotate a return type with a dataclass, Pydantic v2 `BaseModel`, or `TypedDict` to
let the SDK generate a typed staged receipt. IDs must be strings. Fields such as
`id` and `transfer_id` contain `__seata_ref://branch_<id>/$.field` before commit.
Later L3 branches can consume these values; FIFO commit substitutes actual
outputs before execution. The [typed-chain tests](tests/test_schema_mock.py)
cover dataclass → Pydantic → TypedDict dependencies.

Non-ID fields should have suitable literal defaults. Inference rejects numeric
IDs, unsupported required scalars, string constraints that cannot hold symbolic
values, default factories, non-init dataclass fields, and complex Pydantic aliases.
For complex types, use string IDs and simple defaults, or supply an explicit
`custom_mock_receipt_json` and handle the JSON receipt yourself. Registration does
not run constructors, validators, or default factories. Creating a staged typed
instance later performs its normal validation.

Staged objects already returned to callers are not rewritten in place after
commit. Physical JSON results are not reinterpreted as staged types. A staged
receipt establishes only that an action was prepared; it does not prove delivery
or payment. After a global commit decision is durable, a failed L3 confirmation
requires continued commit recovery or provider reconciliation. Physical L3 actions
follow the provider's idempotency and confirmation contract.

### Human approval

Set `require_human_approval=True` on an L3 tool to wait for external review during
commit. Its worker and resources must remain available. The CLI discovers the
default daemon's address automatically:

```sh
seata-agent-ctl status
seata-agent-ctl list --status AWAITING_APPROVAL
seata-agent-ctl inspect XID
seata-agent-ctl approve XID BRANCH_ID --approver operator --comment reviewed
seata-agent-ctl reject XID BRANCH_ID --approver operator --reason rejected
```

For a separately managed daemon, add the global option
`--addr http://127.0.0.1:18092`. Approval binds staged arguments, the current
workspace, active claims, and security labels to a digest/HMAC; changed state
invalidates the previous approval. Rejection requests rollback. Approval still
requires state revalidation and final policy checks before the physical action.

<a id="sql-and-security"></a>

## SQL, idempotency, and security claims

### SQL datasources and results

The local zero-configuration datasource is named `default`; the separate
deployment example uses `app`. Create business tables through application
migrations. The transaction SQL API executes DML and queries on existing tables.
It returns protobuf responses:

```python
# Inside an async function, with client connected and an outer client.transaction():
changed = await client.sql.execute(
    "app", "UPDATE accounts SET balance=balance-? WHERE id=?", [25, 1],
)
print(changed.branch_id, changed.rows_affected, changed.last_insert_id)
rows = await client.sql.query("app", "SELECT balance FROM accounts WHERE id=?", [1])
print(json.loads(rows.query_rows_json))
```

Placeholders follow the configured database driver; the SQLite example uses `?`.
`step_index` can specify a stable transaction-local step number; it increments
automatically by default. See the [daemon SQL guide](../../docs/agent/README.md)
for generic MySQL/PostgreSQL drivers, the `seata-at-mysql` / `seata-at-postgres`
native AT modes, and their undo-table requirements. SQL image mismatches and
external dirty writes remain pending for reconciliation; they do not establish
that recovery completed.

### Idempotency boundaries

`execute_tool(..., idempotency_key="operation-42")` fixes a step's identity within
the current XID. The same key must identify the same action, arguments, and
classification; retries return the durable result. Direct decorated calls allocate
new steps. A new XID is a new transaction; matching sessions or arguments do not
automatically deduplicate it.

Third-party APIs should use their own idempotency and receipt-query mechanisms.
A callback's stable `command_id` can deduplicate the same physical command at the
provider. A fresh random key must not hide the unknown outcome of an earlier
command.

### Taints, claims, and locks

Declare sources through `taint_tags=(...)` or
`execute_tool(..., output_taint_tags=(...))`. Canonical labels are
`TAINT_CONFIDENTIAL`, `TAINT_UNTRUSTED_EXT`, and `TAINT_UNVERIFIED_CODE`.
Labels can propagate through causal value/file relationships. Tainted outbound
actions require an explicit L3 human-approval path accepted by policy; otherwise
policy denies them.

Call `await client.register_security_claim("scan_ok", [absolute_file_path])` after
the validation tool completes. It binds `tx.last_branch_id` by default, or an
explicit `branch_id=`. Commit validates canonical regular-file hashes. File
changes break the claim, and rollback revokes it. Do not recursively invoke a
transactional tool chain from inside another SDK tool.

SQL row locks and tool `lock_key` semantic locks remain held through physical
recovery. The native wait-for graph detects deadlocks and rejects a participant.
Locks constrain only operations participating in the protocol; concurrent writes
that bypass the SDK still require reconciliation.

<a id="recovery"></a>

## Rollback, replanning, and pending recovery

### Rollback and conversation rewind

`context_messages=messages` checkpoints the mutable list's length on transaction
entry. After physical rollback is confirmed, the SDK removes messages after the
checkpoint and appends a system rewind message containing recovery summaries,
invalidated resource IDs, revoked claims, and related evidence.
`context_message_index` selects an earlier checkpoint; `rewind_message_factory`
can convert XML into a framework-specific message type.

Business/tool errors should reach the transaction context boundary, which owns
recovery. Completed recovery raises `SeataTransactionRolledBackError`; its `.xid`
and `.rewind_memory` support auditing. `swallow_rollback_exception=True` suppresses
only this confirmed-rollback exception, not pending recovery. After an explicit
`tx.rollback()` confirms a terminal outcome, leaving the context does not raise
another exception for that completed rollback.

### Automatic replanning

This standalone program confirms rollback after its first strategy fails, then
changes strategy using the same rewound history. In an application, `plan` may
call a model and business tools; the SDK does not include a model client.

```python
import asyncio
from seata_agent import agent_tx, SideEffectLevel

@agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
def check_plan(strategy: str) -> dict:
    if strategy == "bad":
        raise ValueError("Choose another strategy")
    return {"strategy": strategy}

async def main():
    attempts = 0
    messages = [{"role": "user", "content": "Generate a feasible plan"}]

    async def plan(history):
        nonlocal attempts
        attempts += 1
        strategy = "bad" if attempts == 1 else "fixed"
        history.append({"role": "assistant", "content": strategy})
        return await check_plan(strategy)

    result = await agent_tx.run_with_autoreplan(plan, messages, max_attempts=3)
    assert result == {"strategy": "fixed"} and attempts == 2

    @agent_tx.autoreplan(max_attempts=2)
    async def decorated_plan(context_messages):
        return await check_plan("another-fixed-plan")

    print(result, await decorated_plan([]))
    await agent_tx.close()

asyncio.run(main())
```

`plan` can accept the same message list or take no arguments. The helper opens a
new transaction for each attempt; do not nest another transaction inside it.
`max_attempts` includes the initial attempt. Repeating the same failed action
first receives `[SEATA_LOOP_BREAKER]`; another repetition reaches
`ABORTED_BY_LOOP_BREAKER` and raises `SeataLoopBreakerError`, stopping further
attempts. Autoreplan rejects `swallow_rollback_exception=True`.

Only a confirmed terminal rollback permits replanning. Pending/unknown outcomes,
unresolved commit, approval waiting, cancellation, and other `BaseException`
conditions do not authorize another business execution.

### Pending and unknown execution outcomes

| Exception | Application response |
| --- | --- |
| `SeataTransactionRolledBackError` | Physical recovery is confirmed; inspect rewind memory and consider a new plan |
| `SeataLoopBreakerError` | The terminal loop-breaker state has been reached; stop retrying the same action |
| `SeataToolDeniedError` | The protocol/policy denied the current action; assess the context owner's final outcome outside the transaction |
| `SeataRecoveryPendingError` | The outcome is unconfirmed; retain the worker, event loop, history, and business resources for continued recovery/reconciliation |
| `SeataRetryableCallbackError` | A callback explicitly reports provider-proven safe retry or a reliable idempotency guarantee |
| `SeataError` | Base SDK error; handle according to the specific cause |

For a pending outcome, `await client.recover_transaction(error.xid)` operates
only on transactions **still retained in that client's memory**. It continues
the original commit or rollback. A sent/durable commit cannot become rollback
because its response was lost. This method cannot reconstruct an arbitrary XID,
clear an unknown-execution fence, inject a replacement receipt, or blindly rerun
forward actions.

This recovery function is a fragment for a long-lived worker. The caller must
retain the same client, loop, messages, callbacks, and provider sessions, and
complete provider reconciliation or external review first when needed:

```python
from seata_agent import SeataRecoveryPendingError

async def recover_owned_transaction(client, error: SeataRecoveryPendingError):
    states = await client.list_transactions()
    print([(item.xid, item.status) for item in states.transactions if item.xid == error.xid])
    # Still pending: return control to the original worker's recovery/operations flow.
    tx = await client.recover_transaction(error.xid)
    return tx.rewind_memory if tx.aborted else {"xid": tx.xid, "committed": True}
```

`close()` refuses nonterminal transactions by default. `close(force=True)` and
`close_sync(force=True)` explicitly abandon local worker ownership; neither
proves physical rollback or safe retry. A pending synchronous scope retains its
background worker.

After a worker restarts, stable `session_id` and `journal_path` values allow the
callback channel to reconnect. Completed receipts replay without reexecution.
The application must re-register actual callbacks and restore their business
contexts. This does not restore lost Python closures, the original Transaction
object, or its message list. A callback marked `executing` in the journal before
worker death has an unknown outcome and is not automatically rerun. Use
`client.unknown_callbacks` to reconcile it with provider receipts.

`SeataLoopBreakerError` extends `SeataTransactionRolledBackError`; catch the
subclass first when distinguishing them. `SeataRecoveryPendingError` exposes
`.xid` and `.operation`.

Provider `TimeoutError`, `ConnectionError`, and `SeataRecoveryPendingError`
do not establish that an action failed; the SDK does not fabricate failed
receipts for them. Raise `SeataRetryableCallbackError` only when the provider
proves that execution did not occur or its idempotency contract guarantees safe
retry. Third-party HTTP-library exceptions may not inherit these built-in
exceptions. Integration code must explicitly translate genuinely unknown network
outcomes into `SeataRecoveryPendingError`. Do not report an ordinary exception
as a known failure after a side effect has occurred but remains unverified.

<a id="integrations"></a>

## Framework integrations

These adapter snippets require their corresponding extras. Where its construction
is omitted, `client` refers to a client created earlier. Except for helpers that
manage transactions themselves, keep the outer transaction open for the entire
agent call and the physical confirmation or compensation lifecycle.

### LangChain

Pass an SDK-decorated function to `as_langchain_tool`. Even when the original
function is a plain `def`, the adapter provides a coroutine for `.ainvoke()` and
preserves its name, signature, and schema:

```python
from seata_agent import agent_tx, SideEffectLevel
from seata_agent.integrations.langchain import as_langchain_tool

@as_langchain_tool
@agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
def read_process_status() -> dict:
    """Read this process's local status."""
    return {"status": "ready"}

async def run_tools():
    async with agent_tx.transaction(context_messages=[]):
        print(await read_process_status.ainvoke({}))
```

Pass the adapted tools to LangChain `create_agent` and run the entire agent inside
an outer Seata transaction. Synchronous `.invoke()` dispatches only within an SDK
`sync_transaction()`; use `.ainvoke()` in other contexts.

The repository includes a [real LangChain release case](examples/langchain_release/README.md)
covering commit, rollback, TOCTOU checks, a persistent HTTP provider, and actual
file and SQL readbacks. From `sdks/python` in a complete checkout, with the
`langchain` extra installed, run:

```sh
export OPENAI_BASE_URL='http://127.0.0.1:3425/v1'
export SEATA_AGENT_MODEL='codex/gpt-6.1-sol'
export OPENAI_API_KEY='<your-local-proxy-key>'
python -m examples.langchain_release.run --scenario all --output-dir /tmp/seata-release-run
```

Use a new output directory for each run. The case requires the default UID socket
to be free of an external daemon so it can isolate its temporary HOME and evidence.
It cleans up the daemon it starts. Live tests require explicit opt-in; ordinary
SDK tests make no model requests.

### LangGraph

`SeataToolNode` (alias `SeataTransactionalToolNode`) uses the real `ToolNode`
execution path and preserves injected `ToolRuntime` state/context. It executes
each batch sequentially within one transaction and stops queued siblings after a
step fails. All forward tools require an explicit spec. Pass probe and
compensation tools through `callback_tools=[...]`.

This async snippet makes no model requests and assumes `client` already exists:

```python
from pathlib import Path
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph
from seata_agent import SideEffectLevel, ToolSpec
from seata_agent.integrations.langgraph import SeataToolNode

workspace = Path("./graph-workspace").resolve()
workspace.mkdir(exist_ok=True)

@tool
def write_graph_note(text: str) -> dict:
    """Write a note inside the graph's transaction workspace."""
    (workspace / "note.txt").write_text(text, encoding="utf-8")
    return {"written": True}

node = SeataToolNode(client, [write_graph_note], {
    "write_graph_note": ToolSpec(
        level=SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace),
    ),
})
builder = StateGraph(MessagesState)
builder.add_node("tools", node)
builder.add_edge(START, "tools")
builder.add_edge("tools", END)
graph = builder.compile()
state = await graph.ainvoke({"messages": [
    HumanMessage("Write a local note"),
    AIMessage("", tool_calls=[{
        "name": "write_graph_note", "args": {"text": "reviewed"},
        "id": "write-note-1", "type": "tool_call",
    }]),
]})
```

Use `node.tools_by_name.values()` when binding tools to a model. Message state
must use the `add_messages` reducer, which `MessagesState` already provides.
After confirmed rollback, the node returns `RemoveMessage(REMOVE_ALL_MESSAGES)`,
the retained history before the tool-calling AIMessage, and a typed system rewind.
Pending recovery does not apply that reducer update. When a client transaction is
already active, the node joins it and its original owner handles recovery.
Tools returning LangGraph `Command` state updates are rejected, and their external
side effects are restored first.

### PydanticAI

`SeataToolset` retains the real toolset and `RunContext` and makes tool execution
sequential. Only tools listed in `specs` are visible to the model; others can serve
as probe or compensation callbacks. `transactional_run` wraps the actual
`agent.run`, captures typed partial messages on failure, and retains resources
through deferred confirmation or compensation. This adapter snippet needs no
model API; it assumes `client` and the preceding LangGraph snippet's `workspace`
already exist:

```python
from pydantic_ai import Agent
from pydantic_ai.models.test import TestModel
from pydantic_ai.toolsets import FunctionToolset
from seata_agent import SideEffectLevel, ToolSpec
from seata_agent.integrations.pydantic_ai import SeataToolset, transactional_run

tools = FunctionToolset()

@tools.tool_plain
def read_local_note() -> str:
    """Read the note created by the preceding LangGraph snippet."""
    return (workspace / "note.txt").read_text(encoding="utf-8")

agent = Agent(TestModel(), toolsets=[SeataToolset(
    tools, client, {"read_local_note": ToolSpec(level=SideEffectLevel.L0_READ_ONLY)},
)])
history = []
result = await transactional_run(agent, client, "Read the note", context_messages=history)
```

`TestModel` is an offline framework test model; replace it with your application's
model. `history` contains PydanticAI `ModelRequest` / `ModelResponse` objects.
Confirmed rollback appends `ModelRequest(parts=[SystemPromptPart(content=xml)])`.
Framework retry, defer, and failure control exceptions abort the transaction;
the model loop must not continue under an aborted XID.

Do not nest `transactional_run` inside an active transaction. For manual
integration, keep `async with agent` open, call `agent.run` inside your own
transaction, and supply a typed rewind factory. When recovery is pending, the
helper transfers resource cleanup to the client until a terminal outcome is
confirmed. It neither reruns the model in the background nor rewinds early.

### MCP client

`TransactionalMCPClient` (alias `SeataMCPClient`) wraps an official
`mcp.ClientSession` that the caller has already initialized. It does not
automatically own the transport lifecycle:

```python
from seata_agent import SideEffectLevel, ToolSpec
from seata_agent.integrations.mcp_client import TransactionalMCPClient

transactional_mcp = TransactionalMCPClient(session, client, {
    "read_note": ToolSpec(level=SideEffectLevel.L0_READ_ONLY),
})
async with client.transaction(context_messages=messages):
    result = await transactional_mcp.call_tool(
        "read_note", {"path": "note.txt"}, idempotency_key="read-note:1",
    )
```

`session` is an initialized session to the business MCP server. Keep it and its
transport open through commit or recovery. Unclassified tools are hidden during
discovery and direct calls are denied. Results retain MCP content, structured
content, and metadata; L3 calls return staged receipts. Callback metadata includes
Seata command, XID, and branch identifiers. The adapter joins the current
transaction. The daemon's manifest-driven MCP gateway is a separate integration;
see [MCP gateway](../../docs/agent/README.md#mcp-gateway).

<a id="verification"></a>

## Verification, development, and benchmarks

These commands require a complete source checkout. Run them from `sdks/python`
after activating the virtual environment and installing all test dependencies.
The `dev` extra does not include framework extras; install them together for the
full suite:

```sh
python -m pip install -e '.[dev,langgraph,langchain,pydantic-ai,mcp]'
# All default SDK tests; live model calls are outside the default testpaths.
python -m pytest -v
# Focused zero-config, typed receipt, and automatic compensation regressions:
python -m pytest -v tests/test_zero_config_dx.py tests/test_auto_cel.py tests/test_schema_mock.py
python -m pytest -v tests/test_benchmark_ablation.py
# Actual LangChain tool execution without model requests:
python -m pytest -v examples/langchain_release/test_agent_tx.py
# Lint and regenerate the shared protobuf bindings:
python -m ruff check seata_agent examples tests
bash generate.sh
```

Zero-config tests use the UID socket and require that no other daemon or worker
is using it. See the [case guide](examples/langchain_release/README.md) for live
model opt-in steps, environment variables, physical readback assertions, and
retained evidence. The [zero-config worker](tests/zero_config_worker.py) exercises
actual SQLite, files, Saga compensation, typed L3 chains, and replanning.

### Existing benchmark evidence and performance thresholds

The [current benchmark report](../../BENCHMARK_REPORT.md) records 100 local
scripted trajectories: 5 modes × 5 cases × 4 repetitions. The four controls are
disclosed manual compensation/context stand-ins. These results measure scenario
objectives and actual side-effect readbacks; they are not a model capability
evaluation or a statistical estimate across independent tasks. The taint case
uses a directly tagged source and does not isolate DAG value/file propagation.

| Mode | Scenario objective achieved | Clean after faults | Stale-ID actions | Tainted outbound blocked |
| --- | ---: | ---: | ---: | ---: |
| Continue baseline | 4/20 | 0/20 | 0/44 | 0/4 |
| Context rewind only | 0/20 | 0/20 | 0/24 | 0/8 |
| Environment rollback only | 0/20 | 8/20 | 20/32 | 0/4 |
| Dual rollback without memory | 0/20 | 8/20 | 0/24 | 0/8 |
| Seata Agent Ultimate | 20/20 | 20/20 | 0/12 | 4/4 |

The retained measurements were taken on Darwin arm64 with Python 3.12.14.
Functional and source-provenance checks passed. Overall Gate 14 acceptance is
**UNMET**: 5 performance targets failed, and the default benchmark command exited
`2`.

| Measured operation | P99 | Requested bound | Result |
| --- | ---: | ---: | --- |
| Read-only UDS ListTransactions | 106.834 µs | <150 µs | PASS |
| Native daemon readiness, 5 fresh-state samples | 578.219 ms | <50 ms | FAIL |
| First zero-config SDK transaction, 5 samples | 182.327 ms | <80 ms | FAIL |
| Cold workspace snapshot | 324.301 ms | <15 ms | FAIL |
| Warm workspace snapshot | 34.846 ms | <15 ms | FAIL |
| Logical loop check | 41.083 µs | <100 µs | PASS |
| Durable first-repeat denial component | 8.984 ms | <0.1 ms | FAIL |
| WFG DFS component | 89.083 µs | <100 µs | PASS |

Durable Begin+Commit P99 was `121.0015 ms`, a separate measurement from read-only
IPC. First-use SDK samples measure the complete first transaction, not just
process startup. Startup clocks exclude Python imports and do not evict OS page
caches. The raw JSON retains every sample and source/binary identity. Host load
and filesystem synchronization costs affect the results. See the report for
workload details, measurement boundaries, confounds, and SQLite/file evidence.
The historical full SDK regression passed 136 tests; passing regressions does
not certify the performance acceptance above.

From the repository root, run the full Gate 14 acceptance check and retain its
Markdown report and raw JSON:

```sh
python3 benchmarks/run_ablation_suite.py --output BENCHMARK_REPORT.md
```

The command exits `0` only when all required functional, performance, and
source-provenance checks pass. Missing or failed checks exit `2` after writing the
evidence. Raw results default to `benchmarks/results/latest.json`.
For diagnostic report generation only, explicitly use:

```sh
python3 benchmarks/run_ablation_suite.py --output BENCHMARK_REPORT.md --report-only
```

`--report-only` can exit `0` while retaining the actual acceptance result and
failed checks. It does not constitute Gate 14 acceptance. These README usage
instructions do not change the historical performance conclusions.

<a id="troubleshooting"></a>

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Source installation cannot find Go or a C compiler | Use a compatible native wheel, or install Go 1.20+ and a C toolchain with CGO enabled; retain the complete repository or a supported sdist. |
| Cannot import `examples` or run pytest | Wheels omit repository cases and tests. Use a complete checkout, run from `sdks/python`, and install the corresponding extras. |
| Connection fails with `auto_start_daemon=False` | Check that the daemon is running, both sides use the same absolute socket path and UID, and private directory permissions are correct. Do not supply an HTTP/TCP URL as the socket path. |
| Datasource does not exist | The local default name is `default`; this guide's configured datasource is `app`. Explicit configuration does not add a default datasource automatically. |
| Missing table or SQL uses the wrong database | Run migrations against the database opened by the daemon. Relative configuration paths resolve against the daemon's working directory. |
| `client is connected to another event loop` | Close the client on its original loop before reuse. Do not move a live transport across loops. |
| Tool requires an active transaction or rejects recursive calls | Put the transaction around the business orchestration and use ordinary business functions inside tools. Do not nest SDK tools or transactions. |
| L3 type inference fails | Use string IDs and suitable literal defaults for non-ID fields. Supply explicit staged JSON for complex schemas. |
| L3 ID remains `__seata_ref://...` | The staged object is not updated in place after commit. Confirm the physical result through actual provider receipts or readbacks. |
| CLI shows another instance | For independent deployment, specify `seata-agent-ctl --addr http://127.0.0.1:PORT ...`. Default discovery points to the UID daemon. |
| Approval keeps waiting or `close()` refuses to exit | Query the actual transaction state and retain the original worker for approval/recovery. Do not treat pending as a failure that permits reexecution. |
| Callback remains `executing` or the provider times out | The result may be unknown. Inspect the journal, command ID, and provider records; reconcile first, then follow the provider's safe retry contract. |

See the [daemon guide](../../docs/agent/README.md) for operational configuration,
native SQL drivers, approval, DLQ, and the MCP gateway. For an actual agent
workflow, see the [LangChain release case](examples/langchain_release/README.md).
