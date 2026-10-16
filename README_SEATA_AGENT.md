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

# Seata Agent

After installing the SDK, these five Python lines start a local transaction:

```python
from seata_agent import agent_tx, SideEffectLevel as L
@agent_tx.tool(level=L.L0_READ_ONLY)
def hello(): return {"hello": "Seata"}
with agent_tx.sync_transaction():
    print(hello())
```

The first transaction starts the bundled daemon and connects over a Unix socket.
Importing the package and registering tools do not start processes or create
transaction state. An async owner uses `async with agent_tx.transaction(...)`
and awaits decorated calls. Plain `def` tools return plain results inside
`sync_transaction()`; `async def` tools keep their async calling convention.

## Install

Use Python 3.11+ on Linux or macOS. From the repository root:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e './sdks/python[dev]'
```

An editable install, wheel build, or source-distribution install compiles
`seata-agent-daemon` and `seata-agent-ctl` through the Hatchling build hook. It
requires Go 1.20+, a C compiler, and CGO for SQLite. Native builds support
x86_64/arm64 on Linux/macOS and must match the Python host. Building may require
network access for Go dependencies. A matching prebuilt native wheel contains
both executables and installs without Go or a local C compiler. Set
`SEATA_NATIVE_WHEEL` to the absolute path of that existing wheel:

```sh
python -m pip install "$SEATA_NATIVE_WHEEL"
```

That wheel path denotes an artifact built for your host; this guide does not
assert that a public release has been published. The installed console commands
forward arguments and signals to the bundled executables. Optional integrations
can be installed with `./sdks/python[langchain]`, `[langgraph]`, `[pydantic-ai]`,
or `[mcp]`. See the [SDK guide](sdks/python/README.md) for the lower-level APIs.

## What a transaction owns

The transaction owner wraps the whole agent attempt. Tools declare their
effects; the coordinator decides commit or rollback and retains recovery state.
Conversation history is rewound only after physical rollback has completed.

```mermaid
flowchart TD
    A[Agent attempt and caller-owned messages] --> B[Python SDK or aggregate MCP gateway]
    B -->|PRE / POST over local RPC| C[Coordinator and standalone TC]
    C --> D[Policy, causal provenance, approval integrity]
    C --> E[Wait-for graph and branch locks]
    C --> F[Encrypted durable state and callback receipts]
    C --> G[Resource managers]
    G --> H[SQL AT undo]
    G --> I[Saga compensation]
    G --> J[Workspace snapshots and diffs]
    G --> K[Deferred physical callbacks]
    C -->|Completed rollback| L[RewindMemory and loop-breaker evidence]
    L --> A
```

| Classification | Physical behavior | Rollback contract |
|---|---|---|
| `L0_READ_ONLY` | Reads immediately; can produce provenance and taint labels. | No external write to undo. |
| `L1_SQL_AT` | Executes through `agent_tx.sql` in a daemon datasource. | Durable SQL undo; business tables must already exist. |
| `L2_SAGA_API` | Executes the real provider function immediately. | Calls the real compensation function with derived or explicit CEL arguments. |
| `L2_SANDBOX_COW` | Captures the declared workspace before the tool executes. | Restores bytes, modes, symlinks and original untracked files; retains a bounded audit diff. |
| `L3_DEFERRED_TCC` | Returns a staged receipt; executes at commit in branch order. | A precommit rollback discards the staged action without dispatching it. |

Classifications are contracts supplied by the integrator. A function described
as read-only must actually be read-only, compensation must implement the
provider's undo, and workspace tools must declare the directory containing
their writes. SQL uses `agent_tx.sql`; `ToolSpec(level=L1_SQL_AT)` is rejected.

## Real Saga rollback and typed deferred chaining

Save this standalone example as `local_transaction.py` and run
`python local_transaction.py` after installation. It uses actual temporary files,
needs no configured daemon or CEL, and verifies both rollback and commit.

```python
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from seata_agent import agent_tx, SeataTransactionRolledBackError, SideEffectLevel as L


@dataclass
class Receipt:
    receipt_id: str
    status: str = "queued"


with TemporaryDirectory(prefix="seata-local-") as temporary:
    root = Path(temporary).resolve()
    resources, workspace = root / "resources", root / "workspace"
    resources.mkdir()
    workspace.mkdir()
    note, delivery, audit = workspace / "note.txt", root / "delivery.txt", root / "audit.txt"
    note.write_text("before\n")
    deleted = []

    def delete_vm(vm_id):
        (resources / vm_id).unlink()
        deleted.append(vm_id)
        return {"deleted": vm_id}

    @agent_tx.tool(level=L.L2_SAGA_API, compensate_fn=delete_vm)
    def create_vm(region):
        vm_id = "vm-" + region
        (resources / vm_id).write_text("allocated\n")
        return {"id": vm_id}

    @agent_tx.tool(level=L.L2_SANDBOX_COW, workspace_dir=str(workspace))
    def write_note(text):
        note.write_text(text)
        return {"written": True}

    @agent_tx.tool(level=L.L3_DEFERRED_TCC)
    def notify(vm_id) -> Receipt:
        delivery.write_text(vm_id + "\n")
        return Receipt("receipt-" + vm_id, "delivered")

    @agent_tx.tool(level=L.L3_DEFERRED_TCC)
    def record_audit(receipt_id):
        audit.write_text(receipt_id + "\n")
        return {"recorded": True}

    messages = [{"role": "user", "content": "release the local service"}]
    try:
        with agent_tx.sync_transaction(context_messages=messages):
            vm = create_vm("failed")
            write_note("dirty\n")
            staged = notify(vm["id"])
            assert isinstance(staged, Receipt) and staged.receipt_id.startswith("__seata_ref://")
            record_audit(staged.receipt_id)
            messages.append({"role": "assistant", "content": "allocated " + vm["id"]})
            assert not delivery.exists() and not audit.exists()
            raise ValueError("release validation failed")
    except SeataTransactionRolledBackError as error:
        assert list(error.rewind_memory.invalidated_resource_ids) == ["vm-failed"]
    assert note.read_text() == "before\n" and list(resources.iterdir()) == []
    assert deleted == ["vm-failed"] and not delivery.exists() and not audit.exists()
    assert messages[-1]["role"] == "system"

    with agent_tx.sync_transaction():
        vm = create_vm("healthy")
        write_note("released\n")
        staged = notify(vm["id"])
        record_audit(staged.receipt_id)
        assert not delivery.exists() and not audit.exists()
    assert delivery.read_text() == "vm-healthy\n"
    assert audit.read_text() == "receipt-vm-healthy\n"
    assert note.read_text() == "released\n" and (resources / "vm-healthy").exists()
    print("rollback, compensation, deferred commit and symbolic binding passed")
```

`compensate_fn` derives the `vm_id` argument from the real result's `id` field.
Mappings prefer result fields, then before-image fields, then original
arguments; missing optional fields retain supported Python defaults. Missing
required compensation values fail closed. Explicit `ToolSpec`/CEL mappings
remain available and take precedence over inferred fields.

Dataclass, Pydantic v2 and TypedDict return schemas can produce typed staged
receipts. String IDs hold references such as
`__seata_ref://branch_123/$.receipt_id`; a later deferred branch binds the actual
durable producer result before dispatch. References must target an earlier
branch in the same transaction. Numeric IDs that cannot hold a reference,
constrained symbolic strings, required unsupported fields and default factories
need an explicit receipt contract; the SDK rejects unsupported inference instead
of inventing physical IDs. Pydantic support requires Pydantic to be installed.

## Replan after completed rollback

This separate script demonstrates the retry owner and actual resource cleanup.
Its small deterministic policy reads the rewind message; an LLM integration can
use the same caller-owned history list.

```python
import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from seata_agent import agent_tx, SideEffectLevel as L


async def main():
    with TemporaryDirectory(prefix="seata-replan-") as temporary:
        resources = Path(temporary)
        deleted = []
        messages = [{"role": "user", "content": "choose a working resource strategy"}]

        async def delete_resource(resource_id):
            (resources / resource_id).unlink()
            deleted.append(resource_id)
            return {"deleted": resource_id}

        @agent_tx.tool(level=L.L2_SAGA_API, compensate_fn=delete_resource)
        async def create_resource(strategy):
            resource_id = "resource-" + strategy
            (resources / resource_id).write_text(strategy)
            return {"id": resource_id}

        @agent_tx.tool(level=L.L0_READ_ONLY)
        async def validate(strategy):
            if strategy == "initial":
                raise ValueError("choose an alternate resource strategy")
            return {"valid": True}

        async def plan(history):
            rewound = any("seata_transaction_rewind" in item.get("content", "") for item in history)
            strategy = "alternate" if rewound else "initial"
            result = await create_resource(strategy)
            history.append({"role": "assistant", "content": "created " + result["id"]})
            await validate(strategy)
            return result["id"]

        try:
            result = await agent_tx.run_with_autoreplan(plan, messages, max_attempts=3)
            assert result == "resource-alternate" and deleted == ["resource-initial"]
            assert sorted(path.name for path in resources.iterdir()) == [result]
            print(result)
        finally:
            await agent_tx.close()


asyncio.run(main())
```

The retry loop starts a new attempt only after confirmed terminal rollback and
rewind. Repeating a previously failed action can be denied by the loop breaker;
the policy must change its tool or arguments. Pending commit, unknown callback
outcomes and cancellation do not authorize an automatic fresh attempt.

For the real-model workflow, use the
[LangChain release agent](sdks/python/examples/langchain_release/README.md).
It drives real SQLite, workspace and loopback HTTP effects through a configured
Chat Completions endpoint and preserves model/tool traces. Its live tests are
opt-in and separate from the deterministic benchmark below.

For LangChain registration, import `as_langchain_tool` from
`seata_agent.integrations.langchain` and apply it outside `@agent_tx.tool(...)`,
or pass an existing SDK-decorated function to it. It returns a `StructuredTool`
with explicit async dispatch and preserves the function's schema, name and
description. Use its `.ainvoke(...)` inside an async SDK transaction, or
`.invoke(...)` inside `sync_transaction()`. Calling `.invoke(...)` without that
sync scope raises a clear error. Plain LangChain `@tool` infers dispatch from
function identity and cannot infer the SDK's context-dependent plain `def`
calling convention.

## Local runtime and recovery

The default standalone runtime uses owner-only directories under
`~/.seata-agent/`: `data/`, `shadow/`, `logs/` and `run/`. Durable state and keys
are private files; the default socket is `/tmp/seata-agent-<uid>.sock`. An
unavailable home can fall back to `/tmp/seata-agent-<uid>/`. TC and console ports
are assigned locally and published in `run/daemon.json`. The default SQLite
datasource is named `default` at `data/business.sqlite`; create business tables
before calling `agent_tx.sql`.

The silent daemon is shared for the OS user and persists after a Python client
exits. Closing the SDK closes its transport; it does not terminate that shared
daemon. Idle auto-reaping is not implemented. Keep the bbolt database, master
key and SQL business/undo state together for recovery; inspect owned runtime
metadata before deliberately stopping the daemon. Explicit configured
deployments and remote TC configuration are covered in the
[daemon guide](docs/agent/README.md).

The TC wait-for graph tracks held and queued transaction branch locks, including
declared semantic locks. It is not a database's internal lock graph. Native
SQLite AT writes serialize physical writes; the benchmark combines real SQL
debits with opposing semantic read locks to exercise the TC cycle detector.

Durable command identities and callback receipts fence duplicate delivery.
When a provider may have performed an action but its result was lost, recovery
stays pending and does not blindly redispatch the physical operation. Provider
idempotency keys and reconciliation remain necessary for ambiguous external
outcomes. A Saga compensation is a provider operation, not arbitrary reversal
of every possible external effect.

## CLI and aggregate MCP gateway

After a default transaction has started the shared daemon, the CLI discovers
its actual console address from private runtime metadata:

```sh
seata-agent-ctl status
seata-agent-ctl list --status AWAITING_APPROVAL
seata-agent-ctl inspect XID
seata-agent-ctl approve XID BRANCH_ID --approver operator --comment reviewed
seata-agent-ctl reject XID BRANCH_ID --approver operator --reason rejected
```

Replace `XID` and `BRANCH_ID` with inspected values. Approval signs the staged
intent and current bound state; changes before physical confirmation can
invalidate it and cause rollback. Approval does not bypass the final policy
guard. `inspect` exposes workspace diffs and recovery information. Use
`--addr http://127.0.0.1:PORT` for an explicitly selected console.

Wrap an existing MCP client configuration by discovering its actual tools:

```sh
seata-agent-ctl mcp wrap \
  --input /absolute/path/client.json \
  --output /absolute/path/client.seata.json \
  --manifest /absolute/path/client.seata.yaml \
  --timeout 30s
```

The wrapper supports stdio, SSE and Streamable HTTP upstreams. It generates a
private annotated manifest and a client configuration with one aggregate
`seata-agent` server. Upstream tools receive stable namespaces and share one TC
and lock manager within that aggregate. Review the generated classification
notes: names and schemas cannot establish that deletion truly compensates
creation. Unknown or irreversible tools are conservatively staged for approval;
file tools require an explicit workspace contract. Generated manifests can
contain upstream credentials and remain owner-only.

Load `client.seata.json` in the MCP host. The generated command is equivalent to:

```sh
seata-agent-daemon mcp-proxy --mcp-manifest /absolute/path/client.seata.yaml
```

This command reserves stdout for MCP JSON-RPC. Logs use stderr. The gateway
exposes `seata_begin_tx`, `seata_commit_tx` and `seata_rollback_tx`; the agent must
own that scope around its upstream calls. Each manifest path has durable private
runtime state under `~/.seata-agent/mcp/<manifest-path-hash>/` and its own socket
and console address. A second stdio host needs another manifest path; separate
aggregates do not share a transaction. Select that runtime's console explicitly
when inspecting or approving MCP work.

## Measured results and limits

The checked-in [benchmark report](BENCHMARK_REPORT.md) and
[raw observations](benchmarks/results/latest.json) retain 100 trajectories:
five modes × five local scenarios × four deterministic repetitions, with at
most two attempts per trajectory. The observed mode totals are:

| Mode | Scenario objective achieved | Clean after every fault | Tainted outbound blocked |
|---|---:|---:|---:|
| Continue_Baseline | 4/20 | 0/20 | 0/4 |
| Context_Rewind_Only | 0/20 | 0/20 | 0/8 |
| Env_Rollback_Only | 0/20 | 8/20 | 0/4 |
| Dual_Rollback_No_Memory | 0/20 | 8/20 | 0/8 |
| Seata_Agent_Ultimate | 20/20 | 20/20 | 4/4 |

These are outcomes of a disclosed deterministic systems workload, not general
LLM success rates or a reproduced research paper. The controls use manual
restoration/compensation stand-ins; Ultimate uses the production SDK and
coordinator. The tagged-source taint case does not isolate DAG propagation, and
the symbolic case tests precommit failure and successful binding rather than
unknown callback replay. Repeated trials are not independent task samples.

On the recorded Darwin arm64 host, the native probe used six 4 KiB files in
three directories and a 32-node wait-for cycle. Times retain fsync costs where
applicable; P99 uses nearest-rank samples:

| Operation | Samples | P50 | P99 | Requested P99 target | Result |
|---|---:|---:|---:|---|---|
| Read-only UDS list | 1000 | 47.833 µs | 106.834 µs | <150 µs upper bound | PASS |
| Durable UDS Begin+Commit | 100 | 51.159 ms | 121.002 ms | No direct target | — |
| Cold snapshot | 100 | 193.721 ms | 324.301 ms | <15 ms | FAIL |
| Warm snapshot | 100 | 24.884 ms | 34.846 ms | <15 ms | FAIL |
| Snapshot restore | 100 | 46.978 ms | 57.986 ms | No direct target | — |
| Logical loop check | 1000 | 5.417 µs | 41.083 µs | <100 µs | PASS |
| Durable first-repeat denial | 20 | 7.110 ms | 8.984 ms | <0.1 ms | FAIL |
| Logical WFG DFS | 1000 | 10.917 µs | 89.083 µs | <100 µs | PASS |
| Fresh native readiness | 5 | 62.634 ms | 578.219 ms | <50 ms | FAIL |
| First zero-config transaction | 5 | 117.390 ms | 182.327 ms | <80 ms | FAIL |
| Warm SDK transaction | 50 | 49.487 ms | 62.294 ms | No direct target | — |

Five requested P99 targets failed in this run, so overall acceptance is
**UNMET**. Functional evidence and source provenance passed. Read-only IPC
latency does not represent durable transaction latency; DFS excludes victim
rollback, and the denial component excludes the full coordinator rollback path.
Startup samples use fresh durable state without evicting OS caches and exclude
Python imports. Host load, storage and the small startup sample count limit
generalization. The report and raw data preserve these failures explicitly.

## Verify and reproduce

From the repository root with the development environment active:

```sh
go test -race ./pkg/agent/... ./cmd/seata-agent-daemon ./cmd/seata-agent-ctl ./benchmarks/agent_probe
python -m pytest -v sdks/python/tests/test_zero_config_dx.py sdks/python/tests/test_auto_cel.py sdks/python/tests/test_schema_mock.py
python -m pytest -v sdks/python/tests/test_benchmark_ablation.py
python3 benchmarks/run_ablation_suite.py --output BENCHMARK_REPORT.md
```

The ablation command writes `benchmarks/results/latest.json` and reports the
retained business/provider databases and daemon log. By default it is a strict
acceptance gate: it writes both reports and exits **2** if any required
functional, timing or provenance check is missing or fails. The final recorded
default run exited 2 because of the five timing failures above. For a diagnostic
run, add `--report-only`; this permits exit 0 while retaining the actual failed
acceptance decision in the artifacts. It does not make the gate pass.

The suite requires the installed SDK and Go build tools; it neither calls a
model nor uses cloud credentials.
For raw component timings alone, run
`go run ./benchmarks/agent_probe --samples 100 --output /tmp/seata-probe.json`.
The probe isolates its state and Unix socket and emits JSON on stdout, with
diagnostics on stderr. See the [SDK tests](sdks/python/tests/) and
[daemon guide](docs/agent/README.md) for additional recovery and datasource checks.
