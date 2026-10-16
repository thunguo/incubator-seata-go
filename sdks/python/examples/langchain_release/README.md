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

# LangChain Release Agent: Zero-Config Transactions, Compensation, and Pre-Commit Validation

This example uses `from seata_agent import agent_tx` directly. A real model runs
through LangChain `create_agent` to reserve a budget, modify configuration, create
a preview, stage a notification, and validate a release. One outer
`agent_tx.transaction(...)` covers every model turn and commits after the agent
finishes. On failure, physical compensation completes before the model receives
Rewind memory; an additional model request checks whether it understands that
old resources are invalid.

Tools operate on actual local SQLite databases, files, and an HTTP service. The
preview and notification provider persists resources and audit events in its own
SQLite database; physical notification delivery creates a local delivery record.
Model requests use the configured live API and consume its request allowance or
incur its usual charges.

## Installation and execution

Python 3.11+ on Linux/macOS is required. Installing from source invokes the SDK's
native build hook and requires Go 1.20+, a C compiler, and network access for
build dependencies. Installing a matching native wheel requires neither Go nor a
C compiler at runtime; see [SDK installation](../../README.md#install).
The example itself does not locate or build the daemon.

Git is recommended. When available, the example initializes a separate business
repository and verifies that CoW preserves its HEAD and index. Without Git, file
restoration assertions still run, but Git metadata preservation is not verified.

Run from the repository root:

```bash
cd sdks/python
python -m pip install -e '.[dev,langchain]'

export OPENAI_BASE_URL='http://127.0.0.1:3425/v1'
export SEATA_AGENT_MODEL='codex/gpt-6.1-sol'
export OPENAI_API_KEY='<proxy-key>'

python -m examples.langchain_release.run \
  --scenario all \
  --output-dir /tmp/seata-langchain-run
```


Replace `<proxy-key>` with a key accepted by your proxy. The endpoint must support
Chat Completions and tool calling. `--output-dir` must be a new or empty directory;
choose another directory for subsequent runs. Omitting it creates and prints a
temporary directory. Use `--scenario commit`, `--scenario rollback`, or
`--scenario toctou` to run one scenario.

`run.py` launches a fresh worker for each scenario and sets
`HOME=<scenario-directory>/home` before importing the global `agent_tx`.
Tool registration is memory-only. On first transaction entry, the SDK starts and
connects to the native daemon through its default flow. Business SQL uses the
`default` datasource at `HOME/.seata-agent/data/business.sqlite`. Before the first
transaction, `DemoLab` creates the application `accounts` table and initializes
the balance to 1000.

[`CaseRuntime`](runtime.py) handles test isolation, a cooperative lock around the
UID socket, startup evidence, and exit cleanup. It does not start a daemon or
write configuration. If another daemon owns `/tmp/seata-agent-<uid>.sock`, it
refuses to run and leaves that process intact; changing HOME does not change the
default socket. Run when no other default-daemon clients are using it. After SDK
shutdown, the test verifies metadata under its private HOME and the actual socket
peer PID before stopping its own daemon. See the [SDK guide](../../README.md) for
the shared daemon lifecycle of ordinary SDK clients.

## What the three scenarios verify

| Scenario | Actual trigger | Acceptance conditions |
| --- | --- | --- |
| `commit` | The model publishes healthy version `v2` | Transaction is `COMMITTED`; balance changes from 1000 to 880; configuration and preview remain; the notification is physically delivered exactly once during commit confirmation. |
| `rollback` | The model publishes `v-broken`; validation reads the provider's persisted unhealthy state and fails | Transaction is `ROLLBACKED`; SQL and files are restored; Saga deletes the preview once; no physical notification exists; Rewind includes invalidated resources. |
| `toctou` | After the health check and file claim, a fault tool changes configuration without rescanning | Pre-commit SHA-256 validation triggers rollback and revokes the claim; SQL, files, and preview are restored; no physical notification exists. |

Assertions verify tool order, actual resource IDs, a single global transaction,
reverse-order compensation, the preexisting untracked `keep.txt`, file byte
hashes, and typed `SystemMessage` history. Each rollback scenario also makes one
request to a model with no bound tools. From the actual Rewind, it must report
transaction status, invalidated-resource count, the failed tool, and why old
resources cannot be reused. It need not repeat invalidated IDs that it has been
instructed not to reference again.

The live model chooses its own tool calls. Missing or reordered calls, incorrect
arguments, and incorrect Rewind interpretation fail the run and retain evidence.
The example does not insert a fixed workflow to conceal model mistakes. A single
passing run does not establish that every model and prompt will pass.

## Connecting the global `agent_tx` to LangChain

[`run.py`](run.py) declares effect levels with `@agent_tx.tool(...)` and uses
[`as_langchain_tool`](../../seata_agent/integrations/langchain.py) to retain
argument schemas and explicitly await SDK execution. This also lets synchronous
Python file tools run through LangChain `.ainvoke()`. Native async SQL,
notification-result wrapping, and validation functions use LangChain `@tool`.

The following excerpt connects Saga and typed L3 tools. It omits HTTP
unknown-outcome handling, tool events, and report generation; see `build_tools`
for the complete implementation. Application code creates no SDK client and
supplies no socket, daemon, YAML, journal, or hand-written CEL configuration.

```python
from pydantic import BaseModel
from seata_agent import SideEffectLevel, agent_tx
from seata_agent.integrations.langchain import as_langchain_tool


class NotificationReceipt(BaseModel):
    id: str
    resource_id: str
    message: str = ""
    status: str = "STAGED_PENDING_COMMIT"


def release_tools(provider, provider_url):
    async def remove_preview(resource_id):
        response = await provider.delete(f"{provider_url}/previews/{resource_id}")
        response.raise_for_status()
        return {"deleted": resource_id}

    @agent_tx.tool(
        level=SideEffectLevel.L2_SAGA_API,
        compensate_fn=remove_preview,
    )
    async def create_preview(version: str) -> dict:
        """Create a preview for this release version."""
        response = await provider.post(f"{provider_url}/previews", json={"version": version})
        response.raise_for_status()
        return response.json()

    @agent_tx.tool(level=SideEffectLevel.L3_DEFERRED_TCC, name="stage_notification")
    async def notification_action(resource_id: str, message: str) -> NotificationReceipt:
        """Prepare a notification; physical delivery occurs during commit."""
        command = agent_tx.current_callback_command
        response = await provider.post(
            f"{provider_url}/notifications",
            json={"resource_id": resource_id, "message": message},
            headers={"Idempotency-Key": command.command_id},
        )
        response.raise_for_status()
        return NotificationReceipt(**response.json(), status="DELIVERED")

    return as_langchain_tool(create_preview), notification_action
```


`compensate_fn=remove_preview` lets the SDK infer
`resource_id ← forward_result.id` and extract the resource ID from the same
result. Rollback deletes the resource using its actual preview ID. See the
[SDK guide](../../README.md) for inference rules and explicit overrides.

The L3 return annotation lets the SDK generate a typed `NotificationReceipt`.
Preparation returns a real model instance whose `id` is
`__seata_ref://branch_<id>/$.id` and whose `status` remains
`STAGED_PENDING_COMMIT`. The LangChain wrapper in `run.py` validates its type and
status, then returns `model_dump()`, so the model sees a staged receipt. The
notification endpoint has not been called yet. Commit confirmation invokes the
physical function and persists a `DELIVERED` receipt with an actual notification
ID. The provider uses the callback command ID as its idempotency key.

Other tools use the same global object:

- `reserve_budget` calls `await agent_tx.sql.execute("default", ...)` and records
  actual SQL undo information through native AT.
- `write_release_config` uses `L2_SANDBOX_COW` to restore configuration, temporary
  files, and preexisting untracked files.
- `scan_release` uses `L0_READ_ONLY` to read actual health state;
  `validate_release` then binds the configuration file through
  `agent_tx.register_security_claim`.
- The outer `agent_tx.transaction(context_messages=history, ...)` covers the
  entire `agent.astream(...)` and continually synchronizes the caller's message
  list. On failure, compensation completes before the in-transaction trace is
  replaced with system Rewind memory.

`SerialTools` middleware serializes tools and marks tool exceptions or error
`ToolMessage` results as transaction failures. A lost HTTP write response or a
server error can leave a physical outcome unknown. Such runs report `PENDING`
and make the CLI exit with failure; they do not claim successful commit or
rollback. Retained databases, callback journals, and logs support reconciliation
instead of blindly repeating an operation that may already have taken effect.

## Automated tests

After installing the dependencies above, run the framework integration tests
without model API requests:

```bash
python -m pytest -v examples/langchain_release/test_agent_tx.py
```


These tests call actual LangChain `StructuredTool.ainvoke()` in a fixed order.
Across all three scenarios they cover the global SDK, automatic startup, native
daemon, SQLite, files, HTTP, typed staged receipts, inferred compensation
arguments, and durable callback results. They use no model stand-in and do not
assess the model's ability to select tools.

Startup and cancellation boundaries have separate actual-process tests:

```bash
python -m pytest -v tests/test_langchain_case_runtime.py
```


They cover preservation of external daemons, cleanup after failed startup,
metadata verification, and two successive cancellations while a real HTTP request
is blocked. The parent continues draining worker output and waits for SDK exit.
A hard-termination fallback marks the result `PENDING/UNKNOWN`; it does not claim
confirmed rollback or daemon shutdown. Additional cancellation evidence is kept
in `parent-cleanup.json`.

With the model environment variables above configured, explicitly run live API
acceptance:

```bash
SEATA_AGENT_RUN_LIVE=1 python -m pytest -v \
  examples/langchain_release/test_live.py
```


These tests inspect actual tool calls in model messages and independently read
retained business databases, files, and protobuf callback receipts. They skip
unless `SEATA_AGENT_RUN_LIVE=1` is set. Once explicitly enabled, a missing key or
failed endpoint causes an error. A skip does not establish model validation.
The SDK's default `python -m pytest` uses `testpaths = tests` and excludes the two
`examples` test files, so specify their paths explicitly.

## Recorded verification

On 2026-10-16, Python 3.12.14, LangChain 1.4.6, and langchain-openai 1.7.2 called
`codex/gpt-6.1-sol` through `http://127.0.0.1:3425/v1`: live model tests reported
**3 passed in 67.34s**. The actual SDK integration tests with a fixed tool policy
reported **3 passed in 10.54s**, without model API requests.

| Model scenario | Terminal state | Budget balance | Previews / physical notifications | Checks | Agent turns / total model requests |
| --- | --- | ---: | ---: | ---: | ---: |
| commit | COMMITTED | 880 | 1 / 1 | 18 | 6 / 6 |
| rollback | ROLLBACKED | 1000 | 0 / 0 | 22 | 5 / 6 |
| toctou | ROLLBACKED | 1000 | 0 / 0 | 24 | 7 / 8 |

All three workers automatically started the default daemon on their first
transaction. Their owned PIDs, sockets, and active metadata were removed after
shutdown. Independent callback-command and cached-receipt reads confirmed that
the committed typed `DELIVERED` receipt contained a physical notification ID and
that automatic compensation in both rollback scenarios received the actual
preview ID. API keys were absent from code, reports, and logs.

The **8 runtime-boundary tests passed in 7.24 seconds**. Cancellation retained the
original `CancelledError`; independent checks found balance 1000, no external
resources or notifications, an unchanged parent HOME, and an exited owned daemon.

A combined regression reported **38 passed in 47.66s**, covering the LangChain
adapter, compensation inference, typed receipts, zero-config transactions, and
this case. After the cancellation-cleanup fix, the documented CLI also ran once
with `--scenario commit`; `summary.json`, all 18 checks, and independent physical
readbacks passed.

## Inspecting retained evidence

Here, `root` means one scenario directory, such as
`/tmp/seata-langchain-run/commit`. Start with `report.json`'s `artifacts`, which
records absolute paths to the actual business database, native store, master key,
logs, and callback journals.

| Path or report field | Contents |
| --- | --- |
| `root/report.json` | Checks, transaction status, before/after snapshots, model and tool traces, usage metadata, provider events, staged receipts, and Rewind XML. Usage absent from endpoint responses is not fabricated. |
| `report.artifacts.business_db` | `root/home/.seata-agent/data/business.sqlite`, the actual budget account in the `default` datasource. |
| `report.artifacts.provider_db` | `root/provider.sqlite`, previews, idempotent notifications, and ordered audit events. |
| `report.artifacts.native_store` | `root/home/.seata-agent/data/seata_agent.db`, durable native transaction records. |
| `report.artifacts.callback_journals` | The actual `callbacks.sqlite` files created under `root/home/.seata-agent/python`, recording commands and execution receipts. |
| `report.artifacts.daemon_log`, `root/worker.log` | The SDK's default `logs/daemon.log` and worker stdout/stderr for diagnosis. |
| `report.runtime`, `root/daemon-metadata.json` | Default socket, actual peer PID, startup metadata snapshot and hashes, and readiness/shutdown state. `readiness_ms` starts on CaseRuntime entry and includes business initialization; it is not an isolated daemon startup benchmark. |
| `report.artifacts.workspace` | The actual release workspace, including a separate `.git` when Git is available. |

Active metadata is at `root/home/.seata-agent/run/daemon.json` and is removed after
normal shutdown. The retained `daemon-metadata.json` and report preserve startup
evidence. Keep the private `master.key` with business data according to its
sensitivity. The example retains scenario directories and writes a top-level
`summary.json` after every requested scenario passes. On failure, inspect the
scenario report, `worker.log`, and default daemon log first.
