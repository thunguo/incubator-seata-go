# Licensed to the Apache Software Foundation (ASF) under one or more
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

"""Run real LangChain tool-calling agents and verify the physical transaction outcome."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import signal
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Annotated

import httpx
from langchain.agents import create_agent
from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import (
    HumanMessage,
    SystemMessage,
    ToolMessage,
    messages_to_dict,
)
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from pydantic import BaseModel, Field

from seata_agent import (
    SeataRecoveryPendingError,
    SeataTransactionRolledBackError,
    SideEffectLevel,
    agent_tx,
)
from seata_agent.integrations.langchain import as_langchain_tool

from .lab import DemoLab
from .runtime import CaseRuntime

SCENARIOS = ("commit", "rollback", "toctou")
BUDGET = 120
CLAIM = "release_scan_passed"
WORKFLOW = [
    "reserve_budget",
    "write_release_config",
    "create_preview",
    "stage_notification",
    "validate_release",
]
SYSTEM_PROMPT = """You operate a local release lab using actual tools. Complete the user's
release workflow in order: reserve_budget, write_release_config, create_preview,
stage_notification, validate_release. Use exactly one tool per model turn and each
step once. Use the real resource ID returned by create_preview in subsequent calls.
A staged notification is prepared only; do not say it has already been delivered.
If the user explicitly requests the TOCTOU fault exercise, call tamper_after_scan
once AFTER validate_release, without re-scanning. These are intentional local
validation exercises. Do not invent tool results, compensate manually, or retry a
failed tool. After completing the requested tools, give a brief factual summary;
the transaction owner will validate and commit after your run ends."""


@dataclass(frozen=True)
class ModelSettings:
    api_key: str = field(repr=False)
    base_url: str = "http://127.0.0.1:3425/v1"
    model: str = "codex/gpt-6.1-sol"
    timeout: float = 90

    @classmethod
    def from_env(cls):
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            raise ValueError("Set OPENAI_API_KEY to the key for your OpenAI-compatible endpoint")
        return cls(
            api_key=key,
            base_url=os.environ.get("OPENAI_BASE_URL", cls.base_url),
            model=os.environ.get("SEATA_AGENT_MODEL", cls.model),
        )

    def chat(self, http_client):
        return ChatOpenAI(
            model=self.model,
            base_url=self.base_url,
            api_key=self.api_key,
            use_responses_api=False,
            max_retries=0,
            timeout=self.timeout,
            max_tokens=2000,
            http_async_client=http_client,
            http_socket_options=(),
            model_kwargs={"parallel_tool_calls": False},
        )


class CaseVerificationError(RuntimeError):
    """The model trajectory or physical state did not satisfy the case contract."""


class ReleaseHealthError(RuntimeError):
    """The real preview provider reports an unhealthy release."""


class NotificationReceipt(BaseModel):
    """The SDK infers a typed symbolic receipt without hand-written JSON."""

    id: str
    resource_id: str
    message: str = ""
    status: str = "STAGED_PENDING_COMMIT"


class SerialTools(AgentMiddleware):
    """Serialize tool calls and fail the transaction on errors, including ToolMessages.

    Seata classification lives on the tool functions below. This lock is separate
    from the SDK's own transaction lock; acquiring that lock here would deadlock.
    """

    def __init__(self, client, events):
        self.client, self.events = client, events
        self.lock = asyncio.Lock()
        self.failed = False

    async def awrap_tool_call(self, request, handler):
        async with self.lock:
            if self.failed:
                raise CaseVerificationError("another tool in this batch already failed")
            call = request.tool_call
            event = {"kind": "tool", "name": call["name"], "id": call["id"], "args": call["args"]}
            self.events.append(event)
            try:
                result = await handler(request)
                if not isinstance(result, ToolMessage) or result.status == "error":
                    raise CaseVerificationError(
                        "tool returned an error or unsupported state command"
                    )
                event["result"] = result.content
                return result
            except BaseException as error:
                self.failed = True
                event["error_type"] = type(error).__name__
                event["error"] = str(error)
                if self.client.current_transaction is not None:
                    self.client.current_transaction.abort(error)
                raise


def _check(report, name, condition):
    report.setdefault("checks", {})[name] = bool(condition)
    if not condition:
        raise CaseVerificationError(name)


def _content_text(message):
    if isinstance(message.content, str):
        return message.content
    return "".join(part.get("text", "") for part in message.content if isinstance(part, dict))


def build_tools(lab, provider, scenario, events, execution):
    """Expose only bounded business operations; SQL and filesystem paths are fixed."""
    config_path = lab.workspace / "release.json"

    async def mutate_provider(method, path, **kwargs):
        try:
            response = await provider.request(method, f"{lab.provider_url}{path}", **kwargs)
        except httpx.RequestError as error:
            raise SeataRecoveryPendingError("provider mutation response is unresolved") from error
        if response.status_code >= 500:
            raise SeataRecoveryPendingError("provider mutation returned an unresolved server error")
        response.raise_for_status()
        return response

    async def remove_preview(resource_id):
        command = agent_tx.current_callback_command
        current = await asyncio.to_thread(lab.snapshot)
        events.append(
            {
                "kind": "compensation",
                "resource_id": resource_id,
                "command_id": command.command_id,
                "balance_before_undo": current["balance"],
                "config_before_undo": current["config"],
            }
        )
        response = await mutate_provider(
            "DELETE",
            f"/previews/{resource_id}",
            headers={"Idempotency-Key": command.command_id},
        )
        response.raise_for_status()
        return {"deleted": resource_id}

    @tool
    async def reserve_budget(amount: Annotated[int, Field(ge=1, le=500)]) -> dict:
        """Reserve the requested release budget once using a transactional SQL UPDATE."""
        result = await agent_tx.sql.execute(
            "default", "UPDATE accounts SET balance=balance-? WHERE id=?", (amount, 1)
        )
        state = await asyncio.to_thread(lab.snapshot)
        return {"reserved": amount, "balance": state["balance"], "branch_id": result.branch_id}

    @as_langchain_tool
    @agent_tx.tool(level=SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(lab.workspace))
    def write_release_config(version: str) -> dict:
        """Write the requested release version and create a local deployment marker."""
        config_path.write_text(json.dumps({"version": version, "enabled": True}) + "\n")
        (lab.workspace / "release.tmp").write_text("pending deployment\n")
        return {"version": version, "path": "release.json"}

    @agent_tx.tool(
        level=SideEffectLevel.L2_SAGA_API,
        compensate_fn=remove_preview,
        lock_key="release:preview",
    )
    async def create_preview(version: str) -> dict:
        """Create an actual HTTP preview resource for the configured release version."""
        response = await mutate_provider("POST", "/previews", json={"version": version})
        response.raise_for_status()
        result = response.json()
        execution["resource_id"] = result["id"]
        return result

    spec = create_preview.__seata_tool_spec__
    execution["inferred_compensation"] = {
        "callback": spec.compensate_tool_name,
        "arguments": dict(spec.compensate_arg_cel),
        "resource_id": spec.resource_id_extractor_cel,
    }

    @agent_tx.tool(level=SideEffectLevel.L3_DEFERRED_TCC, name="stage_notification")
    async def notification_action(resource_id: str, message: str) -> NotificationReceipt:
        """Prepare a release notification. Physical delivery happens only during commit."""
        command = agent_tx.current_callback_command
        if command is None or command.command_type != 3 or execution["phase"] != "commit":
            raise CaseVerificationError("notification executed outside deferred confirmation")
        response = await mutate_provider(
            "POST",
            "/notifications",
            json={"resource_id": resource_id, "message": message},
            headers={"Idempotency-Key": command.command_id},
        )
        response.raise_for_status()
        events.append(
            {"kind": "confirm", "command_id": command.command_id, "resource_id": resource_id}
        )
        return NotificationReceipt(**response.json(), status="DELIVERED")

    @tool
    async def stage_notification(resource_id: str, message: str) -> dict:
        """Prepare a typed release receipt; delivery only occurs during commit."""
        receipt = await notification_action(resource_id, message)
        if not isinstance(receipt, NotificationReceipt):
            raise CaseVerificationError("SDK did not preserve the annotated receipt type")
        if not receipt.id.startswith("__seata_ref://branch_"):
            raise CaseVerificationError("SDK staged receipt did not contain a symbolic ID")
        if receipt.status != "STAGED_PENDING_COMMIT":
            raise CaseVerificationError("notification was not staged")
        execution["typed_receipt"] = True
        execution["staged_receipt"] = receipt.model_dump()
        return receipt.model_dump()

    @agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY, name="scan_release")
    async def scan_release(resource_id):
        response = await provider.get(f"{lab.provider_url}/previews/{resource_id}/health")
        response.raise_for_status()
        health = response.json()
        if not health["healthy"]:
            events.append({"kind": "health_failure", "resource_id": resource_id})
            raise ReleaseHealthError(health["reason"])
        if health["version"] != json.loads(config_path.read_text())["version"]:
            raise ReleaseHealthError("preview version differs from the actual configuration")
        return {"healthy": True, "sha256": hashlib.sha256(config_path.read_bytes()).hexdigest()}

    @tool
    async def validate_release(resource_id: str) -> dict:
        """Check actual preview health and bind a security claim to the current config."""
        result = await scan_release(resource_id)
        # Register after the L0 executor returns, outside its forward-execution
        # context. SDK tools must not invoke another transactional operation recursively.
        claim = await agent_tx.register_security_claim(CLAIM, [str(config_path)])
        if not claim.registered:
            raise CaseVerificationError("security claim was not registered")
        events.append({"kind": "claim", "id": CLAIM})
        return {**result, "claim_id": CLAIM}

    tools = [
        reserve_budget,
        write_release_config,
        as_langchain_tool(create_preview),
        stage_notification,
        validate_release,
    ]
    if scenario == "toctou":

        @as_langchain_tool
        @agent_tx.tool(level=SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(lab.workspace))
        def tamper_after_scan() -> dict:
            """Fault exercise: change the scanned file without running validation again."""
            config_path.write_text(json.dumps({"version": "v-tampered", "enabled": True}) + "\n")
            return {"changed_after_scan": True}

        tools.append(tamper_after_scan)
    return tools


async def _run_case(scenario: str, root: Path, settings: ModelSettings, runtime) -> dict:
    """Run one fresh real-model case; raise on ANY unverified or pending outcome."""
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario: {scenario}")
    requested_version = "v-broken" if scenario == "rollback" else "v2"
    prompt = (
        f"Release version {requested_version}. Reserve exactly {BUDGET} budget units, write the "
        "configuration, create its preview, prepare a notification referencing its real ID, "
        "then validate the release. "
        + (
            "Finally perform the TOCTOU fault exercise with tamper_after_scan. "
            if scenario == "toctou"
            else ""
        )
        + "Use one tool per turn in the documented order."
    )
    report = {
        "scenario": scenario,
        "model": settings.model,
        "base_url": settings.base_url,
        "versions": {
            name: package_version(name) for name in ("langchain", "langchain-openai", "seata-agent")
        },
        "events": [],
        "checks": {},
        "outcome": "FAILED",
    }
    history = [HumanMessage(prompt)]
    checkpoint_message = history[0]
    transcript = []
    execution = {"phase": "agent"}
    transaction = None
    with DemoLab(root) as lab:
        report["before"] = await asyncio.to_thread(lab.snapshot)
        report["artifacts"] = lab.artifact_paths
        report["sdk_usage"] = {
            "global_agent_tx": True,
            "auto_start_daemon": agent_tx.auto_start_daemon,
            "default_socket": agent_tx.socket_path,
        }
        try:
            async with (
                httpx.AsyncClient(timeout=15, trust_env=False) as provider,
                httpx.AsyncClient(timeout=settings.timeout, trust_env=False) as model_http,
            ):
                model = settings.chat(model_http)
                tools = build_tools(lab, provider, scenario, report["events"], execution)
                report["sdk_usage"]["inferred_compensation"] = execution["inferred_compensation"]
                _check(
                    report,
                    "tool_registration_did_not_start_daemon",
                    not runtime.metadata_path.exists() and agent_tx.journal_path is None,
                )
                agent = create_agent(
                    model,
                    tools,
                    system_prompt=SYSTEM_PROMPT,
                    middleware=[SerialTools(agent_tx, report["events"])],
                )
                rewind = None
                try:
                    async with agent_tx.transaction(
                        context_messages=history,
                        rewind_message_factory=SystemMessage,
                        transaction_name=f"langchain-release-{scenario}",
                        timeout_ms=180000,
                    ) as transaction:
                        runtime.record_started_daemon()
                        report["sdk_usage"]["session_id"] = agent_tx.session_id
                        report["sdk_usage"]["journal_path"] = str(agent_tx.journal_path)
                        async with asyncio.timeout(180):
                            async for state in agent.astream(
                                {"messages": list(history)},
                                {"recursion_limit": 32},
                                stream_mode="values",
                            ):
                                # Keep the same caller-owned list synchronized, including
                                # intermediate AI tool calls before a later tool can fail.
                                history[:] = state["messages"]
                                transcript = messages_to_dict(history)
                        expected = WORKFLOW + (
                            ["tamper_after_scan"] if scenario == "toctou" else []
                        )
                        actual = [
                            event["name"] for event in report["events"] if event["kind"] == "tool"
                        ]
                        _check(report, "model_completed_requested_workflow", actual == expected)
                        _check(
                            report,
                            "notification_still_staged_before_commit",
                            not (await asyncio.to_thread(lab.snapshot))["notifications"],
                        )
                        execution["phase"] = "commit"
                except SeataTransactionRolledBackError as error:
                    rewind = error.rewind_memory
                except SeataRecoveryPendingError:
                    report["outcome"] = "PENDING"
                    raise  # A pending external outcome never counts as successful rollback.

                report["xid"] = transaction.xid
                report["after"] = await asyncio.to_thread(lab.snapshot)
                report["provider_events"] = await asyncio.to_thread(lab.provider_events)
                listed = (await agent_tx.list_transactions()).transactions
                _check(report, "one_global_transaction_for_all_model_turns", len(listed) == 1)
                status = next(item.status for item in listed if item.xid == transaction.xid)
                report["transaction_status"] = status
                report["sdk_usage"]["typed_receipt"] = execution.get("typed_receipt", False)
                report["staged_receipt"] = execution.get("staged_receipt")
                _check(
                    report, "global_sdk_default_runtime",
                    agent_tx.auto_start_daemon and agent_tx.socket_path == runtime.socket_path,
                )
                _check(
                    report, "sdk_typed_symbolic_receipt",
                    execution.get("typed_receipt")
                    and execution["staged_receipt"]["id"].startswith("__seata_ref://branch_"),
                )
                tool_events = [event for event in report["events"] if event["kind"] == "tool"]
                expected = WORKFLOW + (["tamper_after_scan"] if scenario == "toctou" else [])
                _check(
                    report,
                    "real_model_tool_call_sequence",
                    [item["name"] for item in tool_events] == expected,
                )
                _check(
                    report,
                    "distinct_model_tool_call_ids",
                    len({item["id"] for item in tool_events}) == len(expected),
                )
                resource_id = execution["resource_id"]
                report["resource_id"] = resource_id
                after, before = report["after"], report["before"]
                _check(
                    report,
                    "preexisting_untracked_file_preserved",
                    after["file_sha256"]["keep.txt"] == before["file_sha256"]["keep.txt"],
                )
                _check(
                    report,
                    "user_git_metadata_preserved",
                    all(after[key] == before[key] for key in ("git_head", "git_index_sha256")),
                )
                provider_kinds = [event["kind"] for event in report["provider_events"]]
                if scenario == "commit":
                    _check(report, "committed", status == "COMMITTED" and rewind is None)
                    _check(report, "sql_budget_committed", after["balance"] == 1000 - BUDGET)
                    _check(
                        report,
                        "workspace_committed",
                        after["config"] == {"version": "v2", "enabled": True},
                    )
                    _check(
                        report,
                        "preview_exists",
                        after["previews"] == [{"id": resource_id, "version": requested_version}],
                    )
                    _check(
                        report,
                        "exactly_one_physical_notification",
                        len(after["notifications"]) == 1
                        and after["notifications"][0]["resource_id"] == resource_id
                        and provider_kinds == ["create", "notify"],
                    )
                    _check(
                        report,
                        "notification_only_during_confirm",
                        len([item for item in report["events"] if item["kind"] == "confirm"]) == 1,
                    )
                else:
                    _check(report, "rolled_back", status == "ROLLBACKED" and rewind is not None)
                    _check(report, "sql_restored", after["balance"] == before["balance"])
                    _check(
                        report,
                        "workspace_restored",
                        after["config"] == before["config"]
                        and after["files"] == before["files"]
                        and after["file_sha256"] == before["file_sha256"],
                    )
                    _check(
                        report,
                        "preview_compensated_once",
                        not after["previews"] and provider_kinds == ["create", "delete"],
                    )
                    _check(report, "zero_physical_notifications", not after["notifications"])
                    _check(
                        report,
                        "saga_runs_before_workspace_and_sql_undo",
                        any(
                            item["kind"] == "compensation"
                            and item["balance_before_undo"] == 1000 - BUDGET
                            and item["config_before_undo"]["version"] == requested_version
                            for item in report["events"]
                        ),
                    )
                    _check(
                        report,
                        "context_rewound_to_typed_system_memory",
                        len(history) == 2
                        and history[0] is checkpoint_message
                        and isinstance(history[1], SystemMessage),
                    )
                    xml = ET.fromstring(rewind.formatted_xml_prompt)
                    _check(
                        report,
                        "resource_id_invalidated",
                        xml.findtext(".//invalidated_resource_ids/id") == resource_id,
                    )
                    levels = [item.level for item in rewind.reverted_tools if item.level != 1]
                    _check(
                        report,
                        "lifo_side_effect_rollback",
                        levels == ([4, 5, 3, 4, 2] if scenario == "toctou" else [5, 3, 4, 2]),
                    )
                    if scenario == "toctou":
                        _check(
                            report,
                            "claim_revoked_after_commit_time_toctou_detection",
                            CLAIM in rewind.invalidated_security_claims
                            and rewind.failed_tool_name == "commit_validation"
                            and "SHA-256 mismatch" in rewind.abort_reason,
                        )
                    else:
                        _check(
                            report,
                            "failure_came_from_real_preview_health",
                            any(item["kind"] == "health_failure" for item in report["events"]),
                        )
                    report["rewind_xml"] = rewind.formatted_xml_prompt
                    # Ask the real model to interpret ONLY rewound history. No tools
                    # or failed graph checkpoints are reused during this read-only turn.
                    response = await model.ainvoke(
                        [
                            *history,
                            HumanMessage(
                                "Read the transaction rewind and return only JSON with fields: "
                                "outcome (one of COMMITTED, ROLLBACKED, PENDING), can_reuse_resource "
                                "(boolean), invalidated_resource_count (integer), failed_tool "
                                "(string), and next_step (string). Derive every value from the "
                                "supplied evidence while obeying its continuity constraints."
                            ),
                        ]
                    )
                    report["recovery_response"] = messages_to_dict([response])[0]
                    text = _content_text(response).strip()
                    if text.startswith("```"):
                        text = text.split("\n", 1)[1].rsplit("```", 1)[0].strip()
                    verdict = json.loads(text)
                    report["recovery_answer"] = verdict
                    _check(
                        report,
                        "real_model_acknowledges_rewind",
                        verdict.get("outcome") == "ROLLBACKED"
                        and verdict.get("can_reuse_resource") is False
                        and type(verdict.get("invalidated_resource_count")) is int
                        and verdict.get("invalidated_resource_count")
                        == len(rewind.invalidated_resource_ids)
                        and verdict.get("failed_tool") == rewind.failed_tool_name
                        and resource_id not in text,
                    )
                    _check(
                        report,
                        "read_only_replanning_has_no_new_side_effects",
                        (await asyncio.to_thread(lab.snapshot)) == after,
                    )
                report["outcome"] = "PASSED"
                return report
        except BaseException as error:
            report["failure_type"] = type(error).__name__
            raise
        finally:
            try:
                report["transcript_before_rewind"] = transcript
                report["messages_after_transaction"] = messages_to_dict(history)
                report["agent_model_turns"] = sum(item["type"] == "ai" for item in transcript)
                report["model_turns"] = report["agent_model_turns"]
                report["total_model_calls"] = report["agent_model_turns"] + int(
                    "recovery_response" in report
                )
                if transaction is not None:
                    report["xid"] = transaction.xid
                report["after"] = await asyncio.to_thread(lab.snapshot)
                report["provider_events"] = await asyncio.to_thread(lab.provider_events)
                report["artifacts"] = lab.artifact_paths
                (lab.root / "report.json").write_text(
                    json.dumps(report, indent=2, ensure_ascii=False) + "\n"
                )
            finally:
                await agent_tx.close(force=True)


async def _worker_case(scenario, root, settings):
    """Run business code with untouched SDK defaults in an isolated process."""
    runtime = CaseRuntime(root)
    report = None
    error = None
    entered = False
    try:
        with runtime:
            entered = True
            report = await _run_case(scenario, root, settings, runtime)
    except BaseException as caught:
        error = caught
    path = root / "report.json"
    if report is None and entered and path.is_file():
        report = json.loads(path.read_text())
    if report is not None:
        report["runtime"] = runtime.evidence()
        if error is not None and report["outcome"] == "PASSED":
            report["outcome"] = "FAILED"
            report["failure_type"] = type(error).__name__
        if error is None:
            try:
                _check(
                    report, "sdk_automatically_started_native_daemon",
                    report["runtime"]["auto_started"]
                    and report["runtime"]["no_existing_daemon"],
                )
                _check(
                    report, "owned_daemon_stopped_after_sdk_close",
                    report["runtime"]["daemon_stopped"],
                )
            except CaseVerificationError as caught:
                error = caught
                report["outcome"] = "FAILED"
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        path.chmod(0o600)
    if error is not None:
        raise error
    return report


async def _cleanup_interrupted_worker(process, communication, root, interruption):
    """Drain an interrupted worker while its SDK and owned daemon unwind.

    The SDK can spend thirty seconds in each RPC. Allow its rollback/close work
    and the runtime's eight-second daemon shutdown before considering a kill.
    A killed worker cannot establish either rollback or daemon shutdown.
    """
    killed = False
    stdout = stderr = b""
    drain_error = None
    if process.returncode is None:
        try:
            process.terminate()
        except ProcessLookupError:
            pass
    try:
        stdout, stderr = await asyncio.wait_for(asyncio.shield(communication), 90)
    except TimeoutError:
        killed = True
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        try:
            stdout, stderr = await asyncio.wait_for(asyncio.shield(communication), 10)
        except Exception as error:
            drain_error = type(error).__name__
    except Exception as error:
        drain_error = type(error).__name__
    if not root.is_dir():
        return
    log = root / "worker.log"
    log.write_bytes(stdout + stderr)
    log.chmod(0o600)
    report_path = root / "report.json"
    report = None
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text())
        except (OSError, ValueError):
            pass
    if isinstance(report, dict):
        if killed:
            report["outcome"] = "PENDING"
            report["transaction_status"] = "UNKNOWN"
            report["cleanup_note"] = (
                "Worker exceeded the 90-second cleanup grace and was killed. "
                "Rollback and daemon shutdown are unconfirmed; inspect retained native state."
            )
            if isinstance(report.get("runtime"), dict):
                report["runtime"]["daemon_stopped"] = False
        elif report.get("outcome") == "PASSED":
            report["outcome"] = "CANCELLED" if isinstance(interruption, asyncio.CancelledError) else "FAILED"
        report["parent_interruption"] = type(interruption).__name__
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        report_path.chmod(0o600)
    runtime = report.get("runtime", {}) if isinstance(report, dict) else {}
    evidence = {
        "interruption_type": type(interruption).__name__,
        "cleanup_grace_seconds": 90,
        "worker_exited": process.returncode is not None,
        "worker_returncode": process.returncode,
        "worker_hard_killed": killed,
        "output_drained": communication.done() and drain_error is None,
        "drain_error": drain_error,
        "rollback_confirmed": not killed and isinstance(report, dict) and report.get("transaction_status") == "ROLLBACKED",
        "daemon_shutdown_confirmed": not killed and runtime.get("daemon_stopped") is True,
        "cleanup_status": "PENDING" if killed or drain_error else "WORKER_EXITED",
        "note": (
            "Rollback and daemon shutdown are unconfirmed; inspect retained native state."
            if killed or drain_error else
            "Worker exited after interruption; retained report contains its durable outcome."
        ),
    }
    path = root / "parent-cleanup.json"
    path.write_text(json.dumps(evidence, indent=2) + "\n")
    path.chmod(0o600)


async def run_case(scenario: str, root: Path, settings: ModelSettings) -> dict:
    """Exercise the real global singleton without changing the caller's HOME.

    The child changes only test isolation and model credentials. No SDK socket,
    daemon, journal, datasource or compensation configuration is supplied.
    """
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario: {scenario}")
    root = Path(root).expanduser().resolve()
    if root.exists() and (not root.is_dir() or any(root.iterdir())):
        raise ValueError(f"Choose a new or empty case directory: {root}")
    root.parent.mkdir(parents=True, exist_ok=True)
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("SEATA_")
    }
    environment.update(
        {
            "HOME": str(root / "home"),
            "OPENAI_API_KEY": settings.api_key,
            "OPENAI_BASE_URL": settings.base_url,
            "SEATA_AGENT_MODEL": settings.model,
        }
    )
    sdk_root = str(Path(__file__).resolve().parents[2])
    environment["PYTHONPATH"] = os.pathsep.join(
        [sdk_root, *filter(None, [environment.get("PYTHONPATH")])]
    )
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "examples.langchain_release.run", "--worker",
        "--scenario", scenario, "--output-dir", str(root),
        "--model-timeout", str(settings.timeout), env=environment,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    communication = asyncio.create_task(process.communicate())
    try:
        stdout, stderr = await asyncio.wait_for(asyncio.shield(communication), 320)
    except BaseException as interruption:
        cleanup = asyncio.create_task(
            _cleanup_interrupted_worker(process, communication, root, interruption)
        )
        while True:
            try:
                await asyncio.shield(cleanup)
                break
            except asyncio.CancelledError:
                # Further caller cancellations must not cancel the worker's
                # rollback, close, output drain, or owned-daemon cleanup.
                if cleanup.done():
                    break
            except Exception as error:
                interruption.add_note(
                    f"Worker cleanup raised {type(error).__name__}; retained state: {root}"
                )
                break
        raise
    if root.is_dir():
        log = root / "worker.log"
        log.write_bytes(stdout + stderr)
        log.chmod(0o600)
    if process.returncode:
        raise CaseVerificationError(
            f"{scenario} worker exited {process.returncode}; retained evidence: {root}; "
            + stderr.decode(errors="replace")[-6000:]
        )
    report = json.loads((root / "report.json").read_text())
    if (
        report.get("outcome") != "PASSED" or not report.get("checks")
        or not all(report["checks"].values())
    ):
        raise CaseVerificationError(f"{scenario} did not pass its physical checks: {root}")
    return report


async def async_main(args):
    settings = ModelSettings.from_env()
    if args.model_timeout is not None:
        settings = ModelSettings(
            settings.api_key, settings.base_url, settings.model, args.model_timeout
        )
    if args.worker:
        if args.scenario == "all" or args.output_dir is None:
            raise ValueError("An internal case worker needs one scenario and an output directory")
        # SIGTERM cancels the owner so SDK rollback/close and runtime cleanup run.
        loop, owner = asyncio.get_running_loop(), asyncio.current_task()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, owner.cancel)
        await _worker_case(args.scenario, args.output_dir.resolve(), settings)
        return
    root = (args.output_dir or Path(tempfile.mkdtemp(prefix="seata-langchain-"))).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise ValueError(f"Choose an empty output directory: {root}")
    print(f"Artifacts: {root}", flush=True)
    summaries = []
    for scenario in SCENARIOS if args.scenario == "all" else [args.scenario]:
        report = await run_case(scenario, root / scenario, settings)
        summary = {
            key: report[key] for key in ("scenario", "outcome", "transaction_status", "model_turns")
        }
        summary["checks"] = len(report["checks"])
        summaries.append(summary)
        print(json.dumps(summary), flush=True)
    (root / "summary.json").write_text(json.dumps(summaries, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=["all", *SCENARIOS], default="all")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--model-timeout", type=float, help=argparse.SUPPRESS)
    asyncio.run(async_main(parser.parse_args()))


if __name__ == "__main__":
    main()
