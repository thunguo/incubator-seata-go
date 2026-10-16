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

"""Real global-SDK regressions using a fixed tool policy, without model calls.

These tests execute LangChain StructuredTool.ainvoke, the native daemon, SQLite,
workspace snapshots and the HTTP provider. The fixed sequence is an SDK test
policy, not a model trajectory; test_live.py separately requires actual AI turns.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import signal
import sqlite3
import stat
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest


def _read_callbacks(report):
    from seata_agent.pb import agent_tx_pb2 as pb

    rows = []
    for journal in report["artifacts"]["callback_journals"]:
        with sqlite3.connect(f"file:{journal}?mode=ro", uri=True) as database:
            for state, command, response in database.execute(
                "SELECT state,command,response FROM callbacks ORDER BY rowid"
            ):
                assert state == "completed" and response is not None
                command = pb.SidecarCallbackCommand.FromString(command)
                response = pb.WorkerCallbackResponse.FromString(response)
                assert response.success and not response.error_message
                assert response.command_id == command.command_id
                assert response.xid == command.xid == report["xid"]
                rows.append((command, response))
            assert database.execute("SELECT COUNT(*) FROM received_callbacks").fetchone()[0] == 0
    return rows


def assert_global_sdk_evidence(report, root):
    """Check native files and protobuf receipts in addition to application flags."""
    root = root.resolve()
    artifacts = report["artifacts"]
    home = root / "home"
    state = home / ".seata-agent"
    expected = {
        "home": home,
        "business_db": state / "data" / "business.sqlite",
        "provider_db": root / "provider.sqlite",
        "native_store": state / "data" / "seata_agent.db",
        "master_key": state / "master.key",
        "daemon_log": state / "logs" / "daemon.log",
        "runtime_metadata": state / "run" / "daemon.json",
        "workspace": root / "workspace",
    }
    for name, path in expected.items():
        assert Path(artifacts[name]) == path
    for name in ("business_db", "provider_db", "native_store", "master_key", "daemon_log"):
        info = expected[name].lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
        assert stat.S_IMODE(info.st_mode) == 0o600
    assert expected["native_store"].stat().st_size > 0
    assert expected["master_key"].stat().st_size > 0
    assert not (root / "daemon.json").exists()
    assert not list(root.rglob("*.yaml")) and not list(root.rglob("*.yml"))
    assert not (root / "business.sqlite").exists()

    runtime = report["runtime"]
    default_socket = f"/tmp/seata-agent-{os.getuid()}.sock"
    assert runtime["metadata"]["uds_socket"] == default_socket
    assert runtime["metadata"]["pid"] == runtime["pid"] > 1
    assert runtime["metadata"]["started_at"]
    assert runtime["socket_path"] == default_socket
    assert runtime["metadata_path"] == str(expected["runtime_metadata"])
    assert runtime["state_path"] == str(expected["native_store"])
    assert runtime["readiness_ms"] > 0
    for field in ("home_isolated", "no_existing_daemon", "auto_started", "daemon_stopped", "closed"):
        assert runtime[field] is True
    assert not expected["runtime_metadata"].exists()
    assert not Path(default_socket).exists()
    try:
        os.kill(runtime["pid"], 0)
    except ProcessLookupError:
        pass
    else:
        # A child may briefly remain a zombie until the worker reaps/exits.
        pytest.fail("The case's daemon PID is still live after worker shutdown")
    snapshot = Path(runtime["metadata_snapshot_path"])
    assert snapshot == root / "daemon-metadata.json"
    assert json.loads(snapshot.read_text()) == runtime["metadata"]
    assert hashlib.sha256(snapshot.read_bytes()).hexdigest() == runtime["metadata_sha256"]
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600

    usage = report["sdk_usage"]
    assert usage["global_agent_tx"] is True and usage["auto_start_daemon"] is True
    assert usage["default_socket"] == default_socket
    inferred = usage["inferred_compensation"]
    assert inferred["callback"].startswith("__seata_comp_")
    assert set(inferred["arguments"]) == {"resource_id"}
    assert 'forward_result["id"]' in inferred["arguments"]["resource_id"]
    assert 'forward_result["id"]' in inferred["resource_id"]
    assert usage["typed_receipt"] is True
    staged = report["staged_receipt"]
    assert staged["status"] == "STAGED_PENDING_COMMIT"
    assert staged["id"].startswith("__seata_ref://branch_")
    assert staged["id"].endswith("/$.id")
    assert staged["id"] != report["resource_id"]

    assert artifacts["callback_journals"]
    for journal in artifacts["callback_journals"]:
        assert Path(journal).is_relative_to(state / "python")
        assert stat.S_IMODE(Path(journal).stat().st_mode) == 0o600
    callbacks = _read_callbacks(report)
    assert len(callbacks) == 1
    command, response = callbacks[0]
    args = json.loads(command.args_json)
    assert args["resource_id"] == report["resource_id"]
    actual = json.loads(response.result_json)
    if report["scenario"] == "commit":
        assert command.command_type == command.COMMAND_TYPE_EXECUTE_DEFERRED_CONFIRM
        assert command.target_function_name == "stage_notification"
        assert actual["status"] == "DELIVERED"
        assert actual["id"].startswith("notification_")
        assert actual["id"] != staged["id"]
        assert actual["resource_id"] == report["resource_id"]
    else:
        assert command.command_type == command.COMMAND_TYPE_EXECUTE_COMPENSATION
        assert command.target_function_name == inferred["callback"]
        assert actual == {"deleted": report["resource_id"]}


def assert_physical_outcome(report, root, scenario):
    """Read retained business data independently of the runner's snapshots."""
    from .run import CLAIM

    assert report["scenario"] == scenario and report["xid"]
    with sqlite3.connect(f"file:{report['artifacts']['business_db']}?mode=ro", uri=True) as db:
        balance = db.execute("SELECT balance FROM accounts WHERE id=1").fetchone()[0]
    with sqlite3.connect(f"file:{report['artifacts']['provider_db']}?mode=ro", uri=True) as db:
        previews = db.execute("SELECT id,version FROM previews ORDER BY rowid").fetchall()
        notices = db.execute(
            "SELECT resource_id,idempotency_key FROM notifications ORDER BY rowid"
        ).fetchall()
        provider_events = [
            json.loads(row[0]) for row in db.execute("SELECT payload FROM events ORDER BY id")
        ]
    assert provider_events == report["provider_events"]
    resource_id = report["resource_id"]
    assert provider_events[0]["kind"] == "create"
    assert provider_events[0]["resource_id"] == resource_id
    workspace = Path(report["artifacts"]["workspace"])
    assert workspace == root.resolve() / "workspace"
    assert (
        hashlib.sha256((workspace / "keep.txt").read_bytes()).hexdigest()
        == report["before"]["file_sha256"]["keep.txt"]
    )
    git_directory = workspace / ".git"
    if git_directory.exists():
        assert (git_directory / "HEAD").read_text() == report["before"]["git_head"]
        assert (
            hashlib.sha256((git_directory / "index").read_bytes()).hexdigest()
            == report["before"]["git_index_sha256"]
        )
    events = report["events"]
    confirms = [event for event in events if event["kind"] == "confirm"]
    if scenario == "commit":
        assert report["transaction_status"] == "COMMITTED"
        assert balance == 880
        assert json.loads((workspace / "release.json").read_text()) == {
            "version": "v2", "enabled": True,
        }
        assert (workspace / "release.tmp").read_text() == "pending deployment\n"
        assert previews == [(resource_id, "v2")]
        assert len(confirms) == 1
        assert notices == [(resource_id, confirms[0]["command_id"])]
        assert [event["kind"] for event in provider_events] == ["create", "notify"]
        assert not any(event["kind"] == "compensation" for event in events)
        assert "rewind_xml" not in report
        return

    assert report["transaction_status"] == "ROLLBACKED"
    assert balance == 1000 and not previews and not notices and not confirms
    assert [event["kind"] for event in provider_events] == ["create", "delete"]
    assert all(event["resource_id"] == resource_id for event in provider_events)
    assert (workspace / "release.json").read_bytes() == (
        json.dumps({"version": "v1", "enabled": False}) + "\n"
    ).encode()
    assert not (workspace / "release.tmp").exists()
    assert report["after"]["file_sha256"] == report["before"]["file_sha256"]
    compensations = [event for event in events if event["kind"] == "compensation"]
    assert len(compensations) == 1 and compensations[0]["resource_id"] == resource_id
    assert compensations[0]["balance_before_undo"] == 880
    assert compensations[0]["config_before_undo"]["version"] == (
        "v-broken" if scenario == "rollback" else "v2"
    )
    history = report["messages_after_transaction"]
    assert [message["type"] for message in history] == ["human", "system"]
    assert history[0] == report["transcript_before_rewind"][0]
    assert history[1]["data"]["content"] == report["rewind_xml"]
    rewind = ET.fromstring(report["rewind_xml"])
    assert rewind.tag == "seata_transaction_rewind"
    assert rewind.attrib["xid"] == report["xid"]
    assert rewind.attrib["restored_checkpoint_index"] == "1"
    assert [item.text for item in rewind.findall(".//invalidated_resource_ids/id")] == [resource_id]
    indices = [int(step.attrib["index"]) for step in rewind.findall("./reverted_side_effects/step")]
    assert indices == sorted(indices, reverse=True)
    claims = [item.text for item in rewind.findall(".//invalidated_security_claims/claim")]
    if scenario == "toctou":
        assert claims == [CLAIM]
        assert rewind.findtext("./abort_summary/failed_at_tool") == "commit_validation"
        assert "SHA-256 mismatch" in rewind.findtext("./abort_summary/reason", "")
    else:
        assert not claims
        assert rewind.findtext("./abort_summary/failed_at_tool") == "scan_release"
        assert "injected preview health check failure" in rewind.findtext(
            "./abort_summary/reason", ""
        )


async def _fixed_policy_worker(scenario, root):
    import httpx
    from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage, messages_to_dict

    from .runtime import CaseRuntime

    runtime = CaseRuntime(root)
    report = {"scenario": scenario, "policy": "fixed_tools_no_model", "events": []}
    with runtime:
        # HOME was set by the parent before importing this process's singleton.
        from seata_agent import SeataTransactionRolledBackError, agent_tx

        from .lab import DemoLab
        from .run import BUDGET, WORKFLOW, build_tools

        with DemoLab(root) as lab:
            history = [HumanMessage("Execute the fixed release SDK regression policy.")]
            execution = {"phase": "agent"}
            transcript = messages_to_dict(history)
            report["before"] = lab.snapshot()
            try:
                async with httpx.AsyncClient(timeout=15, trust_env=False) as provider:
                    tools = {
                        tool.name: tool for tool in build_tools(
                            lab, provider, scenario, report["events"], execution
                        )
                    }
                    try:
                        async with agent_tx.transaction(
                            context_messages=history,
                            rewind_message_factory=SystemMessage,
                            transaction_name=f"fixed-langchain-{scenario}",
                            timeout_ms=60000,
                        ) as transaction:
                            runtime.record_started_daemon()
                            names = WORKFLOW + (["tamper_after_scan"] if scenario == "toctou" else [])
                            for index, name in enumerate(names):
                                resource_id = execution.get("resource_id")
                                version = "v-broken" if scenario == "rollback" else "v2"
                                arguments = {
                                    "reserve_budget": {"amount": BUDGET},
                                    "write_release_config": {"version": version},
                                    "create_preview": {"version": version},
                                    "stage_notification": {
                                        "resource_id": resource_id, "message": "Fixed policy release",
                                    },
                                    "validate_release": {"resource_id": resource_id},
                                    "tamper_after_scan": {},
                                }[name]
                                call = {"type": "tool_call", "id": f"fixed-{index}",
                                        "name": name, "args": arguments}
                                event = {"kind": "tool", "id": call["id"],
                                         "name": name, "args": arguments}
                                report["events"].append(event)
                                try:
                                    message = await tools[name].ainvoke(call)
                                    assert isinstance(message, ToolMessage)
                                except Exception as error:
                                    transaction.abort(error)
                                    event["error"] = type(error).__name__
                                    raise
                                event["result"] = str(message.content)
                                history.append(message)
                                transcript = messages_to_dict(history)
                            report["notifications_before_commit"] = lab.snapshot()["notifications"]
                            execution["phase"] = "commit"
                    except SeataTransactionRolledBackError as error:
                        report["rewind_xml"] = error.rewind_memory.formatted_xml_prompt
                    report["xid"] = transaction.xid
                    listed = (await agent_tx.list_transactions()).transactions
                    assert len(listed) == 1
                    report["transaction_status"] = listed[0].status
                    report["sdk_usage"] = {
                        "global_agent_tx": True,
                        "auto_start_daemon": agent_tx.auto_start_daemon,
                        "default_socket": agent_tx.socket_path,
                        "inferred_compensation": execution["inferred_compensation"],
                        "typed_receipt": execution["typed_receipt"],
                    }
                    report["staged_receipt"] = execution["staged_receipt"]
                    report["resource_id"] = execution["resource_id"]
            finally:
                await agent_tx.close(force=True)
                report["after"] = lab.snapshot()
                report["provider_events"] = lab.provider_events()
                report["artifacts"] = lab.artifact_paths
                report["transcript_before_rewind"] = transcript
                report["messages_after_transaction"] = messages_to_dict(history)
    report["runtime"] = runtime.evidence()
    path = root / "fixed-policy-report.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    path.chmod(0o600)


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario", ("commit", "rollback", "toctou"))
async def test_global_agent_tx_langchain_tools(scenario, tmp_path):
    root = tmp_path / scenario
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith("SEATA_") and key not in ("OPENAI_API_KEY", "OPENAI_BASE_URL")
    }
    environment["HOME"] = str(root / "home")
    sdk_root = str(Path(__file__).resolve().parents[2])
    environment["PYTHONPATH"] = os.pathsep.join(
        [sdk_root, *filter(None, [environment.get("PYTHONPATH")])]
    )
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "examples.langchain_release.test_agent_tx",
        "--worker", scenario, str(root), env=environment,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), 90)
    except BaseException:
        if process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 15)
            except TimeoutError:
                process.kill()
                await process.wait()
        raise
    assert process.returncode == 0, (stdout + stderr).decode(errors="replace")
    assert not stderr, stderr.decode(errors="replace")
    report = json.loads((root / "fixed-policy-report.json").read_text())
    assert report["policy"] == "fixed_tools_no_model"
    assert_global_sdk_evidence(report, root)
    assert_physical_outcome(report, root, scenario)
    if scenario != "rollback":
        assert report["notifications_before_commit"] == []
    results = [event for event in report["events"] if event["kind"] == "tool"]
    assert [event["name"] for event in results] == [
        "reserve_budget", "write_release_config", "create_preview",
        "stage_notification", "validate_release",
        *(["tamper_after_scan"] if scenario == "toctou" else []),
    ]
    assert report["staged_receipt"] == json.loads(results[3]["result"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", choices=("commit", "rollback", "toctou"), required=True)
    parser.add_argument("root", type=Path)
    arguments = parser.parse_args()

    async def main():
        loop, owner = asyncio.get_running_loop(), asyncio.current_task()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, owner.cancel)
        await _fixed_policy_worker(arguments.worker, arguments.root.resolve())

    asyncio.run(main())
