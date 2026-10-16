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

from __future__ import annotations

import asyncio
import contextlib
import json
import signal
import sqlite3
import subprocess
import xml.etree.ElementTree as ET

import grpc
import pytest
from conftest import wait_for_daemon

from seata_agent import (
    SeataAgentClient,
    SeataRecoveryPendingError,
    SeataTransactionRolledBackError,
    SideEffectLevel,
    ToolSpec,
)
from seata_agent.pb import agent_tx_pb2 as pb
from seata_agent.pb import agent_tx_pb2_grpc as rpc


def balance(daemon):
    with sqlite3.connect(daemon.sqlite_path) as database:
        return database.execute("SELECT balance FROM accounts WHERE id=1").fetchone()[0]


def transaction_statuses(daemon):
    with grpc.insecure_channel(f"unix://{daemon.socket_path}") as channel:
        return {
            item.xid: item.status
            for item in rpc.AgentTransactionServiceStub(channel)
            .ListTransactions(pb.ListTransactionsRequest(), timeout=3)
            .transactions
        }


async def test_four_level_policy_rollback_restores_real_resources_and_conversation(client, daemon):
    workspace = daemon.dir / "workspace"
    workspace.mkdir()
    subprocess.run(["git", "init", "--quiet", str(workspace)], check=True)
    head = (workspace / ".git" / "HEAD").read_bytes()
    code = workspace / "main.txt"
    untracked = workspace / "preexisting.txt"
    created = workspace / "new.txt"
    code.write_text("original\n")
    untracked.write_text("preserved untracked\n")
    resource = daemon.dir / "res_101"
    physical_sends = []

    def edit_workspace():
        code.write_text("changed\n")
        created.write_text("temporary\n")
        untracked.unlink()
        return {"edited": True}

    def create_resource():
        resource.write_text("allocated")
        return {"id": "res_101"}

    async def delete_resource(id):
        assert id == "res_101"
        assert balance(daemon) == 750  # Saga precedes SQL and sandbox rollback.
        assert code.read_text() == "changed\n"
        resource.unlink()
        return {"deleted": id}

    def send_notice(body):
        physical_sends.append(body)
        return {"sent": True}

    def prohibited_execution(command):
        pytest.fail(f"denied shell command physically executed: {command}")

    client.register_callback("delete_resource", delete_resource)
    client.register_callback("send_notice", send_notice)
    messages = [{"role": "user", "content": "deploy safely"}]
    original_message = messages[0]
    with pytest.raises(SeataTransactionRolledBackError) as captured:
        async with client.transaction(context_messages=messages) as tx:
            await client.sql.execute(
                "business", "UPDATE accounts SET balance=balance-? WHERE id=?", (250, 1)
            )
            messages.append({"role": "assistant", "content": "charged 250"})
            await client.execute_tool(
                "edit_workspace",
                {},
                ToolSpec(SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace)),
                executor=lambda _arguments: edit_workspace(),
            )
            result = await client.execute_tool(
                "create_resource",
                {},
                ToolSpec(
                    SideEffectLevel.L2_SAGA_API,
                    compensate_tool_name="delete_resource",
                    compensate_arg_cel={"id": "forward_result.id"},
                    resource_id_extractor_cel="forward_result.id",
                ),
                executor=lambda _arguments: create_resource(),
            )
            assert result == {"id": "res_101"}
            messages.append({"role": "tool", "content": "created res_101"})
            staged = await client.execute_tool(
                "send_notice", {"body": "deploy done"}, ToolSpec(SideEffectLevel.L3_DEFERRED_TCC)
            )
            assert "STAGED" in json.dumps(staged)
            assert not physical_sends
            await client.execute_tool(
                "exec_shell",
                {"command": "rm -rf /"},
                ToolSpec(SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace)),
                executor=lambda arguments: prohibited_execution(**arguments),
            )
    memory = captured.value.rewind_memory
    assert memory.xid == tx.xid
    assert memory.restore_to_message_index == 1
    assert list(memory.invalidated_resource_ids) == ["res_101"]
    assert [item.level for item in memory.reverted_tools] == [5, 3, 4, 2]
    xml = ET.fromstring(memory.formatted_xml_prompt)
    assert xml.tag == "seata_transaction_rewind"
    assert xml.findtext(".//invalidated_resource_ids/id") == "res_101"
    assert messages[0] is original_message
    assert len(messages) == 2 and messages[1]["role"] == "system"
    assert messages[1]["content"] == memory.formatted_xml_prompt
    assert balance(daemon) == 1000
    assert not resource.exists() and not created.exists() and not physical_sends
    assert code.read_text() == "original\n"
    assert untracked.read_text() == "preserved untracked\n"
    assert (workspace / ".git" / "HEAD").read_bytes() == head
    assert not (workspace / ".git" / "index").exists()
    assert transaction_statuses(daemon)[tx.xid] == "ROLLBACKED"
    assert client.current_transaction is None


async def test_claim_toctou_commit_rewinds_and_revokes_security_evidence(client, daemon):
    workspace = daemon.dir / "config"
    workspace.mkdir()
    artifact = workspace / "service.conf"
    artifact.write_text("verified=true\n")
    messages = [{"role": "user", "content": "update configuration"}]
    with pytest.raises(SeataTransactionRolledBackError) as captured:
        async with client.transaction(context_messages=messages):
            await client.execute_tool(
                "scan_config",
                {},
                ToolSpec(SideEffectLevel.L0_READ_ONLY),
                executor=lambda _arguments: {"safe": artifact.read_text() == "verified=true\n"},
            )
            registered = await client.register_security_claim("scan_passed", [str(artifact)])
            assert registered.registered

            def edit():
                artifact.write_text("verified=false\n")
                return {"changed": True}

            await client.execute_tool(
                "edit_config",
                {},
                ToolSpec(SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace)),
                executor=lambda _arguments: edit(),
            )
            messages.append({"role": "assistant", "content": "using scan_passed"})
    assert artifact.read_text() == "verified=true\n"
    assert list(captured.value.rewind_memory.invalidated_security_claims) == ["scan_passed"]
    assert len(messages) == 2 and "scan_passed" in messages[-1]["content"]


async def test_concurrent_clients_keep_contexts_isolated_and_enforce_global_lock(client, daemon):
    held, release = asyncio.Event(), asyncio.Event()
    transactions = {}
    async with SeataAgentClient(
        socket_path=daemon.socket_path,
        auto_start=False,
        journal_path=daemon.dir / "second-client.sqlite",
    ) as second:

        async def owner():
            async with client.transaction() as tx:
                transactions["owner"] = tx.xid
                await client.execute_tool(
                    "inspect",
                    {},
                    ToolSpec(1, lock_key="agent_lock:shared-resource"),
                    executor=lambda _arguments: {"exists": True},
                )
                held.set()
                await release.wait()

        async def competitor():
            await held.wait()
            try:
                with pytest.raises(SeataTransactionRolledBackError):
                    async with second.transaction() as tx:
                        transactions["competitor"] = tx.xid
                        await second.execute_tool(
                            "inspect",
                            {},
                            ToolSpec(1, lock_key="agent_lock:shared-resource"),
                            executor=lambda _arguments: pytest.fail("lock-denied executor ran"),
                        )
            finally:
                release.set()

        await asyncio.wait_for(asyncio.gather(owner(), competitor()), timeout=8)
    statuses = transaction_statuses(daemon)
    assert statuses[transactions["owner"]] == "COMMITTED"
    assert statuses[transactions["competitor"]] == "ROLLBACKED"


async def test_empty_rollback_rejects_delayed_requests_without_any_external_effect(client, daemon):
    begun = await client.stub.BeginTransaction(
        pb.BeginTransactionRequest(session_id=client.session_id, context_message_index=1)
    )
    rolled = await client.stub.RollbackTransaction(
        pb.RollbackTransactionRequest(xid=begun.xid, abort_reason="cancelled before any tool")
    )
    assert rolled.rolled_back and not rolled.rewind_memory.reverted_tools
    resource = daemon.dir / "delayed-effect"
    request = pb.ToolPreExecuteRequest(
        xid=begun.xid,
        session_id=client.session_id,
        idempotency_key="delayed-create",
        tool_name="create_late",
        level=3,
        forward_args_json='{"id":"delayed-effect"}',
        compensate_tool_name="delete_late",
        compensate_arg_cel={"id": "forward_args.id"},
    )
    for _ in range(3):
        late = await client.stub.InterceptToolPreExecute(request, timeout=3)
        assert late.decision == pb.PRE_EXECUTE_DECISION_DENIED_SUSPENDED
        if late.decision == pb.PRE_EXECUTE_DECISION_PROCEED:
            resource.write_text("must never execute")
    again = await client.stub.RollbackTransaction(pb.RollbackTransactionRequest(xid=begun.xid))
    assert again.rolled_back
    assert again.rewind_memory.SerializeToString() == rolled.rewind_memory.SerializeToString()
    assert not resource.exists()
    assert balance(daemon) == 1000
    listed = await client.list_transactions()
    entry = next(item for item in listed.transactions if item.xid == begun.xid)
    assert entry.status == "ROLLBACKED" and entry.branch_count == 0


async def test_sigkill_mid_lifo_rollback_reopens_bbolt_and_consumes_late_receipt_once(
    client, daemon
):
    client.recovery_timeout = 0.5
    workspace = daemon.dir / "crash-workspace"
    workspace.mkdir()
    config = workspace / "service.conf"
    config.write_text("original\n")
    new_file = workspace / "temporary.txt"
    resources = {name: daemon.dir / name for name in ("res_slow", "res_fast")}
    calls, sends = [], []
    slow_command_ids = []
    slow_started, release_slow = asyncio.Event(), asyncio.Event()
    messages = [{"role": "user", "content": "recover after a real process crash"}]
    transaction = None
    restarted = None

    async def compensate(id):
        calls.append(id)
        # Higher LIFO branches must finish before SQL or sandbox restoration.
        assert balance(daemon) == 750 and config.read_text() == "modified\n"
        if id == "res_slow":
            slow_command_ids.append(client.current_callback_command.command_id)
            assert not resources["res_fast"].exists()
            slow_started.set()
            await release_slow.wait()
        resources[id].unlink()
        return {"deleted": id}

    def edit(_):
        config.write_text("modified\n")
        new_file.write_text("remove me")
        return {"edited": True}

    def allocate(arguments):
        resources[arguments["id"]].write_text("allocated")
        return arguments

    client.register_callback("delete_crash_resource", compensate)
    client.register_callback("send_crash_notice", lambda: sends.append(True))

    async def run():
        nonlocal transaction
        async with client.transaction(context_messages=messages) as tx:
            transaction = tx
            await client.sql.execute("business", "UPDATE accounts SET balance=750 WHERE id=1")
            await client.execute_tool(
                "edit_crash_workspace", {}, ToolSpec(4, workspace_dir=str(workspace)), executor=edit
            )
            for name in resources:
                await client.execute_tool(
                    "allocate_crash_resource",
                    {"id": name},
                    ToolSpec(
                        3,
                        compensate_tool_name="delete_crash_resource",
                        compensate_arg_cel={"id": "forward_result.id"},
                        resource_id_extractor_cel="forward_result.id",
                    ),
                    executor=allocate,
                )
            await client.execute_tool("send_crash_notice", {}, ToolSpec(5))
            messages.append({"role": "assistant", "content": "created res_slow and res_fast"})
            raise RuntimeError("injected failure before commit")

    task = asyncio.create_task(run())
    try:
        await asyncio.wait_for(slow_started.wait(), 8)
        assert calls == ["res_fast", "res_slow"] and not sends
        daemon.process.send_signal(signal.SIGKILL)
        await asyncio.to_thread(daemon.process.wait, 3)
        assert daemon.process.returncode == -signal.SIGKILL
        client.rpc_timeout = 0.25
        # The live Python execution finishes while the daemon is absent. Its
        # durable outbox must publish this late result after reconnection.
        release_slow.set()
        async with asyncio.timeout(5):
            while not any(
                receipt.command_id == slow_command_ids[0]
                for receipt in client._outbox.pending_receipts(client.session_id)
            ):
                await asyncio.sleep(0.01)
        assert calls == ["res_fast", "res_slow"]
        assert config.read_text() == "modified\n" and balance(daemon) == 750
        assert messages[-1]["content"] == "created res_slow and res_fast"
        # Stop the SDK's rollback polling while the daemon is still absent.
        # Otherwise a retrying Rollback RPC could mask broken background recovery.
        with pytest.raises(SeataRecoveryPendingError):
            await asyncio.wait_for(task, 3)
        client.rpc_timeout = 5
        log_path = daemon.dir / "restarted-daemon.log"
        with log_path.open("wb") as log:
            restarted = subprocess.Popen(
                [str(daemon.binary), "--config", str(daemon.config_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=log,
            )
        await asyncio.to_thread(wait_for_daemon, restarted, daemon.socket_path, log_path)
        # Background recovery must finish before any explicit recovery RPC.
        async with asyncio.timeout(12):
            while True:
                states = {
                    item.xid: item.status
                    for item in (await client.list_transactions()).transactions
                }
                if states.get(transaction.xid) == "ROLLBACKED":
                    break
                await asyncio.sleep(0.05)
        memory = (await client.recover_transaction(transaction.xid)).rewind_memory
        assert calls == ["res_fast", "res_slow"]
        assert not sends and not any(resource.exists() for resource in resources.values())
        assert config.read_text() == "original\n" and not new_file.exists()
        assert balance(daemon) == 1000
        assert [entry.level for entry in memory.reverted_tools] == [5, 3, 3, 4, 2]
        assert list(memory.invalidated_resource_ids) == ["res_fast", "res_slow"]
        assert len(messages) == 2 and messages[-1]["role"] == "system"
        assert messages[-1]["content"] == memory.formatted_xml_prompt
        assert not client.unknown_callbacks
    finally:
        release_slow.set()
        if not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
        if restarted is not None and restarted.poll() is None:
            restarted.terminate()
            try:
                await asyncio.to_thread(restarted.wait, 3)
            except subprocess.TimeoutExpired:
                restarted.kill()
                await asyncio.to_thread(restarted.wait, 3)
