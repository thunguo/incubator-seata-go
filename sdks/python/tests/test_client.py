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
import json
import sqlite3
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import grpc
import pytest

from seata_agent import (
    SeataAgentClient,
    SeataRecoveryPendingError,
    SeataToolDeniedError,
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


async def test_sync_and_async_decorators_are_nonblocking_and_idempotent(client, daemon):
    event_loop_thread = threading.get_ident()
    executor_threads = []
    calls = []

    @client.tool(level=SideEffectLevel.L0_READ_ONLY)
    def sync_read(value=1):
        executor_threads.append(threading.get_ident())
        time.sleep(0.08)
        return {"value": value}

    @client.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def async_read(value):
        await asyncio.sleep(0)
        return {"value": value}

    async def lookup(arguments):
        value = arguments["value"]
        calls.append(value)
        return {"value": value}

    ticks = 0
    running = True

    async def ticker():
        nonlocal ticks
        while running:
            ticks += 1
            await asyncio.sleep(0.01)

    ticker_task = asyncio.create_task(ticker())
    try:
        async with client.transaction() as tx:
            assert await sync_read(7) == {"value": 7}
            assert await async_read(9) == {"value": 9}
            first = await client.execute_tool(
                "lookup", {"value": 11}, ToolSpec(1), executor=lookup, idempotency_key="once"
            )
            repeated = await client.execute_tool(
                "lookup", {"value": 11}, ToolSpec(1), executor=lookup, idempotency_key="once"
            )
            assert first == repeated == {"value": 11}
    finally:
        running = False
        await ticker_task
    assert calls == [11]
    assert ticks >= 4
    assert executor_threads and all(item != event_loop_thread for item in executor_threads)
    assert transaction_statuses(daemon)[tx.xid] == "COMMITTED"


async def test_caught_forward_failure_still_compensates_and_prevents_later_tools(client, daemon):
    resource = daemon.dir / "partial_resource"
    later_calls = []

    async def compensate(id):
        assert id == "partial_resource"
        resource.unlink()
        return {"deleted": True}

    def fail_after_effect(id):
        resource.write_text(id)
        raise ValueError("provider failed after allocating the known resource")

    client.register_callback("delete_partial", compensate)
    with pytest.raises(SeataTransactionRolledBackError):
        async with client.transaction():
            try:
                await client.execute_tool(
                    "allocate_partial",
                    {"id": "partial_resource"},
                    ToolSpec(
                        SideEffectLevel.L2_SAGA_API,
                        compensate_tool_name="delete_partial",
                        compensate_arg_cel={"id": "forward_args.id"},
                    ),
                    executor=lambda arguments: fail_after_effect(**arguments),
                )
            except Exception:
                pass
            assert client.current_transaction.aborted
            with pytest.raises(SeataToolDeniedError):
                await client.execute_tool(
                    "later", {}, ToolSpec(1), executor=lambda _arguments: later_calls.append(True)
                )
    assert not resource.exists() and not later_calls


async def test_late_confidential_read_blocks_previously_staged_send_at_commit(client):
    sends = []
    client.register_callback("send", lambda: sends.append(True))
    messages = [{"role": "user", "content": "prepare report"}]
    with pytest.raises(SeataTransactionRolledBackError) as captured:
        async with client.transaction(context_messages=messages):
            await client.execute_tool("send", {}, ToolSpec(SideEffectLevel.L3_DEFERRED_TCC))
            await client.execute_tool(
                "read_secret",
                {},
                ToolSpec(SideEffectLevel.L0_READ_ONLY),
                executor=lambda _arguments: {"secret": "confidential"},
                output_taint_tags=("CONFIDENTIAL_DATA",),
            )
    assert not sends
    assert "Taint Exfiltration Blocked" in captured.value.rewind_memory.abort_reason
    assert len(messages) == 2


async def test_swallow_rollback_restores_sql_and_injects_one_custom_memory(client, daemon):
    messages = [{"kind": "original"}]
    async with client.transaction(
        context_messages=messages,
        swallow_rollback_exception=True,
        rewind_message_factory=lambda xml: {"kind": "rewind", "xml": xml},
    ) as tx:
        await client.sql.execute("business", "UPDATE accounts SET balance=2 WHERE id=1")
        messages.append({"kind": "discard"})
        raise RuntimeError("cancel requested")
    assert tx.aborted and tx.rewind_memory is not None
    assert balance(daemon) == 1000
    assert len(messages) == 2 and messages[0] == {"kind": "original"}
    assert messages[1]["kind"] == "rewind"
    assert ET.fromstring(messages[1]["xml"]).tag == "seata_transaction_rewind"


async def test_sql_query_returns_actual_transactional_rows(client):
    async with client.transaction():
        await client.sql.execute("business", "UPDATE accounts SET balance=? WHERE id=?", (850, 1))
        result = await client.sql.query(
            "business", "SELECT id,balance FROM accounts WHERE id=?", (1,)
        )
        assert json.loads(result.query_rows_json) == [{"id": 1, "balance": 850}]


@pytest.mark.parametrize("approved", [True, False])
async def test_approval_wait_keeps_callbacks_until_operator_resolves(client, approved):
    sends = []
    prepared = asyncio.Event()
    identity = {}
    messages = [{"role": "user", "content": "send approved messages"}]
    client.register_callback("send_first", lambda: sends.append("first") or {"sent": True})
    client.register_callback("send_second", lambda: sends.append("second") or {"sent": True})

    async def run_transaction():
        async with client.transaction(context_messages=messages) as tx:
            await client.execute_tool("send_first", {}, ToolSpec(SideEffectLevel.L3_DEFERRED_TCC))
            await client.execute_tool("send_second", {}, ToolSpec(5, require_human_approval=True))
            identity.update(xid=tx.xid, branch_id=tx.last_branch_id)
            messages.append({"role": "assistant", "content": "notifications staged"})
            prepared.set()

    task = asyncio.create_task(run_transaction())
    try:
        await asyncio.wait_for(prepared.wait(), 3)
        deadline = asyncio.get_running_loop().time() + 3
        while True:
            listed = await client.list_transactions("AWAITING_APPROVAL")
            if any(item.xid == identity["xid"] for item in listed.transactions):
                break
            assert asyncio.get_running_loop().time() < deadline, "approval state was not exposed"
            await asyncio.sleep(0.01)
        assert not task.done() and not sends
        resolved = await client.stub.ResolveStagedApproval(
            pb.ResolveApprovalRequest(**identity, approved=approved, approver="test-operator"),
            timeout=3,
        )
        assert resolved.resolved
        if approved:
            await asyncio.wait_for(task, 3)
            assert resolved.current_tx_status == "COMMITTED"
            assert sends == ["first", "second"]
            assert messages[-1]["content"] == "notifications staged"
        else:
            with pytest.raises(SeataTransactionRolledBackError):
                await asyncio.wait_for(task, 3)
            assert resolved.current_tx_status == "ROLLBACKED"
            assert not sends
            assert ET.fromstring(messages[-1]["content"]).tag == "seata_transaction_rewind"
    finally:
        if not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, SeataTransactionRolledBackError):
                pass


async def test_partial_physical_commit_remains_pending_without_rewinding_history(daemon):
    sent_file = daemon.dir / "physical_send"
    calls = []
    messages = [{"role": "user", "content": "send report"}]
    async with SeataAgentClient(
        socket_path=daemon.socket_path,
        auto_start=False,
        journal_path=daemon.dir / "pending-client.sqlite",
        recovery_timeout=0.3,
    ) as instance:

        def first():
            calls.append("first")
            sent_file.write_text("sent")
            return {"sent": True}

        def second():
            calls.append("second")
            raise ValueError("provider rejected the second send")

        instance.register_callback("send_first", first)
        instance.register_callback("send_second", second)
        with pytest.raises(SeataRecoveryPendingError) as captured:
            async with instance.transaction(context_messages=messages) as tx:
                await instance.execute_tool("send_first", {}, ToolSpec(5))
                await instance.execute_tool("send_second", {}, ToolSpec(5))
                messages.append({"role": "assistant", "content": "report staged"})
        assert captured.value.operation == "commit" and captured.value.xid == tx.xid
        assert tx.commit_pending and tx.rewind_memory is None
        assert sent_file.read_text() == "sent" and calls == ["first", "second"]
        assert messages == [
            {"role": "user", "content": "send report"},
            {"role": "assistant", "content": "report staged"},
        ]
        assert transaction_statuses(daemon)[tx.xid] in ("COMMIT_RETRYING", "DLQ")
        with pytest.raises(grpc.aio.AioRpcError) as refused:
            await instance.stub.RollbackTransaction(pb.RollbackTransactionRequest(xid=tx.xid))
        assert refused.value.code() == grpc.StatusCode.FAILED_PRECONDITION
        await instance.close(force=True)


async def test_transaction_lazily_auto_starts_daemon_and_client_close_preserves_ownership(
    daemon_binary, tmp_path, monkeypatch
):
    from seata_agent import daemon_supervisor

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    with tempfile.TemporaryDirectory(prefix="sa-lazy-") as directory:
        instance = SeataAgentClient(
            socket_path=str(Path(directory) / "s"),
            daemon_bin=str(daemon_binary),
            journal_path=tmp_path / "lazy-journal.sqlite",
        )
        try:
            async with instance.transaction() as tx:
                assert await instance.execute_tool(
                    "read", {"value": 4}, ToolSpec(1), executor=lambda args: args
                ) == {"value": 4}
            assert any(
                item.xid == tx.xid for item in (await instance.list_transactions()).transactions
            )
            processes = tuple(daemon_supervisor._owned_processes)
            assert len(processes) == 1 and processes[0].poll() is None
            await instance.close()
            assert processes[0].poll() is None  # Supervisor owns process-lifetime cleanup.
        finally:
            await instance.close()
            daemon_supervisor._cleanup_owned_processes()
