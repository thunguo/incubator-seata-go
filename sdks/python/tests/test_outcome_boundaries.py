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

"""Cancellation must preserve unknown effects until physical recovery completes."""

import asyncio
import contextlib
import json

import pytest

from seata_agent import (
    SeataAgentClient,
    SeataError,
    SeataRecoveryPendingError,
    SeataTransactionRolledBackError,
    SideEffectLevel,
    ToolSpec,
)
from seata_agent.pb import agent_tx_pb2 as pb


async def test_cancelled_running_forward_preserves_history_until_late_result_recovery(daemon):
    messages = [{"role": "user", "content": "keep this checkpoint"}]
    workspace = daemon.dir / "cancel-workspace"
    workspace.mkdir()
    original = workspace / "config.txt"
    original.write_text("before")
    started, finish = asyncio.Event(), asyncio.Event()
    client = SeataAgentClient(
        socket_path=daemon.socket_path,
        session_id="cancellation-boundary",
        auto_start=False,
        journal_path=daemon.dir / "cancel-private" / "outbox.sqlite",
        recovery_timeout=0.15,
    )
    tx = None

    async def edit(_):
        original.write_text("after")
        started.set()
        await finish.wait()
        return {"edited": True}

    async def run():
        nonlocal tx
        async with client.transaction(context_messages=messages) as transaction:
            tx = transaction
            messages.append({"role": "assistant", "content": "edit is in flight"})
            await client.execute_tool(
                "edit",
                {},
                ToolSpec(SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace)),
                executor=edit,
            )

    task = asyncio.create_task(run())
    try:
        await asyncio.wait_for(started.wait(), 5)
        task.cancel()
        with pytest.raises(SeataRecoveryPendingError):
            await task
        assert original.read_text() == "after"
        assert messages == [
            {"role": "user", "content": "keep this checkpoint"},
            {"role": "assistant", "content": "edit is in flight"},
        ]
        with pytest.raises(SeataRecoveryPendingError):
            await client.close()
        finish.set()
        for _ in range(100):
            if original.read_text() == "before":
                break
            await asyncio.sleep(0.025)
        assert original.read_text() == "before"
        recovered = await client.recover_transaction(tx.xid)
        assert recovered.rewind_memory.xid == tx.xid
        assert messages[0]["content"] == "keep this checkpoint"
        assert len(messages) == 2
        assert "<seata_transaction_rewind" in messages[-1]["content"]
        assert not client._forward_tasks
    finally:
        finish.set()
        if not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
        await client.close(force=True)


async def test_nested_decorated_tools_fail_closed_without_reentrant_lock_hang(client):
    effects = []

    @client.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def inner():
        effects.append("inner")
        return {}

    @client.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def outer():
        with pytest.raises(SeataError, match="recursively"):
            await inner()
        return {}

    async def run():
        async with client.transaction():
            await outer()

    with pytest.raises(SeataTransactionRolledBackError):
        await asyncio.wait_for(run(), 5)
    assert effects == []


async def test_invalid_explicit_idempotency_keys_never_execute_a_tool(client):
    effects = []

    async def read(_):
        effects.append("executed")
        return {}

    async with client.transaction():
        for invalid in ("", 0, False, "x" * 2049):
            with pytest.raises(ValueError, match="idempotency_key"):
                await client.execute_tool(
                    "read",
                    {},
                    ToolSpec(SideEffectLevel.L0_READ_ONLY),
                    executor=read,
                    idempotency_key=invalid,
                )
    assert effects == []


async def test_unknown_forward_timeout_waits_for_verified_late_result(daemon):
    resource = daemon.dir / "uncertain-resource"
    messages = [{"role": "user", "content": "create a resource"}]
    client = SeataAgentClient(
        socket_path=daemon.socket_path,
        session_id="unknown-forward",
        auto_start=False,
        journal_path=daemon.dir / "uncertain-private" / "outbox.sqlite",
        recovery_timeout=0.15,
    )
    compensations = []

    async def undo(id):
        compensations.append(id)
        resource.unlink()
        return {"deleted": id}

    async def create(_):
        resource.write_text("res_uncertain")
        raise TimeoutError("provider response was lost after creation")

    client.register_callback("undo", undo)
    try:
        with pytest.raises(SeataRecoveryPendingError):
            async with client.transaction(context_messages=messages) as tx:
                messages.append({"role": "assistant", "content": "creation is unresolved"})
                await client.execute_tool(
                    "create",
                    {},
                    ToolSpec(
                        3,
                        compensate_tool_name="undo",
                        compensate_arg_cel={"id": "forward_result.id"},
                    ),
                    executor=create,
                    idempotency_key="uncertain-create",
                )
        assert resource.read_text() == "res_uncertain"
        assert compensations == []
        assert "rewind" not in messages[-1]["content"]
        assert client._outbox.pending_posts() == []
        # The operator/provider now verifies the actual physical result. This
        # immutable late report permits compensation; timeout alone never did.
        response = await client.stub.ReportToolPostExecute(
            pb.ToolPostExecuteRequest(
                xid=tx.xid,
                branch_id=tx.last_branch_id,
                idempotency_key="uncertain-create",
                execution_succeeded=True,
                forward_result_json=json.dumps({"id": "res_uncertain"}),
            )
        )
        assert response.recorded
        recovered = await client.recover_transaction(tx.xid)
        assert recovered.rewind_memory.xid == tx.xid
        assert compensations == ["res_uncertain"] and not resource.exists()
        assert "<seata_transaction_rewind" in messages[-1]["content"]
    finally:
        await client.close(force=True)


async def test_callback_timeout_never_sends_false_failure_ack_or_reexecutes(daemon):
    physical = daemon.dir / "uncertain-send"
    calls = []
    commands = []
    messages = [{"role": "user", "content": "send once"}]
    client = SeataAgentClient(
        socket_path=daemon.socket_path,
        session_id="unknown-confirm",
        auto_start=False,
        journal_path=daemon.dir / "confirm-private" / "outbox.sqlite",
        recovery_timeout=0.15,
    )

    async def send(_):
        command = client.current_callback_command
        commands.append(command)
        calls.append("sent")
        physical.write_text("delivered")
        raise TimeoutError("delivery acknowledgement was lost")

    try:
        with pytest.raises(SeataRecoveryPendingError):
            async with client.transaction(context_messages=messages) as tx:
                await client.execute_tool("send", {}, ToolSpec(5), executor=send)
                messages.append({"role": "assistant", "content": "send staged"})
        assert calls == ["sent"] and physical.read_text() == "delivered"
        assert commands[0].command_id in client.unknown_callbacks
        assert client._outbox.pending_receipts(client.session_id) == []
        assert "rewind" not in messages[-1]["content"]
        # Provider reconciliation proves delivery. Publish its exact receipt;
        # the retry consumes this evidence instead of invoking send a second time.
        command = commands[0]
        receipt = pb.WorkerCallbackResponse(
            worker_session_id=command.session_id,
            command_id=command.command_id,
            xid=command.xid,
            branch_id=command.branch_id,
            success=True,
            result_json='{"sent":true}',
        )
        client._outbox.complete(command, receipt)
        await client._queue_receipt(receipt)
        for _ in range(100):
            if not client._outbox.pending_receipts(client.session_id):
                break
            await asyncio.sleep(0.025)
        recovered = await client.recover_transaction(tx.xid)
        assert recovered._terminal and recovered.rewind_memory is None
        assert calls == ["sent"] and len(messages) == 2
    finally:
        await client.close(force=True)


async def test_persisted_execution_fence_is_visible_after_worker_restart(daemon):
    from seata_agent.outbox import CallbackOutbox

    journal = daemon.dir / "past-worker-private" / "outbox.sqlite"
    command = pb.SidecarCallbackCommand(
        command_id="previous-process-unknown",
        xid="past-xid",
        branch_id=7,
        session_id="past-worker",
        command_type=2,
        target_function_name="must_not_repeat",
        args_json="{}",
    )
    with CallbackOutbox(journal) as outbox:
        assert outbox.claim(command)[0] == "new"
    client = SeataAgentClient(
        socket_path=daemon.socket_path,
        session_id="past-worker",
        auto_start=False,
        journal_path=journal,
    )
    calls = []
    client.register_callback("must_not_repeat", lambda: calls.append(True))
    try:
        await client.start()
        assert client.unknown_callbacks == {command.command_id}
        assert [item.command_id for item in client._outbox.executing_commands("past-worker")] == [
            command.command_id
        ]
        await asyncio.sleep(0.25)
        assert calls == []
    finally:
        await client.close(force=True)


async def test_background_lease_renewal_keeps_long_running_transaction_active(client):
    async with client.transaction(timeout_ms=1200) as tx:
        original_deadline = tx._deadline_ms
        await asyncio.sleep(1.6)
        assert tx._deadline_ms > original_deadline
        await client.execute_tool("after_original_deadline", {}, ToolSpec(1), executor=lambda _: {})
    states = {item.xid: item.status for item in (await client.list_transactions()).transactions}
    assert states[tx.xid] == "COMMITTED"


@pytest.mark.parametrize("force", [False, True])
async def test_close_quiesces_new_physical_callbacks_and_preserves_received_queue(daemon, force):
    client = SeataAgentClient(
        socket_path=daemon.socket_path,
        session_id=f"close-boundary-{force}",
        auto_start=False,
        journal_path=daemon.dir / "closing-private" / "outbox.sqlite",
        recovery_timeout=3,
    )
    started, release = asyncio.Event(), asyncio.Event()
    calls, commits, xids = [], [], []
    replacement = None

    async def physical(label):
        calls.append(label)
        if label == "first":
            started.set()
            await release.wait()
        (daemon.dir / label).write_text("performed once")
        return {"label": label}

    client.register_callback("physical", physical)

    async def stage(label):
        tx = await client.stub.BeginTransaction(
            pb.BeginTransactionRequest(session_id=client.session_id)
        )
        xids.append(tx.xid)
        await client.stub.InterceptToolPreExecute(
            pb.ToolPreExecuteRequest(
                xid=tx.xid,
                session_id=client.session_id,
                idempotency_key=label,
                tool_name="physical",
                level=5,
                forward_args_json=json.dumps({"label": label}),
            ),
            timeout=3,
        )
        commits.append(
            asyncio.ensure_future(
                client.stub.CommitTransaction(pb.CommitTransactionRequest(xid=tx.xid), timeout=5)
            )
        )

    close_task = None
    try:
        await client.start()
        await stage("first")
        await asyncio.wait_for(started.wait(), 3)
        close_task = asyncio.create_task(client.close(force=force))
        async with asyncio.timeout(3):
            while not client._closing:
                await asyncio.sleep(0)
        await stage("second")
        async with asyncio.timeout(3):
            while not client._outbox.pending_commands(client.session_id):
                await asyncio.sleep(0.005)
        assert calls == ["first"]
        if force:
            release.set()
            await asyncio.wait_for(close_task, 5)
            assert client._closed and calls == ["first"]
            replacement = SeataAgentClient(
                socket_path=daemon.socket_path,
                session_id=client.session_id,
                auto_start=False,
                journal_path=client.journal_path,
            )
            replacement.register_callback("physical", physical)
            await replacement.start()
            live = replacement
        else:
            with pytest.raises(SeataRecoveryPendingError):
                await close_task
            assert not client._closed and not client._closing
            release.set()
            live = client
        async with asyncio.timeout(8):
            while True:
                states = {
                    item.xid: item.status for item in (await live.list_transactions()).transactions
                }
                if all(states.get(xid) == "COMMITTED" for xid in xids):
                    break
                await asyncio.sleep(0.02)
        assert calls == ["first", "second"]
        assert all((daemon.dir / name).read_text() == "performed once" for name in calls)
        assert live.callback_error is None and not live.unknown_callbacks
    finally:
        release.set()
        if close_task is not None and not close_task.done():
            await close_task
        await asyncio.gather(*commits, return_exceptions=True)
        if replacement is not None:
            await replacement.close(force=True)
        await client.close(force=True)
