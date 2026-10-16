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

import grpc
import pytest

from seata_agent import (
    SeataAgentClient,
    SeataRecoveryPendingError,
    SeataToolDeniedError,
    SeataTransactionRolledBackError,
    ToolSpec,
)
from seata_agent.outbox import CallbackOutbox
from seata_agent.pb import agent_tx_pb2 as pb
from seata_agent.pb import agent_tx_pb2_grpc as rpc


async def wait_until(predicate, timeout=5):
    deadline = asyncio.get_running_loop().time() + timeout
    while not await predicate():
        assert asyncio.get_running_loop().time() < deadline, "recovery condition did not complete"
        await asyncio.sleep(0.01)


async def test_queued_same_transaction_tools_preserve_each_runtime_probe_and_compensation(
    client, daemon
):
    first_probe_entered = asyncio.Event()
    release_probe = asyncio.Event()
    registered = {label: asyncio.Event() for label in ("one", "two", "three")}
    probes, compensations = [], []

    async def run_runtime(label):
        async def probe(id):
            assert id == label, f"probe runtime {label} received another branch's identity {id}"
            probes.append(label)
            if label == "one":
                first_probe_entered.set()
                await release_probe.wait()
            return {"owner": label}

        async def compensate(id, before):
            assert id == before == label, f"compensation runtime {label} received {id}/{before}"
            compensations.append(label)
            (daemon.dir / label).unlink()
            return {"deleted": label}

        def forward(arguments):
            assert arguments["id"] == label
            (daemon.dir / label).write_text("allocated")
            return {"id": label}

        # These names intentionally overlap in one XID. Each entry must capture
        # its runtime before waiting for an earlier tool's execution lock.
        client.register_callback("probe", probe)
        client.register_callback("compensate", compensate)
        registered[label].set()
        return await client.execute_tool(
            "allocate",
            {"id": label},
            ToolSpec(
                3,
                before_probe_tool_name="probe",
                before_probe_arg_cel={"id": "forward_args.id"},
                compensate_tool_name="compensate",
                compensate_arg_cel={"id": "forward_result.id", "before": "before_image.owner"},
                resource_id_extractor_cel="forward_result.id",
            ),
            executor=forward,
        )

    with pytest.raises(SeataTransactionRolledBackError) as captured:
        async with client.transaction():
            tasks = [asyncio.create_task(run_runtime("one"))]
            try:
                await asyncio.wait_for(first_probe_entered.wait(), 1)
                tasks.append(asyncio.create_task(run_runtime("two")))
                await asyncio.wait_for(registered["two"].wait(), 1)
                tasks.append(asyncio.create_task(run_runtime("three")))
                await asyncio.wait_for(registered["three"].wait(), 1)
            finally:
                release_probe.set()
            assert await asyncio.gather(*tasks) == [{"id": "one"}, {"id": "two"}, {"id": "three"}]
            raise RuntimeError("exercise compensation after all runtime bindings were overwritten")
    assert probes == ["one", "two", "three"]
    assert compensations == ["three", "two", "one"]
    assert list(captured.value.rewind_memory.invalidated_resource_ids) == ["three", "two", "one"]
    assert all(not (daemon.dir / label).exists() for label in registered)


async def prepare_real_receipt_backlog(daemon, session, count):
    commands, xids, commits = [], [], []
    async with grpc.aio.insecure_channel(
        "unix://" + daemon.socket_path,
        options=[("grpc.max_receive_message_length", 8 << 20)],
    ) as channel:
        stub = rpc.AgentTransactionServiceStub(channel)
        stream = stub.EstablishCallbackStream()
        await stream.write(pb.WorkerCallbackResponse(worker_session_id=session))
        assert not (await stream.read()).command_id
        try:
            for index in range(count):
                tx = await stub.BeginTransaction(
                    pb.BeginTransactionRequest(session_id=session), timeout=3
                )
                await stub.InterceptToolPreExecute(
                    pb.ToolPreExecuteRequest(
                        xid=tx.xid,
                        session_id=session,
                        idempotency_key="send",
                        tool_name="send_receipt",
                        level=5,
                        forward_args_json=json.dumps({"index": index}),
                    ),
                    timeout=3,
                )
                xids.append(tx.xid)
                commits.append(
                    asyncio.ensure_future(
                        stub.CommitTransaction(pb.CommitTransactionRequest(xid=tx.xid), timeout=5)
                    )
                )
                # Prove delivery before adding another transaction. Dispatch
                # saturation is separate from receipt-reconnect backpressure.
                command = await asyncio.wait_for(stream.read(), 5)
                assert command.target_function_name == "send_receipt"
                commands.append(command)
        finally:
            stream.cancel()
            results = await asyncio.gather(*commits, return_exceptions=True)
        assert all(isinstance(result, pb.CommitTransactionResponse) for result in results), results
        assert all(not result.committed and not result.auto_rolled_back for result in results)
    return commands, xids


async def test_large_receipt_reconnect_keeps_ack_reader_and_new_callbacks_live(daemon):
    count = 80  # Exceeds the daemon and SDK stream queue capacities of 64.
    session = "large-receipt-worker"
    journal = daemon.dir / "large-receipts.sqlite"
    async with asyncio.timeout(30):
        commands, xids = await prepare_real_receipt_backlog(daemon, session, count)

    # Simulate a worker that performed the real local resource operation and
    # durably cached its response while its network connection was unavailable.
    payload = "result-content-" * 8192
    with CallbackOutbox(journal) as outbox:
        for command in commands:
            assert outbox.claim(command)[0] == "new"
            index = json.loads(command.args_json)["index"]
            (daemon.dir / f"receipt-{index}").write_text("sent exactly once")
            outbox.complete(
                command,
                pb.WorkerCallbackResponse(
                    worker_session_id=session,
                    command_id=command.command_id,
                    xid=command.xid,
                    branch_id=command.branch_id,
                    success=True,
                    result_json=json.dumps({"index": index, "content": payload}),
                ),
            )
        assert len(outbox.pending_receipts(session)) == count

    instance = SeataAgentClient(
        socket_path=daemon.socket_path, session_id=session, journal_path=journal, auto_start=False
    )
    live_calls = []
    instance.register_callback("live_send", lambda: live_calls.append(True) or {"sent": True})
    try:
        await instance.start()
        async with instance.transaction():
            await instance.execute_tool("live_send", {}, ToolSpec(5))

        async def all_acknowledged():
            return not await asyncio.to_thread(instance._outbox.pending_receipts, session)

        await wait_until(all_acknowledged, timeout=12)
        limit = asyncio.Semaphore(4)

        async def finish_from_durable_receipt(xid):
            async with limit:
                result = await instance.stub.CommitTransaction(
                    pb.CommitTransactionRequest(xid=xid), timeout=5
                )
                assert result.committed and not result.auto_rolled_back

        async with asyncio.timeout(30):
            await asyncio.gather(*(finish_from_durable_receipt(xid) for xid in xids))
        states = {
            item.xid: item.status for item in (await instance.list_transactions()).transactions
        }
        assert all(states.get(xid) == "COMMITTED" for xid in xids)
        assert live_calls == [True]
        assert not instance.unknown_callbacks and instance.callback_error is None
        assert len(list(daemon.dir.glob("receipt-*"))) == count
    finally:
        await instance.close(force=True)


async def test_received_command_survives_worker_restart_and_late_callback_registration(daemon):
    session = "late-binding-worker"
    journal = daemon.dir / "late-binding.sqlite"
    first = SeataAgentClient(
        socket_path=daemon.socket_path, session_id=session, journal_path=journal, auto_start=False
    )
    try:
        await first.start()
        tx = await first.stub.BeginTransaction(pb.BeginTransactionRequest(session_id=session))
        await first.stub.InterceptToolPreExecute(
            pb.ToolPreExecuteRequest(
                xid=tx.xid,
                session_id=session,
                idempotency_key="late",
                tool_name="late_registered",
                level=5,
                forward_args_json='{"id":"late-resource"}',
            )
        )
        commit = asyncio.ensure_future(
            first.stub.CommitTransaction(pb.CommitTransactionRequest(xid=tx.xid), timeout=5)
        )

        async def command_received():
            return len(await asyncio.to_thread(first._outbox.pending_commands, session)) == 1

        await wait_until(command_received)
        result = await commit
        assert not result.committed and not result.auto_rolled_back
        assert not first.unknown_callbacks
    finally:
        await first.close(force=True)

    second = SeataAgentClient(
        socket_path=daemon.socket_path, session_id=session, journal_path=journal, auto_start=False
    )
    calls = []
    try:
        await second.start()
        queued = await asyncio.to_thread(second._outbox.pending_commands, session)
        assert len(queued) == 1
        assert second._outbox.receive(queued[0])[0] == "received"

        def recovered(id):
            calls.append(id)
            (daemon.dir / id).write_text("recovered once")
            return {"sent": True}

        second.register_callback("late_registered", recovered)

        async def committed():
            return any(
                item.xid == tx.xid and item.status == "COMMITTED"
                for item in (await second.list_transactions()).transactions
            )

        await wait_until(committed)
        assert calls == ["late-resource"]
        assert (daemon.dir / "late-resource").read_text() == "recovered once"
        assert not second.unknown_callbacks
        assert not await asyncio.to_thread(second._outbox.pending_commands, session)
    finally:
        await second.close(force=True)


async def test_explicit_transaction_state_guards_do_not_send_forbidden_rpc(client, monkeypatch):
    operations = []
    original_rpc = client._rpc

    async def observed(operation, request):
        operations.append(operation)
        return await original_rpc(operation, request)

    monkeypatch.setattr(client, "_rpc", observed)
    async with client.transaction() as pending:
        before = list(operations)
        pending.commit_pending = True
        with pytest.raises(SeataRecoveryPendingError):
            await pending.rollback()
        with pytest.raises(SeataRecoveryPendingError):
            await client.close()
        assert operations == before
        pending.commit_pending = False  # No commit RPC was sent in this guard-only case.
    before = list(operations)
    with pytest.raises(SeataRecoveryPendingError):
        await pending.rollback()
    assert operations == before

    async with client.transaction(swallow_rollback_exception=True) as aborted:
        aborted.abort(ValueError("aborted before commit"))
        before = list(operations)
        with pytest.raises(SeataToolDeniedError):
            await aborted.commit()
        assert operations == before
    assert aborted.aborted and aborted.rewind_memory is not None


async def test_cancelled_start_without_transactions_closes_worker_and_journal(tmp_path):
    instance = SeataAgentClient(
        socket_path=str(tmp_path / "missing.sock"),
        journal_path=tmp_path / "cancelled-start.sqlite",
        auto_start=False,
    )
    start = asyncio.create_task(instance.start())
    try:

        async def created():
            return instance._worker_task is not None

        await wait_until(created)
        start.cancel()
        with pytest.raises(asyncio.CancelledError):
            await start
        assert instance._closed
        assert instance._worker_task.done() and instance._post_task.done()
        assert not instance._transactions
    finally:
        if not start.done():
            start.cancel()
            await asyncio.gather(start, return_exceptions=True)
        await instance.close(force=True)
