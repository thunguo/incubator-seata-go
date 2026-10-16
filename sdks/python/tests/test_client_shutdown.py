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

"""Control shutdown interleavings around real supervisor, journal, and transport calls."""

import asyncio
import threading

import pytest

import seata_agent.client as client_module
from seata_agent import SeataAgentClient, SeataError
from seata_agent.outbox import CallbackOutbox, OutboxError
from seata_agent.pb import agent_tx_pb2 as pb


async def wait_thread_event(event):
    assert await asyncio.to_thread(event.wait, 3), "controlled operation was not reached"


async def test_close_during_supervisor_wait_prevents_late_resource_creation(daemon, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    original_supervisor = client_module.ensure_daemon_running

    def paused_supervisor(socket_path, daemon_bin):
        result = original_supervisor(socket_path, daemon_bin)
        entered.set()
        assert release.wait(5), "supervisor barrier was not released"
        return result

    monkeypatch.setattr(client_module, "ensure_daemon_running", paused_supervisor)
    journal = daemon.dir / "closed-during-start.sqlite"
    instance = SeataAgentClient(socket_path=daemon.socket_path, journal_path=journal)
    starting = asyncio.create_task(instance.start())
    try:
        await wait_thread_event(entered)
        await asyncio.wait_for(instance.close(force=True), 1)
        assert instance._closed
        release.set()
        with pytest.raises(SeataError, match="closing|closed"):
            await asyncio.wait_for(starting, 3)
        assert instance._outbox is None and instance._channel is None
        assert instance._worker_task is None and instance._post_task is None
        assert not journal.exists()
        assert daemon.process.poll() is None  # Reused process is still owned externally.
    finally:
        release.set()
        await asyncio.gather(starting, return_exceptions=True)
        await instance.close(force=True)


async def test_close_joins_received_command_write_before_closing_journal(daemon, monkeypatch):
    entered, release, journal_closed = threading.Event(), threading.Event(), threading.Event()
    session = "closing-journal-intake"
    journal = daemon.dir / "intake-private" / "outbox.sqlite"
    instance = SeataAgentClient(
        socket_path=daemon.socket_path,
        session_id=session,
        journal_path=journal,
        auto_start=False,
        recovery_timeout=0.1,
    )
    closing = commit = None
    try:
        await instance.start()
        original_receive = instance._outbox.receive
        original_close = instance._outbox.close

        def paused_receive(command):
            entered.set()
            assert release.wait(5), "intake persistence barrier was not released"
            return original_receive(command)

        def observed_close():
            journal_closed.set()
            return original_close()

        monkeypatch.setattr(instance._outbox, "receive", paused_receive)
        monkeypatch.setattr(instance._outbox, "close", observed_close)
        tx = await instance.stub.BeginTransaction(pb.BeginTransactionRequest(session_id=session))
        pre = await instance.stub.InterceptToolPreExecute(
            pb.ToolPreExecuteRequest(
                xid=tx.xid,
                session_id=session,
                idempotency_key="intake",
                tool_name="not_started",
                level=5,
                forward_args_json='{"id":"must-stay-unexecuted"}',
            )
        )
        commit = asyncio.ensure_future(
            instance.stub.CommitTransaction(pb.CommitTransactionRequest(xid=tx.xid), timeout=5)
        )
        await wait_thread_event(entered)
        closing = asyncio.create_task(instance.close(force=True))
        await asyncio.sleep(0.05)
        assert not closing.done() and not journal_closed.is_set()
        release.set()
        await asyncio.wait_for(closing, 3)
        assert journal_closed.is_set()
        with CallbackOutbox(journal) as reopened:
            queued = reopened.pending_commands(session)
            assert len(queued) == 1
            assert queued[0].xid == tx.xid and queued[0].branch_id == pre.branch_id
            assert queued[0].target_function_name == "not_started"
            assert not reopened.executing_commands(session)
            assert not reopened.pending_receipts(session)
        assert not (daemon.dir / "must-stay-unexecuted").exists()
    finally:
        release.set()
        if closing is not None:
            await asyncio.gather(closing, return_exceptions=True)
        await instance.close(force=True)
        if commit is not None:
            await asyncio.gather(commit, return_exceptions=True)


async def test_cancelled_close_can_be_joined_until_all_resources_are_closed(daemon, monkeypatch):
    channel_entered, release_channel = asyncio.Event(), asyncio.Event()
    channel_closed, journal_closed = asyncio.Event(), threading.Event()
    instance = SeataAgentClient(
        socket_path=daemon.socket_path,
        journal_path=daemon.dir / "cancel-close-private" / "outbox.sqlite",
        auto_start=False,
    )
    first = second = None
    try:
        await instance.start()
        original_channel_close = instance._channel.close
        original_journal_close = instance._outbox.close

        async def paused_channel_close(*args, **kwargs):
            channel_entered.set()
            await release_channel.wait()
            await original_channel_close(*args, **kwargs)
            channel_closed.set()

        def observed_journal_close():
            original_journal_close()
            journal_closed.set()

        monkeypatch.setattr(instance._channel, "close", paused_channel_close)
        monkeypatch.setattr(instance._outbox, "close", observed_journal_close)
        first = asyncio.create_task(instance.close(force=True))
        await asyncio.wait_for(channel_entered.wait(), 3)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        second = asyncio.create_task(instance.close(force=True))
        await asyncio.sleep(0.05)
        assert not second.done()
        assert not channel_closed.is_set() and not journal_closed.is_set()
        release_channel.set()
        await asyncio.wait_for(second, 3)
        assert channel_closed.is_set() and journal_closed.is_set()
        assert instance._worker_task.done() and instance._post_task.done()
        with pytest.raises(OutboxError, match="closed"):
            instance._outbox.pending_commands(instance.session_id)
        await instance.close(force=True)
    finally:
        release_channel.set()
        for task in (first, second):
            if task is not None:
                await asyncio.gather(task, return_exceptions=True)
        await instance.close(force=True)
