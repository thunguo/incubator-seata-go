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

"""Real transport lifecycle, synchronous context and lazy-start regressions."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from seata_agent import (
    SeataAgentClient,
    SeataError,
    SeataRecoveryPendingError,
    SeataRetryableCallbackError,
    SeataTransactionRolledBackError,
    SideEffectLevel,
)
from seata_agent import daemon_supervisor as supervisor


def instance_for(daemon):
    return SeataAgentClient(
        socket_path=daemon.socket_path,
        auto_start_daemon=False,
        journal_path=daemon.dir / "lifecycle-journal.sqlite",
    )


def test_sync_scopes_return_plain_values_and_allow_later_async_event_loops(daemon):
    instance = instance_for(daemon)
    threads_before = {thread.ident for thread in threading.enumerate()}

    @instance.tool(level=SideEffectLevel.L0_READ_ONLY)
    def echo(value: str) -> dict:
        assert instance.current_transaction is not None
        return {"value": value}

    for value in ("one", "two"):
        with instance.sync_transaction(context_messages=[]) as tx:
            assert instance.current_transaction is tx
            assert echo(value) == {"value": value}
        assert instance._closed and instance._sync_runner is None
        assert instance.current_transaction is None

    async def another():
        async with instance.transaction(context_messages=[]):
            assert await echo("async") == {"value": "async"}
        await instance.close()

    asyncio.run(another())
    asyncio.run(another())
    assert not [
        thread
        for thread in threading.enumerate()
        if thread.name == "seata-sync-loop" and thread.ident not in threads_before
    ]


def test_sync_saga_rollback_retains_context_and_runs_real_compensation(daemon):
    instance = instance_for(daemon)
    resources = set()
    messages = [{"role": "user", "content": "create safely"}]

    def undo(resource_id: str):
        assert instance.current_callback_command is not None
        resources.remove(resource_id)
        return {"removed": resource_id}

    @instance.tool(level=SideEffectLevel.L2_SAGA_API, compensate_fn=undo)
    def create(name: str) -> dict:
        resources.add(name)
        return {"id": name}

    with pytest.raises(SeataTransactionRolledBackError):
        with instance.sync_transaction(context_messages=messages):
            assert create("local-resource") == {"id": "local-resource"}
            messages.append({"role": "assistant", "content": "created local-resource"})
            raise ValueError("force deterministic rollback")
    assert not resources
    assert len(messages) == 2 and messages[-1]["role"] == "system"
    assert "local-resource" in messages[-1]["content"]
    assert instance._closed and instance._sync_runner is None


def test_sync_owner_is_exclusive_during_scope_and_transport_teardown(daemon):
    instance = instance_for(daemon)
    entered, release = threading.Event(), threading.Event()
    failures = []

    def owner():
        try:
            with instance.sync_transaction():
                entered.set()
                assert release.wait(5)
        except BaseException as error:
            failures.append(error)

    thread = threading.Thread(target=owner)
    thread.start()
    try:
        assert entered.wait(5)
        with pytest.raises(SeataError, match="already active"):
            with instance.sync_transaction():
                raise AssertionError("unreachable")
        with pytest.raises(SeataError, match="active synchronous"):
            instance.close_sync()
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive() and failures == []
    assert instance._closed and instance._sync_runner is None


async def test_sync_scope_refuses_to_block_active_async_loop(daemon):
    instance = instance_for(daemon)
    with pytest.raises(SeataError, match="active event loop"):
        with instance.sync_transaction():
            raise AssertionError("unreachable")
    assert instance._sync_runner is None and instance._channel is None


async def test_sync_scope_cannot_migrate_a_live_async_transport(daemon):
    instance = instance_for(daemon)
    await instance.start()

    def another_thread():
        with pytest.raises(SeataError, match="another event loop"):
            with instance.sync_transaction():
                raise AssertionError("unreachable")

    try:
        await asyncio.to_thread(another_thread)
        assert instance._connected and instance._sync_runner is None
        async with instance.transaction():
            pass
    finally:
        await instance.close()


def test_sync_pending_rollback_retains_worker_until_explicit_close(daemon):
    instance = instance_for(daemon)
    instance.recovery_timeout = 0.25
    messages = [{"role": "user", "content": "keep uncertain state"}]

    def retry_delete(resource_id: str):
        raise SeataRetryableCallbackError("provider temporarily unavailable")

    @instance.tool(level=SideEffectLevel.L2_SAGA_API, compensate_fn=retry_delete)
    def create() -> dict:
        return {"id": "still-present"}

    try:
        with pytest.raises(SeataRecoveryPendingError):
            with instance.sync_transaction(context_messages=messages):
                assert create() == {"id": "still-present"}
                messages.append({"role": "assistant", "content": "created still-present"})
                raise ValueError("request rollback")
        assert instance._sync_runner.thread.is_alive() and not instance._closed
        assert len(messages) == 2 and messages[-1]["role"] == "assistant"
    finally:
        instance.close_sync(force=True)
    assert instance._sync_runner is None and instance._closed


async def test_default_journal_is_initialized_in_fallback_only_on_start(
    daemon, tmp_path, monkeypatch
):
    fallback = tmp_path / "fallback"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "missing-home"))
    monkeypatch.setattr(supervisor, "_fallback_state_directory", lambda: fallback)
    instance = SeataAgentClient(socket_path=daemon.socket_path, auto_start=False)
    assert instance.journal_path is None and not fallback.exists()
    try:
        async with instance.transaction():
            assert instance.journal_path.is_relative_to(fallback)
            assert instance.journal_path.is_file()
    finally:
        await instance.close()


def test_lazy_import_and_registration_create_no_state_or_connections(tmp_path):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    program = r"""import json, os, socket, sqlite3, subprocess
import grpc
from pathlib import Path

def fail(*args, **kwargs):
    raise AssertionError("eager I/O")
subprocess.Popen = fail
socket.socket.connect = fail
sqlite3.connect = fail
grpc.aio.insecure_channel = fail
from seata_agent import agent_tx, SideEffectLevel
@agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
def read(value: str) -> dict:
    return {"value": value}
assert agent_tx._channel is None and agent_tx._outbox is None
assert not (Path.home() / ".seata-agent").exists()
assert agent_tx.socket_path == "/tmp/seata-agent-" + str(os.getuid()) + ".sock"
print(json.dumps({"lazy": True}))
"""
    result = subprocess.run(
        [sys.executable, "-c", program],
        env=dict(os.environ, HOME=str(home)),
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == "" and json.loads(result.stdout) == {"lazy": True}
    assert not (home / ".seata-agent").exists()


def test_unavailable_home_uses_private_fallback_without_hiding_unsafe_state(tmp_path, monkeypatch):
    missing = tmp_path / "missing-home"
    fallback = tmp_path / "fallback"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: missing))
    monkeypatch.setattr(supervisor, "_fallback_state_directory", lambda: fallback)
    assert supervisor.runtime_state_directory() == fallback
    for path in [fallback, *(fallback / name for name in ("data", "shadow", "logs", "run"))]:
        assert path.stat().st_mode & 0o777 == 0o700
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    (home / ".seata-agent").symlink_to(fallback, target_is_directory=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    with pytest.raises(FileExistsError, match="non-owned"):
        supervisor.runtime_state_directory()


def test_real_supervisor_does_not_emit_parent_grpc_fork_noise(daemon_binary, tmp_path):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="sa-lazy-noise-") as directory:
        program = r"""import grpc, sys
from seata_agent.daemon_supervisor import ensure_daemon_running, _cleanup_owned_processes
channel = grpc.insecure_channel("127.0.0.1:1")
ready = grpc.channel_ready_future(channel)
try:
    process = ensure_daemon_running(sys.argv[1], sys.argv[2])
    assert process.poll() is None
finally:
    channel.close()
    _cleanup_owned_processes()
print("silent")
"""
        result = subprocess.run(
            [sys.executable, "-c", program, str(Path(directory) / "s"), str(daemon_binary)],
            env=dict(os.environ, HOME=str(home)),
            capture_output=True,
            text=True,
            timeout=15,
        )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == "silent\n" and result.stderr == ""
