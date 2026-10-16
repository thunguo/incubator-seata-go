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

import os
import tempfile
from pathlib import Path

import grpc
import pytest

from seata_agent import daemon_supervisor as supervisor
from seata_agent.pb import agent_tx_pb2 as pb
from seata_agent.pb import agent_tx_pb2_grpc as rpc


def _list_transactions(socket_path):
    with grpc.insecure_channel(f"unix://{socket_path}") as channel:
        grpc.channel_ready_future(channel).result(timeout=3)
        return rpc.AgentTransactionServiceStub(channel).ListTransactions(
            pb.ListTransactionsRequest(), timeout=3
        )


def test_real_auto_start_reuses_socket_and_preserves_durable_state(
    daemon_binary, tmp_path, monkeypatch
):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    with tempfile.TemporaryDirectory(prefix="sa-auto-") as directory:
        socket_path = str(Path(directory) / "s")
        try:
            process = supervisor.ensure_daemon_running(socket_path, daemon_binary)
            assert process is not None and process.poll() is None
            assert supervisor.ensure_daemon_running(socket_path, "/missing/unused/binary") is None
            assert process.args[process.args.index("--tc-address") + 1] == "127.0.0.1:0"
            assert process.args[process.args.index("--http-address") + 1] == ""
            state = supervisor._state_directory(socket_path)
            assert state.stat().st_mode & 0o777 == 0o700
            assert (state / "master.key").stat().st_mode & 0o777 == 0o600
            with grpc.insecure_channel(f"unix://{socket_path}") as channel:
                grpc.channel_ready_future(channel).result(timeout=3)
                xid = (
                    rpc.AgentTransactionServiceStub(channel)
                    .BeginTransaction(
                        pb.BeginTransactionRequest(session_id="supervisor", timeout_ms=60000),
                        timeout=3,
                    )
                    .xid
                )
            supervisor._cleanup_owned_processes()
            assert process.poll() is not None
            restarted = supervisor.ensure_daemon_running(socket_path, daemon_binary)
            assert restarted is not None and restarted.pid != process.pid
            assert supervisor._state_directory(socket_path) == state
            assert xid in {tx.xid for tx in _list_transactions(socket_path).transactions}
        finally:
            supervisor._cleanup_owned_processes()


def test_cleanup_never_stops_a_reused_external_daemon(daemon):
    assert supervisor.ensure_daemon_running(daemon.socket_path) is None
    supervisor._cleanup_owned_processes()
    assert daemon.process.poll() is None
    assert _list_transactions(daemon.socket_path).transactions == []


def test_regular_file_symlink_and_private_state_directory_are_protected(tmp_path, monkeypatch):
    socket_path = tmp_path / "socket"
    socket_path.write_text("preserve these bytes")
    with pytest.raises(FileExistsError):
        supervisor.ensure_daemon_running(socket_path, "/missing")
    symlink = tmp_path / "symlink"
    symlink.symlink_to(socket_path)
    with pytest.raises(FileExistsError):
        supervisor.ensure_daemon_running(symlink, "/missing")
    assert socket_path.read_text() == "preserve these bytes"
    home = tmp_path / "home"
    home.mkdir()
    (home / ".seata-agent").symlink_to(tmp_path, target_is_directory=True)
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(FileExistsError):
        supervisor._state_directory(str(tmp_path / "missing"))
    with pytest.raises(ValueError):
        supervisor.ensure_daemon_running("")


def test_binary_search_priority_and_invalid_explicit_path(tmp_path, monkeypatch):
    explicit = tmp_path / "explicit"
    environment = tmp_path / "environment"
    repository = tmp_path / "repository"
    packaged = tmp_path / "packaged"
    path_binary = tmp_path / "seata-agent-daemon"
    for binary in (explicit, environment, packaged, repository, path_binary):
        binary.write_text("#!/bin/sh\nexit 0\n")
        binary.chmod(0o700)
    monkeypatch.setenv("SEATA_AGENT_DAEMON_BIN", str(environment))
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(supervisor, "_repository_binary", lambda: repository)
    monkeypatch.setattr(supervisor, "_packaged_binary", lambda: packaged)
    assert supervisor._find_daemon(explicit) == str(explicit.resolve())
    assert supervisor._find_daemon(None) == str(environment.resolve())
    with pytest.raises(FileNotFoundError):
        supervisor._find_daemon(tmp_path / "nonexistent-explicit")
    monkeypatch.delenv("SEATA_AGENT_DAEMON_BIN")
    assert supervisor._find_daemon(None) == str(packaged.resolve())
    packaged.unlink()
    assert supervisor._find_daemon(None) == str(repository)
    repository.unlink()
    assert supervisor._find_daemon(None) == str(path_binary.resolve())


def test_failed_startup_leaves_no_owned_child(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    with tempfile.TemporaryDirectory(prefix="sa-fail-") as directory:
        with pytest.raises(RuntimeError, match="exited with status"):
            supervisor.ensure_daemon_running(str(Path(directory) / "s"), "/usr/bin/false")
    assert not supervisor._owned_processes


def test_state_identity_resolves_parent_aliases(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    assert supervisor._state_directory(os.fspath(real / "s")) == supervisor._state_directory(
        os.fspath(alias / "s")
    )
