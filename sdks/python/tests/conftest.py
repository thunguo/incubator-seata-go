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

"""Real local daemon fixtures; no cloud credentials or model calls are required."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import grpc
import pytest
import pytest_asyncio


@pytest.fixture(scope="session")
def daemon_binary() -> Path:
    repository = Path(__file__).resolve().parents[3]
    binary = repository / "bin" / "seata-agent-daemon"
    binary.parent.mkdir(exist_ok=True)
    environment = os.environ.copy()
    environment["GOPROXY"] = "https://goproxy.cn,https://goproxy.io,direct"
    result = subprocess.run(
        ["go", "build", "-o", str(binary), "./cmd/seata-agent-daemon"],
        cwd=repository,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return binary


def wait_for_daemon(process: subprocess.Popen, socket_path: str, log_path: Path) -> None:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail(f"Daemon exited with {process.returncode}: {log_path.read_text()}")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(0.1)
            try:
                connection.connect(socket_path)
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.025)
                continue
        with grpc.insecure_channel(f"unix://{socket_path}") as channel:
            grpc.channel_ready_future(channel).result(timeout=3)
        return
    pytest.fail(f"Daemon readiness timed out: {log_path.read_text()}")


@dataclass
class DaemonFixture:
    socket_path: str
    config_path: Path
    sqlite_path: Path
    store_path: Path
    dir: Path
    process: subprocess.Popen
    binary: Path


@pytest.fixture
def daemon(daemon_binary: Path, tmp_path: Path):
    directory = tmp_path.resolve()
    sqlite_path = directory / "business.sqlite"
    with sqlite3.connect(sqlite_path) as database:
        database.execute("CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER NOT NULL)")
        database.execute("INSERT INTO accounts VALUES(1,1000)")
    with tempfile.TemporaryDirectory(prefix="sa-py-") as socket_directory:
        socket_path = str(Path(socket_directory) / "s")
        store_path = directory / "state.db"
        config_path = directory / "daemon.json"
        config_path.write_text(
            json.dumps(
                {
                    "store_path": str(store_path),
                    "master_key_path": str(directory / "master.key"),
                    "shadow_dir": str(directory / "shadow"),
                    "socket_path": socket_path,
                    "http_address": "",
                    "tc": {
                        "mode": "standalone",
                        "address": "127.0.0.1:0",
                        "recovery_interval": "20ms",
                        "max_retries": 3,
                    },
                    "callback_timeout": "2s",
                    "transaction_timeout": "30s",
                    "sql_data_sources": {
                        "business": {"driver": "sqlite3", "dsn": str(sqlite_path)}
                    },
                }
            )
        )
        config_path.chmod(0o600)
        log_path = directory / "daemon.log"
        with log_path.open("wb") as log:
            process = subprocess.Popen(
                [str(daemon_binary), "--config", str(config_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=log,
            )
            try:
                wait_for_daemon(process, socket_path, log_path)
                yield DaemonFixture(
                    socket_path,
                    config_path,
                    sqlite_path,
                    store_path,
                    directory,
                    process,
                    daemon_binary,
                )
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)


@pytest_asyncio.fixture
async def client(daemon: DaemonFixture):
    from seata_agent import SeataAgentClient

    instance = SeataAgentClient(
        socket_path=daemon.socket_path,
        auto_start=False,
        journal_path=daemon.dir / "client-journal.sqlite",
    )
    await instance.start()
    try:
        yield instance
    finally:
        await instance.close(force=True)
