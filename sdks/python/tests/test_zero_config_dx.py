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

"""Real zero-argument SDK/embedded-daemon gate; no transport/provider doubles."""

from __future__ import annotations

import fcntl
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest


def run_worker(case, home, work):
    work.mkdir()
    environment = {key: value for key, value in os.environ.items() if not key.startswith("SEATA_")}
    environment["HOME"] = str(home)
    result = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("zero_config_worker.py")), case, str(work)],
        env=environment,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == "", result.stderr
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def zero_config_home(tmp_path_factory):
    home = tmp_path_factory.mktemp("zero-config-home")
    home.chmod(0o700)
    # The public API deliberately shares a UID socket. Serialize this gate, and
    # never stop an unrelated daemon merely to manufacture a clean environment.
    lock_path = Path("/tmp") / f"seata-agent-zero-dx-test-{os.getuid()}.lock"
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = Path("/tmp") / f"seata-agent-{os.getuid()}.sock"
        if path.exists():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                try:
                    connection.connect(str(path))
                except (ConnectionRefusedError, FileNotFoundError):
                    pass
                else:
                    pytest.fail(
                        "An existing UID daemon owns the zero-config test socket; it was left running."
                    )
        try:
            yield home
        finally:
            metadata = home / ".seata-agent/run/daemon.json"
            if metadata.exists():
                record = json.loads(metadata.read_text())
                pid = record["pid"]
                assert record["uds_socket"] == str(path)
                os.kill(pid, signal.SIGTERM)
                deadline = time.monotonic() + 5
                while metadata.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                if metadata.exists():
                    os.kill(pid, signal.SIGKILL)
                    pytest.fail("Owned zero-config daemon failed graceful shutdown")


def test_import_and_tool_registration_are_io_free(tmp_path):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    assert run_worker("import", home, tmp_path / "work")["import_and_decorator_no_io"]


def test_zero_argument_full_rollback_and_inferred_compensation(zero_config_home, tmp_path):
    result = run_worker("rollback", zero_config_home, tmp_path / "work")
    assert result["levels"] == ["L1", "L2_SAGA", "L2_COW", "L3"] and result["rewind"]
    assert result["compensations"] == 1
    metadata = zero_config_home / ".seata-agent/run/daemon.json"
    assert metadata.stat().st_mode & 0o777 == 0o600
    assert (zero_config_home / ".seata-agent/master.key").stat().st_mode & 0o777 == 0o600


def test_strong_types_and_three_step_symbolic_commit(zero_config_home, tmp_path):
    result = run_worker("symbolic", zero_config_home, tmp_path / "work")
    assert result["typed_receipts"] == ["dataclass", "Pydantic", "TypedDict"]
    assert result["physical_calls"] == 3 and result["late_binding"]


def test_zero_argument_autoreplan_rewinds_real_environment_and_history(zero_config_home, tmp_path):
    result = run_worker("autoreplan", zero_config_home, tmp_path / "work")
    assert result["attempts"] == 2 and result["actual_compensation"]


def test_loop_breaker_stops_repeated_physical_execution(zero_config_home, tmp_path):
    result = run_worker("loop_breaker", zero_config_home, tmp_path / "work")
    assert result["attempts"] == 3 and result["physical_executions"] == 1 and result["aborted"]


def test_sync_context_and_repeated_async_loops(zero_config_home, tmp_path):
    result = run_worker("sync", zero_config_home, tmp_path / "work")
    assert result == {"sync_transactions": 3, "async_event_loops": 2}
