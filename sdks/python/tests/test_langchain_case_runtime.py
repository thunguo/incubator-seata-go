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

"""Actual global-client startup and safe example-only daemon ownership."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from examples.langchain_release.runtime import CaseRuntime

WORKER = r'''
import asyncio, fcntl, json, os, socket, sys
from pathlib import Path
from examples.langchain_release.runtime import CaseRuntime

root, mode = Path(sys.argv[1]), sys.argv[2]
runtime = CaseRuntime(root)
if mode == "foreign":
    lock_path = Path("/tmp") / f"seata-agent-zero-dx-test-{os.getuid()}.lock"
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = Path(runtime.socket_path)
        if path.exists():
            raise RuntimeError("Foreign-socket test refuses to replace an existing UID path")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(4)
        fcntl.flock(lock, fcntl.LOCK_UN)
        try:
            try:
                with runtime:
                    raise AssertionError("A foreign live socket must prevent case entry")
            except RuntimeError as error:
                assert "existing UID daemon" in str(error), str(error)
            assert path.is_socket()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as observer:
                observer.connect(str(path))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert runtime.closed
            assert not runtime.runtime_dir.exists()
        finally:
            server.close()
            # This test created this listener; runtime itself never unlinks it.
            path.unlink()
    print(json.dumps({"foreign_listener_preserved": True, "lock_released": True}))
    raise SystemExit

from seata_agent import agent_tx, SideEffectLevel, SeataTransactionRolledBackError

@agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
def read_status() -> dict:
    return {"ready": True}

async def exercise():
    try:
        async with agent_tx.transaction(context_messages=[]):
            if mode != "adopt":
                if mode == "permissions":
                    runtime.metadata_path.chmod(0o644)
                    try:
                        runtime.record_started_daemon()
                    except RuntimeError as error:
                        assert "0600" in str(error)
                    else:
                        raise AssertionError("Unsafe metadata permissions were accepted")
                    finally:
                        runtime.metadata_path.chmod(0o600)
                record = runtime.record_started_daemon()
                assert record["pid"] != os.getpid()
                assert runtime.record_started_daemon() == record
            assert await read_status() == {"ready": True}
            if mode == "adopt":
                raise ValueError("Failure before readiness was recorded")
    except SeataTransactionRolledBackError:
        assert mode == "adopt"
    finally:
        await agent_tx.close(force=True)

with runtime:
    assert not runtime.runtime_dir.exists(), "Import/decoration/runtime entry must not start the SDK"
    assert runtime.home.stat().st_mode & 0o777 == 0o700
    if mode != "lazy":
        asyncio.run(exercise())
result = runtime.evidence()
assert runtime.closed and result["daemon_stopped"]
assert not runtime.metadata_path.exists()
if mode != "lazy":
    assert not Path(runtime.socket_path).exists()
    assert runtime.state_path.is_file()
    assert runtime.metadata_snapshot_path.is_file()
print(json.dumps(result))
'''


def run_worker(root: Path, mode: str) -> dict:
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("SEATA_")
    }
    environment["HOME"] = str(root / "home")
    completed = subprocess.run(
        [sys.executable, "-c", WORKER, str(root), mode],
        cwd=Path(__file__).resolve().parents[1],
        env=environment,
        capture_output=True,
        text=True,
        timeout=35,
        close_fds=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stderr == "", completed.stderr
    return json.loads(completed.stdout)


def test_case_runtime_entry_and_decorators_do_not_start_daemon(tmp_path):
    root = tmp_path / "lazy"
    evidence = run_worker(root, "lazy")
    assert evidence["home_isolated"] and evidence["no_existing_daemon"]
    assert not evidence["auto_started"] and evidence["pid"] is None
    assert list((root / "home").iterdir()) == []
    assert stat.S_IMODE(root.stat().st_mode) == 0o700


@pytest.mark.parametrize("mode", ["normal", "adopt", "permissions"])
def test_actual_global_client_owned_daemon_is_stopped_and_evidence_retained(tmp_path, mode):
    root = tmp_path / mode
    evidence = run_worker(root, mode)
    assert evidence["home_isolated"] and evidence["no_existing_daemon"]
    assert evidence["auto_started"] and evidence["daemon_stopped"]
    assert evidence["socket_path"] == f"/tmp/seata-agent-{os.getuid()}.sock"
    snapshot = Path(evidence["metadata_snapshot_path"])
    assert json.loads(snapshot.read_text()) == evidence["metadata"]
    assert hashlib.sha256(snapshot.read_bytes()).hexdigest() == evidence["metadata_sha256"]
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    assert (root / "home/.seata-agent/master.key").is_file()
    assert (root / "home/.seata-agent/data/business.sqlite").is_file()
    assert not (root / "home/.seata-agent/run/daemon.json").exists()


def test_live_foreign_uid_socket_is_preserved_and_lock_is_released(tmp_path):
    assert run_worker(tmp_path / "foreign", "foreign") == {
        "foreign_listener_preserved": True,
        "lock_released": True,
    }


def test_case_runtime_rejects_wrong_home_without_creating_state(tmp_path, monkeypatch):
    root = tmp_path / "case"
    monkeypatch.setenv("HOME", str(tmp_path / "other-home"))
    with pytest.raises(RuntimeError, match="Set HOME"):
        with CaseRuntime(root):
            pass
    assert not root.exists()


def test_case_runtime_rejects_existing_artifacts_and_symlink_root(tmp_path, monkeypatch):
    root = tmp_path / "nonempty"
    root.mkdir()
    (root / "keep.txt").write_text("retained")
    monkeypatch.setenv("HOME", str(root / "home"))
    with pytest.raises(RuntimeError, match="new or empty"):
        with CaseRuntime(root):
            pass
    assert (root / "keep.txt").read_text() == "retained"
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "linked"
    link.symlink_to(target, target_is_directory=True)
    monkeypatch.setenv("HOME", str(link / "home"))
    with pytest.raises(RuntimeError):
        with CaseRuntime(link):
            pass
    assert list(target.iterdir()) == []


@pytest.mark.asyncio
async def test_public_case_cancellation_drains_worker_and_cleans_actual_native_daemon(tmp_path):
    from examples.langchain_release.run import ModelSettings, run_case

    requested = threading.Event()
    release = threading.Event()
    requests = []

    class DelayedCompletions(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append({"path": self.path, "body": payload})
            requested.set()
            # This is an actual transport interruption: accept the real model
            # request but send no headers or completion payload before cancellation.
            release.wait(120)

    server = ThreadingHTTPServer(("127.0.0.1", 0), DelayedCompletions)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    root = tmp_path / "cancelled"
    original_home = os.environ.get("HOME")
    physical_home = Path.home()
    task = asyncio.create_task(
        run_case(
            "commit", root,
            ModelSettings(
                api_key="local-cancellation-transport",
                base_url=f"http://127.0.0.1:{server.server_port}/v1",
                model="delayed-transport",
                timeout=90,
            ),
        )
    )
    try:
        metadata_path = root / "home/.seata-agent/run/daemon.json"
        deadline = asyncio.get_running_loop().time() + 25
        while not (requested.is_set() and metadata_path.is_file()):
            if task.done():
                await task
                pytest.fail("Case finished before the delayed real model request")
            assert asyncio.get_running_loop().time() < deadline, "Native readiness/model request timed out"
            await asyncio.sleep(0.02)
        native_metadata = json.loads(metadata_path.read_text())
        assert requests[0]["path"] == "/v1/chat/completions"
        assert requests[0]["body"]["model"] == "delayed-transport"
        assert requests[0]["body"]["messages"]
        task.cancel()
        await asyncio.sleep(0.05)
        task.cancel()  # A second cancellation must not interrupt worker cleanup.
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(asyncio.shield(task), 110)
        assert task.cancelled() and task.cancelling() >= 2
        report = json.loads((root / "report.json").read_text())
        assert report["outcome"] != "PASSED"
        assert report["runtime"]["pid"] == native_metadata["pid"]
        assert report["runtime"]["daemon_stopped"] and report["runtime"]["closed"]
        assert not metadata_path.exists()
        assert not Path(native_metadata["uds_socket"]).exists()
        with pytest.raises(ProcessLookupError):
            os.kill(native_metadata["pid"], 0)
        with sqlite3.connect(f"file:{report['artifacts']['business_db']}?mode=ro", uri=True) as db:
            assert db.execute("SELECT balance FROM accounts WHERE id=1").fetchone() == (1000,)
        with sqlite3.connect(f"file:{report['artifacts']['provider_db']}?mode=ro", uri=True) as db:
            assert db.execute("SELECT COUNT(*) FROM previews").fetchone() == (0,)
            assert db.execute("SELECT COUNT(*) FROM notifications").fetchone() == (0,)
        cleanup = json.loads((root / "parent-cleanup.json").read_text())
        assert cleanup["interruption_type"] == "CancelledError"
        assert cleanup["cleanup_grace_seconds"] == 90
        assert cleanup["worker_exited"] and cleanup["output_drained"]
        assert not cleanup["worker_hard_killed"]
        assert cleanup["daemon_shutdown_confirmed"]
        assert (root / "worker.log").is_file()
        assert os.environ.get("HOME") == original_home and Path.home() == physical_home
    finally:
        release.set()
        if not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(asyncio.shield(task), 110)
        await asyncio.to_thread(server.shutdown)
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()
