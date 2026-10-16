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

"""Measure fresh-state daemon readiness and public zero-configuration SDK startup.

The Python interpreter/import time and host filesystem cache eviction are outside
these clocks. Each sample uses new durable state; no unrelated daemon is stopped.
"""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import hashlib
import importlib.util
import json
import math
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def distribution(values):
    ordered = sorted(values)
    if not ordered:
        raise ValueError("startup samples must not be empty")
    return {
        "count": len(values),
        "min": ordered[0],
        "max": ordered[-1],
        "p50": ordered[math.ceil(0.5 * len(values)) - 1],
        "p99": ordered[math.ceil(0.99 * len(values)) - 1],
        "samples": list(values),
    }


def _metadata(home):
    return home / ".seata-agent/run/daemon.json"


def _stop_owned(home, expected_pid=None):
    metadata = _metadata(home)
    if not metadata.exists():
        return
    record = json.loads(metadata.read_text())
    if expected_pid is not None and record["pid"] != expected_pid:
        raise RuntimeError("startup probe daemon ownership changed")
    if record["uds_socket"] != f"/tmp/seata-agent-{os.getuid()}.sock":
        raise RuntimeError("startup probe socket ownership changed")
    pid = record["pid"]
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 5
    while metadata.exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    if metadata.exists():
        os.kill(pid, signal.SIGKILL)
        raise RuntimeError("owned startup probe daemon did not shut down gracefully")


def _native_worker(binary, home):
    import grpc
    from seata_agent.pb import agent_tx_pb2 as pb
    from seata_agent.pb import agent_tx_pb2_grpc as rpc

    process = None
    try:
        started = time.perf_counter_ns()
        process = subprocess.Popen(
            [binary, "--silent-daemon"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=False,
        )
        deadline = time.monotonic() + 10
        while not _metadata(home).exists():
            if process.poll() is not None:
                raise RuntimeError(f"startup daemon exited {process.returncode}")
            if time.monotonic() >= deadline:
                raise TimeoutError("startup daemon metadata was not published")
            time.sleep(0.001)
        record = json.loads(_metadata(home).read_text())
        if record["pid"] != process.pid:
            raise RuntimeError("startup probe unexpectedly reused a daemon")
        with grpc.insecure_channel("unix://" + record["uds_socket"]) as channel:
            rpc.AgentTransactionServiceStub(channel).ListTransactions(
                pb.ListTransactionsRequest(), timeout=5
            )
        return {"native_daemon_ready_ms": (time.perf_counter_ns() - started) / 1e6}
    finally:
        if process is not None:
            _stop_owned(home, process.pid)
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)


async def _sdk_worker(home):
    from seata_agent import agent_tx

    try:
        started = time.perf_counter_ns()
        async with agent_tx.transaction(context_messages=[]):
            pass
        first = (time.perf_counter_ns() - started) / 1e6
        warm = []
        for _ in range(10):
            started = time.perf_counter_ns()
            async with agent_tx.transaction(context_messages=[]):
                pass
            warm.append((time.perf_counter_ns() - started) / 1e6)
        return {
            "zero_config_first_transaction_ms": first,
            "warm_sdk_transaction_ms": warm,
        }
    finally:
        await agent_tx.close(force=True)
        _stop_owned(home)


def run_startup_probe(samples=5, daemon_bin=None):
    if type(samples) is not int or not 1 <= samples <= 100:
        raise ValueError("startup samples must be an integer from 1 to 100")
    binary = (
        Path(daemon_bin)
        if daemon_bin
        else Path(__file__).resolve().parents[1] / "bin/seata-agent-daemon"
    )
    binary = binary.resolve(strict=True)
    values = {
        name: []
        for name in (
            "native_daemon_ready_ms",
            "zero_config_first_transaction_ms",
            "warm_sdk_transaction_ms",
        )
    }
    lock_path = Path("/tmp") / f"seata-agent-zero-dx-test-{os.getuid()}.lock"
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
        ):
            raise RuntimeError("startup probe requires an owned regular gate lock")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        socket_path = f"/tmp/seata-agent-{os.getuid()}.sock"
        if os.path.lexists(socket_path):
            info = os.lstat(socket_path)
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                raise RuntimeError("an unsafe path occupies the startup probe socket")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                try:
                    connection.connect(socket_path)
                except (ConnectionRefusedError, FileNotFoundError):
                    pass
                else:
                    raise RuntimeError(
                        "an existing UID daemon is running; startup probe left it untouched"
                    )
        with tempfile.TemporaryDirectory(prefix="seata-startup-probe-") as temporary:
            for index in range(samples):
                for kind in ("native", "sdk"):
                    home = Path(temporary) / f"{kind}-{index}"
                    home.mkdir(mode=0o700)
                    environment = {
                        key: value
                        for key, value in os.environ.items()
                        if not key.startswith("SEATA_")
                    }
                    environment["HOME"] = str(home)
                    try:
                        result = subprocess.run(
                            [
                                sys.executable,
                                str(Path(__file__).resolve()),
                                "--worker",
                                kind,
                                "--daemon-bin",
                                str(binary),
                            ],
                            env=environment,
                            capture_output=True,
                            text=True,
                            timeout=30,
                            check=False,
                            close_fds=False,
                        )
                        if result.returncode or result.stderr:
                            raise RuntimeError(
                                f"{kind} startup sample failed: {result.stdout} {result.stderr}"
                            )
                        measured = json.loads(result.stdout)
                        for name, value in measured.items():
                            values[name].extend(
                                value if isinstance(value, list) else [value]
                            )
                    finally:
                        _stop_owned(home)
        sdk_spec = importlib.util.find_spec("seata_agent")
        embedded = Path(sdk_spec.origin).parent / "bin" / "seata-agent-daemon"
        return {
            "metrics": {name: distribution(data) for name, data in values.items()},
            "binaries": {
                "native": {
                    "path": str(binary),
                    "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                },
                "embedded_sdk": {
                    "path": str(embedded),
                    "sha256": hashlib.sha256(embedded.read_bytes()).hexdigest(),
                },
            },
            "method": "fresh state; Python import excluded; OS page cache not evicted; native readiness ends at real UDS ListTransactions; SDK first includes automatic daemon bootstrap, journal, callback registration and durable Begin/Commit",
        }
    finally:
        os.close(lock_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--daemon-bin")
    parser.add_argument("--worker", choices=("native", "sdk"))
    args = parser.parse_args()
    if args.worker:
        home = Path.home()
        result = (
            _native_worker(args.daemon_bin, home)
            if args.worker == "native"
            else asyncio.run(_sdk_worker(home))
        )
    else:
        result = run_startup_probe(args.samples, args.daemon_bin)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
