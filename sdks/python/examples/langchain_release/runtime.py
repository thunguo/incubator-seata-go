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

"""Bound one example worker's lazily started global SDK daemon to a fresh HOME.

This module never imports or configures the SDK and never launches a daemon.
The worker sets HOME before importing the global ``agent_tx``. Only that global
client starts the normal UID daemon when its first transaction is entered.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import signal
import socket
import stat
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def _owned_directory(path: Path) -> None:
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise RuntimeError(f"Case state must be an owned physical directory with mode 0700: {path}")


class CaseRuntime:
    """Serialize the UID socket and stop only this freshly isolated case's daemon.

    The transaction owner must close ``agent_tx`` before exiting this context.
    Business data and daemon logs remain under ``root`` for independent readback.
    An unrelated daemon is never stopped, and stale socket paths are left for the
    SDK's normal startup validation rather than unlinked by this example.
    """

    def __init__(self, root: Path):
        requested = Path(root).expanduser().absolute()
        self.root = requested.parent.resolve() / requested.name
        self.home = self.root / "home"
        self.runtime_dir = self.home / ".seata-agent"
        self.metadata_path = self.runtime_dir / "run" / "daemon.json"
        self.metadata_snapshot_path = self.root / "daemon-metadata.json"
        self.state_path = self.runtime_dir / "data" / "seata_agent.db"
        self.socket_path = f"/tmp/seata-agent-{os.getuid()}.sock"
        self.closed = False
        self._entered = False
        self._lock_fd: int | None = None
        self._started_wall = 0.0
        self._started_clock = 0.0
        self._record: dict | None = None
        self._no_existing_daemon = False
        self._daemon_stopped = False
        self._readiness_ms: float | None = None
        self._metadata_sha256: str | None = None

    def __enter__(self) -> CaseRuntime:
        if self._entered or self.closed:
            raise RuntimeError("A CaseRuntime instance can only be entered once")
        if Path.home().resolve() != self.home:
            raise RuntimeError("Set HOME to the case's root/home before importing the SDK")
        try:
            self.root.mkdir(parents=True, mode=0o700)
        except FileExistsError:
            info = self.root.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                raise RuntimeError(f"Case root must be an owned physical directory: {self.root}") from None
            if any(self.root.iterdir()):
                raise RuntimeError(f"Case root must be new or empty: {self.root}") from None
            self.root.chmod(0o700)
        _owned_directory(self.root)
        self.home.mkdir(mode=0o700)
        _owned_directory(self.home)
        self._started_wall = time.time()
        self._started_clock = time.monotonic()
        try:
            self._acquire_lock()
            if self._socket_peer() is not None:
                raise RuntimeError("An existing UID daemon owns the default socket; it was left running")
            self._no_existing_daemon = True
            self._entered = True
            return self
        except BaseException:
            self._release_lock()
            self.closed = True
            raise

    def _acquire_lock(self) -> None:
        path = Path("/tmp") / f"seata-agent-zero-dx-test-{os.getuid()}.lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise RuntimeError("The cooperative case lock must be an owned regular file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            current = path.lstat()
            if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                raise RuntimeError("The cooperative case lock was replaced while acquiring it")
            self._lock_fd = fd
        except BaseException:
            os.close(fd)
            raise

    def _release_lock(self) -> None:
        if self._lock_fd is not None:
            fd, self._lock_fd = self._lock_fd, None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _socket_peer(self) -> int | None:
        """Read kernel peer identity from the real UID socket; never remove it."""
        try:
            info = os.lstat(self.socket_path)
        except FileNotFoundError:
            return None
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            raise RuntimeError("The default UID socket path is not an owned physical socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(0.5)
            try:
                connection.connect(self.socket_path)
            except OSError as error:
                if error.errno in (errno.ENOENT, errno.ECONNREFUSED):
                    return None
                raise
            if sys.platform == "darwin":
                # Darwin sys/un.h: SOL_LOCAL=0, LOCAL_PEERPID=2.
                return connection.getsockopt(0, 2)
            if sys.platform.startswith("linux"):
                credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                pid, uid, _ = struct.unpack("3i", credentials)
                if uid != os.getuid():
                    raise RuntimeError("The daemon socket peer belongs to another UID")
                return pid
            raise RuntimeError("This case requires Linux or macOS kernel socket peer identity")

    def _read_metadata(self) -> dict:
        for path in (self.root, self.home, self.runtime_dir, self.runtime_dir / "run"):
            _owned_directory(path)
        fd = os.open(self.metadata_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > 65536
            ):
                raise RuntimeError("Daemon metadata must be an owned regular 0600 file")
            record = json.loads(os.read(fd, 65537))
            current = self.metadata_path.lstat()
            if (info.st_dev, info.st_ino) != (current.st_dev, current.st_ino):
                raise RuntimeError("Daemon metadata changed while being read")
        finally:
            os.close(fd)
        if not isinstance(record, dict):
            raise RuntimeError("Daemon runtime metadata must be a JSON object")
        pid = record.get("pid")
        if type(pid) is not int or pid <= 1 or pid == os.getpid():
            raise RuntimeError("Daemon metadata contains an unsafe process identity")
        if record.get("uds_socket") != self.socket_path:
            raise RuntimeError("Daemon metadata does not name the default UID socket")
        try:
            started = datetime.fromisoformat(record["started_at"].replace("Z", "+00:00"))
            timestamp = started.astimezone(timezone.utc).timestamp()
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise RuntimeError("Daemon metadata has no valid start time") from error
        if started.tzinfo is None or not self._started_wall - 1 <= timestamp <= time.time() + 1:
            raise RuntimeError("Daemon metadata predates this isolated case")
        return record

    def record_started_daemon(self) -> dict:
        """Capture readiness after the global client's first transaction enters."""
        if not self._entered or self.closed:
            raise RuntimeError("Daemon readiness can only be recorded inside the case runtime")
        record = self._read_metadata()
        if self._record is not None and record != self._record:
            raise RuntimeError("This case's daemon metadata was replaced")
        if self._socket_peer() != record["pid"]:
            raise RuntimeError("Daemon metadata PID does not match the actual socket peer")
        os.kill(record["pid"], 0)
        self._record = record
        if self._metadata_sha256 is None:
            payload = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
            fd = os.open(
                self.metadata_snapshot_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )
            with os.fdopen(fd, "wb") as snapshot:
                snapshot.write(payload)
                snapshot.flush()
                os.fsync(snapshot.fileno())
            self._metadata_sha256 = hashlib.sha256(payload).hexdigest()
        if self._readiness_ms is None:
            self._readiness_ms = (time.monotonic() - self._started_clock) * 1000
        return dict(record)

    def _stop_owned_daemon(self) -> None:
        if self._record is None:
            # A first-transaction failure may occur after native startup but
            # before the owner gets to call record_started_daemon. Only metadata
            # from the fresh private HOME and a matching kernel peer can qualify.
            try:
                self.metadata_path.lstat()
            except FileNotFoundError:
                self._daemon_stopped = True
                return
            self.record_started_daemon()
        assert self._record is not None
        pid = self._record["pid"]
        try:
            current = self._read_metadata()
        except FileNotFoundError:
            if self._socket_peer() == pid:
                raise RuntimeError("Owned daemon lost metadata while its socket remains live; no signal sent")
            self._daemon_stopped = True
            return
        if current != self._record or self._socket_peer() != pid:
            raise RuntimeError("Daemon ownership changed before cleanup; no signal sent")
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                current = self._read_metadata()
            except FileNotFoundError:
                if self._socket_peer() != pid:
                    self._daemon_stopped = True
                    return
            else:
                if current != self._record:
                    raise RuntimeError("Daemon metadata changed during shutdown; no further signal sent")
            time.sleep(0.02)
        raise RuntimeError("Owned daemon did not remove its runtime metadata after graceful shutdown")

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        try:
            self._stop_owned_daemon()
        finally:
            self.closed = True
            self._release_lock()

    def evidence(self) -> dict:
        """Serializable startup and ownership evidence, including final cleanup."""
        return {
            "home_isolated": self._entered and Path.home().resolve() == self.home,
            "no_existing_daemon": self._no_existing_daemon,
            "auto_started": self._record is not None,
            "pid": self._record["pid"] if self._record else None,
            "socket_path": self.socket_path,
            "metadata": dict(self._record) if self._record else None,
            "metadata_path": str(self.metadata_path),
            "metadata_snapshot_path": str(self.metadata_snapshot_path),
            "metadata_sha256": self._metadata_sha256,
            "state_path": str(self.state_path),
            "readiness_ms": self._readiness_ms,
            "daemon_stopped": self._daemon_stopped,
            "closed": self.closed,
        }
