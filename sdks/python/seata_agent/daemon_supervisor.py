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

"""Lazily reuse the shared UID daemon or supervise an explicit private socket."""

from __future__ import annotations

import atexit
import errno
import fcntl
import hashlib
import os
import shutil
import socket
import stat
import subprocess
import threading
import time
from pathlib import Path

_STARTUP_TIMEOUT = 5.0
_owned_processes: set[subprocess.Popen] = set()
_shared_processes: set[subprocess.Popen] = set()
_process_lock = threading.RLock()


def default_socket_path() -> str:
    return f"/tmp/seata-agent-{os.getuid()}.sock"


def _socket_ready(path: str) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
        raise FileExistsError(f"Refusing non-owned socket path: {path}")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(0.1)
        try:
            connection.connect(path)
        except OSError as exc:
            if exc.errno in (errno.ECONNREFUSED, errno.ENOENT):
                return False
            raise
    return True


def _repository_binary() -> Path:
    return Path(__file__).resolve().parents[3] / "bin" / "seata-agent-daemon"


def _packaged_binary() -> Path:
    return Path(__file__).parent / "bin" / "seata-agent-daemon"


def _executable(value: str | os.PathLike[str]) -> str:
    expanded = os.path.expanduser(os.fspath(value))
    resolved = shutil.which(expanded)
    if resolved is None or not Path(resolved).is_file():
        raise FileNotFoundError(f"Seata-Agent daemon executable not found: {expanded}")
    return str(Path(resolved).resolve())


def _find_daemon(daemon_bin: str | os.PathLike[str] | None) -> str:
    if daemon_bin is not None:
        return _executable(daemon_bin)
    if configured := os.environ.get("SEATA_AGENT_DAEMON_BIN"):
        return _executable(configured)
    packaged = _packaged_binary()
    if packaged.is_file() and os.access(packaged, os.X_OK):
        return str(packaged.resolve())
    repository = _repository_binary()
    if repository.is_file() and os.access(repository, os.X_OK):
        return str(repository)
    return _executable("seata-agent-daemon")


def _private_directory(path: Path) -> None:
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise FileExistsError(f"Refusing non-owned daemon state directory: {path}") from None
    path.chmod(0o700)


def runtime_state_directory() -> Path:
    """Prepare the daemon's native zero-config base, only on first use.

    Permission/unavailable-home failures use the same per-UID /tmp fallback as
    Go. Unsafe existing owned-state paths fail closed rather than being hidden
    behind another directory.
    """

    def prepare(base):
        _private_directory(base)
        for name in ("data", "shadow", "logs", "run"):
            _private_directory(base / name)
        return base

    try:
        home = Path.home().resolve(strict=True)
        info = home.stat()
        if (
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid()
            and info.st_mode & 0o300 == 0o300
        ):
            try:
                return prepare(home / ".seata-agent")
            except PermissionError:
                pass
    except (FileNotFoundError, PermissionError, RuntimeError):
        pass
    return prepare(_fallback_state_directory())


def _fallback_state_directory() -> Path:
    return Path("/tmp").resolve() / f"seata-agent-{os.getuid()}"


def _state_directory(socket_path: str) -> Path:
    # Resolve platform parent aliases (/tmp on macOS), never the final socket.
    canonical = str(Path(socket_path).parent.resolve() / Path(socket_path).name)
    digest = hashlib.sha256(os.fsencode(canonical)).hexdigest()[:32]
    parent = Path.home().resolve()
    for name in (".seata-agent", "sdk", digest):
        parent = parent / name
        _private_directory(parent)
    return parent


def _stop_process(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def _cleanup_owned_processes() -> None:
    with _process_lock:
        for process in tuple(_owned_processes):
            _stop_process(process)
            _owned_processes.discard(process)


atexit.register(_cleanup_owned_processes)


def ensure_daemon_running(
    socket_path: str | os.PathLike[str], daemon_bin: str | os.PathLike[str] | None = None
) -> subprocess.Popen | None:
    """Reuse a live socket or start a daemon within five seconds.

    A returned ``Popen`` for an explicit private socket is stopped at exit.
    The default UID socket instead starts the package's shared silent daemon;
    that daemon survives its initiating SDK process and is never killed by this
    supervisor's atexit cleanup, because other clients can already be using it.
    ``None`` means an existing daemon was reused and must never be terminated by
    this supervisor. Durable state remains in a private socket-derived directory
    across daemon restarts. Local TC uses an ephemeral port and HTTP is disabled.
    """
    path = os.path.abspath(os.path.expanduser(os.fspath(socket_path)))
    if not os.fspath(socket_path):
        raise ValueError("A daemon socket path is required")
    deadline = time.monotonic() + _STARTUP_TIMEOUT
    with _process_lock:
        if _socket_ready(path):
            return None
        binary = _find_daemon(daemon_bin)
        Path(path).parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        shared = (
            Path(path).parent.resolve() / Path(path).name
            == Path(default_socket_path()).parent.resolve() / Path(default_socket_path()).name
        )
        if shared:
            state = runtime_state_directory() / "run"
        else:
            state = _state_directory(path)
        lock_fd = os.open(state / "startup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(lock_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise FileExistsError("Daemon startup lock must be an owned regular file")
            os.fchmod(lock_fd, 0o600)
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Timed out waiting for daemon startup lock") from None
                    time.sleep(0.025)
            if _socket_ready(path):
                return None
            log_path = state.parent / "logs" / "daemon.log" if shared else state / "daemon.log"
            log_fd = os.open(
                log_path,
                os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600,
            )
            try:
                log_info = os.fstat(log_fd)
                if (
                    not stat.S_ISREG(log_info.st_mode)
                    or log_info.st_uid != os.getuid()
                    or log_info.st_nlink != 1
                ):
                    raise FileExistsError("Daemon log must be an owned regular file")
                os.fchmod(log_fd, 0o600)
                arguments = (
                    [binary, "--silent-daemon"]
                    if shared
                    else [
                        binary,
                        "--socket-path",
                        path,
                        "--store-path",
                        str(state / "state.db"),
                        "--master-key-path",
                        str(state / "master.key"),
                        "--shadow-dir",
                        str(state / "shadow"),
                        "--tc-mode",
                        "standalone",
                        "--tc-address",
                        "127.0.0.1:0",
                        "--http-address",
                        "",
                        "--grpc-address",
                        "",
                    ]
                )
                process = subprocess.Popen(
                    arguments,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=log_fd,
                    # With absolute executable paths and no preexec/session
                    # hook, this permits posix_spawn on macOS. Forking a Python
                    # process after gRPC has started threads emits C-core fork
                    # warnings into the agent's stderr. Python-created handles
                    # remain non-inheritable (PEP 446).
                    close_fds=False,
                )
            finally:
                os.close(log_fd)
            try:
                while time.monotonic() < deadline:
                    if process.poll() is not None and (not shared or process.returncode != 0):
                        raise RuntimeError(
                            f"Seata-Agent daemon exited with status {process.returncode}; "
                            f"diagnostics: {log_path}"
                        )
                    if _socket_ready(path):
                        (_shared_processes if shared else _owned_processes).add(process)
                        return process
                    time.sleep(0.025)
                raise TimeoutError(f"Seata-Agent daemon did not open {path} within five seconds")
            except BaseException:
                _stop_process(process)
                raise
        finally:
            os.close(lock_fd)
