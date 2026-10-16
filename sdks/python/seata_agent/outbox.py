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

"""Durable, immutable callback receipts and forward reports for stream reconnects."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .pb import agent_tx_pb2 as pb


class OutboxError(ValueError):
    """An outbox command, receipt, or durable state is invalid."""


class OutboxConflict(OutboxError):
    """An immutable command identity was reused for a different payload."""


def _private_path(value: str | os.PathLike[str]) -> Path:
    path = Path(value).expanduser().absolute()
    parent = path.parent
    missing: list[Path] = []
    cursor = parent
    while not cursor.exists():
        if cursor.is_symlink():
            raise OutboxError("outbox parent cannot be a symbolic link")
        missing.append(cursor)
        cursor = cursor.parent
    if cursor.is_symlink():
        raise OutboxError("outbox parent cannot be a symbolic link")
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
        if directory.is_symlink() or not directory.is_dir():
            raise OutboxError("outbox parent must be a private directory")
    if parent.is_symlink() or not parent.is_dir() or stat.S_IMODE(parent.stat().st_mode) & 0o077:
        raise OutboxError("outbox requires a dedicated private parent directory (mode 0700)")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as error:
        raise OutboxError("cannot open private outbox file") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OutboxError("outbox must be a regular file")
        os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)
    return path


class CallbackOutbox:
    """Persist intent before executing a callback, and persist receipts before sending.

    An existing ``executing`` row is deliberately never claimed as new after a
    crash. Only the client process's live task registry can safely await a running
    execution. ACKs mark delivery, but retain the original immutable receipt.
    """

    def __init__(self, path: str | os.PathLike[str]):
        self.path = _private_path(path)
        self._lock = threading.RLock()
        self._closed = False
        self._connection = sqlite3.connect(
            self.path, timeout=30, isolation_level=None, check_same_thread=False
        )
        try:
            self._connection.execute("PRAGMA journal_mode=DELETE")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS callbacks (
                    command_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    xid TEXT NOT NULL,
                    branch_id INTEGER NOT NULL,
                    fingerprint BLOB NOT NULL,
                    command BLOB NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('executing', 'completed')),
                    response BLOB,
                    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK(acknowledged IN (0, 1))
                );
                CREATE TABLE IF NOT EXISTS forward_posts (
                    xid TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    fingerprint BLOB NOT NULL,
                    request BLOB NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK(acknowledged IN (0, 1)),
                    PRIMARY KEY(xid, idempotency_key)
                );
                CREATE TABLE IF NOT EXISTS received_callbacks (
                    command_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    fingerprint BLOB NOT NULL,
                    command BLOB NOT NULL
                );
                """
            )
        except BaseException:
            self._connection.close()
            self._closed = True
            raise

    def _open(self) -> None:
        if self._closed:
            raise OutboxError("callback outbox is closed")

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                yield self._connection
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise
            else:
                self._connection.execute("COMMIT")

    @staticmethod
    def _command(command: pb.SidecarCallbackCommand) -> tuple[bytes, bytes]:
        if not isinstance(command, pb.SidecarCallbackCommand):
            raise OutboxError("callback command must be a SidecarCallbackCommand")
        if (
            not command.command_id
            or not command.session_id
            or not command.xid
            or command.branch_id <= 0
            or not command.target_function_name
            or command.command_type
            not in (
                pb.SidecarCallbackCommand.COMMAND_TYPE_EXECUTE_BEFORE_PROBE,
                pb.SidecarCallbackCommand.COMMAND_TYPE_EXECUTE_COMPENSATION,
                pb.SidecarCallbackCommand.COMMAND_TYPE_EXECUTE_DEFERRED_CONFIRM,
            )
        ):
            raise OutboxError("callback command identity and execution type are required")
        encoded = command.SerializeToString(deterministic=True)
        return encoded, hashlib.sha256(encoded).digest()

    def receive(
        self, command: pb.SidecarCallbackCommand
    ) -> tuple[str, pb.WorkerCallbackResponse | None]:
        """Durably queue delivery without asserting that execution has started.

        Missing runtime bindings may be registered later or after SDK restart.
        Only ``claim`` moves a received command across the execution boundary.
        """
        encoded, fingerprint = self._command(command)
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT fingerprint, state, response FROM callbacks WHERE command_id = ?",
                (command.command_id,),
            ).fetchone()
            if row is not None:
                if bytes(row[0]) != fingerprint:
                    raise OutboxConflict("callback command ID was reused with a different payload")
                if row[1] == "completed":
                    if row[2] is None:
                        raise OutboxError("completed callback is missing its durable receipt")
                    return "completed", pb.WorkerCallbackResponse.FromString(bytes(row[2]))
                return "executing", None
            received = connection.execute(
                "SELECT fingerprint FROM received_callbacks WHERE command_id = ?",
                (command.command_id,),
            ).fetchone()
            if received is not None:
                if bytes(received[0]) != fingerprint:
                    raise OutboxConflict("received command ID was reused with a different payload")
                return "received", None
            connection.execute(
                """INSERT INTO received_callbacks
                   (command_id, session_id, fingerprint, command) VALUES (?, ?, ?, ?)""",
                (command.command_id, command.session_id, fingerprint, encoded),
            )
        return "received", None

    def pending_commands(self, session_id: str) -> list[pb.SidecarCallbackCommand]:
        """Return only commands whose execution intent has never been claimed."""
        if not session_id:
            raise OutboxError("callback session is required")
        with self._lock:
            self._open()
            rows = self._connection.execute(
                """SELECT received.command FROM received_callbacks AS received
                   WHERE received.session_id = ? AND NOT EXISTS
                     (SELECT 1 FROM callbacks WHERE callbacks.command_id = received.command_id)
                   ORDER BY received.rowid""",
                (session_id,),
            ).fetchall()
        return [pb.SidecarCallbackCommand.FromString(bytes(row[0])) for row in rows]

    def claim(
        self, command: pb.SidecarCallbackCommand
    ) -> tuple[str, pb.WorkerCallbackResponse | None]:
        encoded, fingerprint = self._command(command)
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT fingerprint, state, response FROM callbacks WHERE command_id = ?",
                (command.command_id,),
            ).fetchone()
            if row is not None:
                if bytes(row[0]) != fingerprint:
                    raise OutboxConflict("callback command ID was reused with a different payload")
                if row[1] == "completed":
                    if row[2] is None:
                        raise OutboxError("completed callback is missing its durable receipt")
                    return "completed", pb.WorkerCallbackResponse.FromString(bytes(row[2]))
                return "executing", None
            received = connection.execute(
                "SELECT fingerprint FROM received_callbacks WHERE command_id = ?",
                (command.command_id,),
            ).fetchone()
            if received is not None and bytes(received[0]) != fingerprint:
                raise OutboxConflict("received command ID was reused with a different payload")
            connection.execute(
                """INSERT INTO callbacks
                   (command_id, session_id, xid, branch_id, fingerprint, command, state)
                   VALUES (?, ?, ?, ?, ?, ?, 'executing')""",
                (
                    command.command_id,
                    command.session_id,
                    command.xid,
                    command.branch_id,
                    fingerprint,
                    encoded,
                ),
            )
            connection.execute(
                "DELETE FROM received_callbacks WHERE command_id = ?", (command.command_id,)
            )
        return "new", None

    def complete(
        self, command: pb.SidecarCallbackCommand, response: pb.WorkerCallbackResponse
    ) -> None:
        _, fingerprint = self._command(command)
        if not isinstance(response, pb.WorkerCallbackResponse) or (
            response.command_id != command.command_id
            or response.worker_session_id != command.session_id
            or response.xid != command.xid
            or response.branch_id != command.branch_id
        ):
            raise OutboxConflict("callback receipt does not match its command identity")
        encoded = response.SerializeToString(deterministic=True)
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT fingerprint, state, response FROM callbacks WHERE command_id = ?",
                (command.command_id,),
            ).fetchone()
            if row is None or bytes(row[0]) != fingerprint:
                raise OutboxConflict("callback was not claimed with this exact payload")
            if row[1] == "completed":
                if bytes(row[2]) != encoded:
                    raise OutboxConflict("callback receipt is immutable once completed")
                return
            connection.execute(
                "UPDATE callbacks SET state = 'completed', response = ? WHERE command_id = ?",
                (encoded, command.command_id),
            )

    def executing_commands(self, session_id: str) -> list[pb.SidecarCallbackCommand]:
        """Expose execution fences for provider/operator reconciliation after restart."""
        if not session_id:
            raise OutboxError("callback session is required")
        with self._lock:
            self._open()
            rows = self._connection.execute(
                "SELECT command FROM callbacks WHERE session_id = ? AND state = 'executing' ORDER BY rowid",
                (session_id,),
            ).fetchall()
        return [pb.SidecarCallbackCommand.FromString(bytes(row[0])) for row in rows]

    def pending_receipts(
        self, session_id: str, limit: int | None = None
    ) -> list[pb.WorkerCallbackResponse]:
        if not session_id:
            raise OutboxError("callback session is required")
        if limit is not None and (not isinstance(limit, int) or limit < 1):
            raise OutboxError("receipt batch limit must be positive")
        with self._lock:
            self._open()
            rows = self._connection.execute(
                """SELECT response FROM callbacks
                   WHERE session_id = ? AND state = 'completed' AND acknowledged = 0
                   ORDER BY rowid LIMIT ?""",
                (session_id, limit if limit is not None else -1),
            ).fetchall()
        return [pb.WorkerCallbackResponse.FromString(bytes(row[0])) for row in rows]

    def acknowledge(self, command: pb.SidecarCallbackCommand) -> None:
        if not isinstance(command, pb.SidecarCallbackCommand) or (
            command.command_type != pb.SidecarCallbackCommand.COMMAND_TYPE_UNSPECIFIED
            or command.target_function_name
            or command.args_json
            or command.timeout_ms
        ):
            raise OutboxConflict("callback ACK must be an empty UNSPECIFIED command")
        if not command.command_id:
            if command.xid or command.branch_id:
                raise OutboxConflict("registration-only ACK cannot identify a transaction branch")
            return
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT session_id, xid, branch_id, state FROM callbacks WHERE command_id = ?",
                (command.command_id,),
            ).fetchone()
            if row is None or row[:3] != (command.session_id, command.xid, command.branch_id):
                raise OutboxConflict("callback ACK does not match its durable command")
            if row[3] != "completed":
                raise OutboxConflict("an executing callback cannot be acknowledged")
            connection.execute(
                "UPDATE callbacks SET acknowledged = 1 WHERE command_id = ?", (command.command_id,)
            )

    def save_post(self, request: pb.ToolPostExecuteRequest) -> None:
        if not isinstance(request, pb.ToolPostExecuteRequest) or (
            not request.xid or not request.idempotency_key or request.branch_id <= 0
        ):
            raise OutboxError("forward report requires xid, key and positive branch ID")
        encoded = request.SerializeToString(deterministic=True)
        fingerprint = hashlib.sha256(encoded).digest()
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT fingerprint FROM forward_posts WHERE xid = ? AND idempotency_key = ?",
                (request.xid, request.idempotency_key),
            ).fetchone()
            if row is not None:
                if bytes(row[0]) != fingerprint:
                    raise OutboxConflict("forward report is immutable for its transaction and key")
                return
            connection.execute(
                """INSERT INTO forward_posts (xid, idempotency_key, fingerprint, request)
                   VALUES (?, ?, ?, ?)""",
                (request.xid, request.idempotency_key, fingerprint, encoded),
            )

    def pending_posts(self) -> list[pb.ToolPostExecuteRequest]:
        with self._lock:
            self._open()
            rows = self._connection.execute(
                "SELECT request FROM forward_posts WHERE acknowledged = 0 ORDER BY rowid"
            ).fetchall()
        return [pb.ToolPostExecuteRequest.FromString(bytes(row[0])) for row in rows]

    def acknowledge_post(self, xid: str, key: str) -> None:
        with self._transaction() as connection:
            changed = connection.execute(
                "UPDATE forward_posts SET acknowledged = 1 WHERE xid = ? AND idempotency_key = ?",
                (xid, key),
            ).rowcount
            if not changed:
                raise OutboxConflict("forward report ACK does not identify a durable report")

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def __enter__(self) -> CallbackOutbox:
        self._open()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
