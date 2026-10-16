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

"""Persistent business services for the public zero-configuration SDK example."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


class _ProviderServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, database: Path):
        self.database = database
        super().__init__(("127.0.0.1", 0), _ProviderHandler)


class _ProviderHandler(BaseHTTPRequestHandler):
    server: _ProviderServer

    def log_message(self, format: str, *args: object) -> None:
        """The persisted event table is the provider's application audit log."""

    def _reply(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("Content-Length must be an integer") from exc
        if not 0 < length <= 65536:
            raise ValueError("JSON request body must contain 1..65536 bytes")
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("Invalid JSON body") from exc
        if not isinstance(payload, dict):
            raise ValueError("JSON body must be an object")
        return payload

    @staticmethod
    def _text(payload: dict, field: str, limit: int = 16384) -> str:
        value = payload.get(field)
        if not isinstance(value, str) or not value or len(value) > limit:
            raise ValueError(f"{field} must be a nonempty string of at most {limit} characters")
        return value

    @staticmethod
    def _event(database: sqlite3.Connection, event: dict) -> None:
        database.execute("INSERT INTO events(payload) VALUES (?)", (json.dumps(event),))

    def do_POST(self) -> None:
        try:
            payload = self._body()
            path = urlsplit(self.path).path
            if path == "/previews":
                self._create_preview(payload)
            elif path == "/notifications":
                self._notify(payload)
            else:
                self._reply(404, {"error": "Unknown provider endpoint"})
        except ValueError as exc:
            self._reply(400, {"error": str(exc)})
        except sqlite3.Error:
            self._reply(503, {"error": "Provider database unavailable"})

    def _create_preview(self, payload: dict) -> None:
        version = self._text(payload, "version", 128)
        resource_id = "preview_" + uuid.uuid4().hex
        healthy = version != "v-broken"
        reason = "" if healthy else "injected preview health check failure"
        with sqlite3.connect(self.server.database, timeout=10) as database:
            database.execute("BEGIN IMMEDIATE")
            database.execute(
                "INSERT INTO previews(id,version,healthy,reason) VALUES (?,?,?,?)",
                (resource_id, version, int(healthy), reason),
            )
            self._event(
                database, {"kind": "create", "resource_id": resource_id, "version": version}
            )
        self._reply(201, {"id": resource_id, "version": version})

    def _notify(self, payload: dict) -> None:
        resource_id = self._text(payload, "resource_id", 128)
        message = self._text(payload, "message")
        key = self.headers.get("Idempotency-Key", "")
        if not key or len(key) > 2048:
            raise ValueError(
                "Idempotency-Key header is required and must be at most 2048 characters"
            )
        fingerprint = hashlib.sha256(
            json.dumps({"resource_id": resource_id, "message": message}, sort_keys=True).encode()
        ).hexdigest()
        with sqlite3.connect(self.server.database, timeout=10) as database:
            database.execute("BEGIN IMMEDIATE")
            previous = database.execute(
                "SELECT id,resource_id,message,fingerprint FROM notifications WHERE idempotency_key=?",
                (key,),
            ).fetchone()
            if previous:
                if previous[3] != fingerprint:
                    self._reply(409, {"error": "Idempotency-Key already has a different payload"})
                    return
                response = {"id": previous[0], "resource_id": previous[1], "message": previous[2]}
                status = 200
            else:
                if not database.execute(
                    "SELECT 1 FROM previews WHERE id=?", (resource_id,)
                ).fetchone():
                    self._reply(404, {"error": "Preview does not exist"})
                    return
                notification_id = "notification_" + uuid.uuid4().hex
                database.execute(
                    "INSERT INTO notifications(id,resource_id,message,idempotency_key,fingerprint) "
                    "VALUES (?,?,?,?,?)",
                    (notification_id, resource_id, message, key, fingerprint),
                )
                self._event(
                    database,
                    {
                        "kind": "notify",
                        "resource_id": resource_id,
                        "notification_id": notification_id,
                        "message": message,
                        "idempotency_key": key,
                    },
                )
                response = {"id": notification_id, "resource_id": resource_id, "message": message}
                status = 201
        self._reply(status, response)

    def do_DELETE(self) -> None:
        parts = urlsplit(self.path).path.strip("/").split("/")
        if len(parts) != 2 or parts[0] != "previews":
            self._reply(404, {"error": "Unknown provider endpoint"})
            return
        resource_id = parts[1]
        try:
            with sqlite3.connect(self.server.database, timeout=10) as database:
                database.execute("BEGIN IMMEDIATE")
                row = database.execute(
                    "SELECT version FROM previews WHERE id=?", (resource_id,)
                ).fetchone()
                if row:
                    database.execute("DELETE FROM previews WHERE id=?", (resource_id,))
                    self._event(
                        database,
                        {"kind": "delete", "resource_id": resource_id, "version": row[0]},
                    )
            self._reply(200, {"id": resource_id, "deleted": row is not None})
        except sqlite3.Error:
            self._reply(503, {"error": "Provider database unavailable"})

    def do_GET(self) -> None:
        parts = urlsplit(self.path).path.strip("/").split("/")
        if len(parts) != 3 or parts[0] != "previews" or parts[2] != "health":
            self._reply(404, {"error": "Unknown provider endpoint"})
            return
        try:
            with sqlite3.connect(self.server.database, timeout=10) as database:
                row = database.execute(
                    "SELECT version,healthy,reason FROM previews WHERE id=?", (parts[1],)
                ).fetchone()
            if not row:
                self._reply(404, {"error": "Preview does not exist"})
                return
            self._reply(
                200,
                {
                    "healthy": bool(row[1]),
                    "version": row[0],
                    "configversion": row[0],
                    "reason": row[2],
                },
            )
        except sqlite3.Error:
            self._reply(503, {"error": "Provider database unavailable"})


class DemoLab:
    """Own business files and the loopback provider inside a CaseRuntime.

    CaseRuntime supplies a fresh private root containing only its physical home
    directory and sets HOME before entry. The SDK owns native bootstrap; this
    class creates application tables in the default business datasource. All
    business files, native state and callback journals remain after exit.
    """

    def __init__(self, root: Path):
        candidate = Path(root).expanduser()
        if candidate.is_symlink():
            raise ValueError("Demo root must be a physical directory")
        self.root = candidate.resolve()
        self.home = self.root / "home"
        self.state_dir = self.home / ".seata-agent"
        self.workspace = self.root / "workspace"
        self.business_db = self.state_dir / "data" / "business.sqlite"
        self.provider_db = self.root / "provider.sqlite"
        self.store_path = self.state_dir / "data" / "seata_agent.db"
        self.master_key_path = self.state_dir / "master.key"
        self.daemon_log_path = self.state_dir / "logs" / "daemon.log"
        self.runtime_metadata_path = self.state_dir / "run" / "daemon.json"
        self.journal_dir = self.state_dir / "python"
        self.provider_url = ""
        self._server: _ProviderServer | None = None
        self._thread: threading.Thread | None = None
        self._entered = False

    def __enter__(self) -> DemoLab:
        if self._entered:
            raise RuntimeError("A DemoLab instance can only be entered once")
        self._validate_runtime_root()
        # Resolve the public SDK's actual default database only after the
        # runtime has installed its HOME. No daemon configuration is generated.
        self.business_db = Path.home() / ".seata-agent" / "data" / "business.sqlite"
        self._entered = True
        try:
            self._initialize_storage()
            self._server = _ProviderServer(self.provider_db)
            self.provider_url = f"http://127.0.0.1:{self._server.server_port}"
            self._thread = threading.Thread(
                target=self._server.serve_forever, name="release-provider", daemon=True
            )
            self._thread.start()
            return self
        except Exception as exc:
            self._close()
            raise RuntimeError(
                f"Business service startup failed; artifacts retained in {self.root}: {exc}"
            ) from exc

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self._close()

    def _validate_runtime_root(self) -> None:
        for directory in (self.root, self.home):
            try:
                info = directory.lstat()
            except FileNotFoundError as exc:
                raise ValueError("Enter DemoLab inside CaseRuntime with its fresh home") from exc
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise ValueError("Demo root and home must be owned physical directories (0700)")
        if {path.name for path in self.root.iterdir()} != {"home"}:
            raise ValueError("Demo root must initially contain only CaseRuntime's home directory")
        if Path.home().resolve() != self.home:
            raise ValueError("DemoLab requires CaseRuntime's canonical HOME=root/home")
        if any(self.home.iterdir()):
            raise ValueError("DemoLab requires a fresh private home; existing state is retained")

    @property
    def artifact_paths(self) -> dict:
        journals = (
            sorted(str(path) for path in self.journal_dir.rglob("callbacks.sqlite"))
            if self.journal_dir.is_dir() and not self.journal_dir.is_symlink()
            else []
        )
        return {
            "home": str(self.home),
            "business_db": str(self.business_db),
            "provider_db": str(self.provider_db),
            "native_store": str(self.store_path),
            "master_key": str(self.master_key_path),
            "daemon_log": str(self.daemon_log_path),
            "runtime_metadata": str(self.runtime_metadata_path),
            "journal_dir": str(self.journal_dir),
            "callback_journals": journals,
            "workspace": str(self.workspace),
        }

    def _initialize_storage(self) -> None:
        self.workspace.mkdir(mode=0o700)
        (self.workspace / "release.json").write_text(
            json.dumps({"version": "v1", "enabled": False}) + "\n"
        )
        (self.workspace / "keep.txt").write_text("Pre-existing untracked file: preserve me.\n")
        if shutil.which("git"):
            environment = {
                key: value for key, value in os.environ.items() if not key.startswith("GIT_")
            }
            environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
            for arguments in (
                ("init", "-q"),
                ("add", "release.json"),
                ("commit", "-qm", "Initial release configuration"),
            ):
                subprocess.run(
                    [
                        "git",
                        "-c",
                        "user.name=Seata Agent Example",
                        "-c",
                        "user.email=example@localhost",
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "commit.gpgsign=false",
                        *arguments,
                    ],
                    cwd=self.workspace,
                    env=environment,
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
        for directory in (self.state_dir, self.business_db.parent):
            directory.mkdir(mode=0o700)
        # Reserve private application files without replacing an existing DB.
        for path in (self.business_db, self.provider_db):
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            os.close(descriptor)
        with sqlite3.connect(self.business_db) as database:
            database.execute(
                "CREATE TABLE accounts(id INTEGER PRIMARY KEY,balance INTEGER NOT NULL)"
            )
            database.execute("INSERT INTO accounts VALUES(1,1000)")
        with sqlite3.connect(self.provider_db) as database:
            database.executescript(
                "CREATE TABLE previews(id TEXT PRIMARY KEY,version TEXT NOT NULL,healthy INTEGER NOT NULL,reason TEXT NOT NULL);"
                "CREATE TABLE notifications(id TEXT PRIMARY KEY,resource_id TEXT NOT NULL,message TEXT NOT NULL,"
                "idempotency_key TEXT NOT NULL UNIQUE,fingerprint TEXT NOT NULL);"
                "CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,payload TEXT NOT NULL);"
            )
        self.business_db.chmod(0o600)
        self.provider_db.chmod(0o600)

    def provider_events(self) -> list[dict]:
        with sqlite3.connect(self.provider_db) as database:
            return [
                json.loads(row[0])
                for row in database.execute("SELECT payload FROM events ORDER BY id")
            ]

    def snapshot(self) -> dict:
        with sqlite3.connect(self.business_db) as database:
            balance = database.execute("SELECT balance FROM accounts WHERE id=1").fetchone()[0]
        with sqlite3.connect(self.provider_db) as database:
            previews = [
                {"id": row[0], "version": row[1]}
                for row in database.execute("SELECT id,version FROM previews ORDER BY rowid")
            ]
            notifications = [
                {"id": row[0], "resource_id": row[1], "message": row[2], "idempotency_key": row[3]}
                for row in database.execute(
                    "SELECT id,resource_id,message,idempotency_key FROM notifications ORDER BY rowid"
                )
            ]
        git_directory = self.workspace / ".git"
        files = sorted(
            path
            for path in self.workspace.rglob("*")
            if ".git" not in path.relative_to(self.workspace).parts
            and (path.is_file() or path.is_symlink())
        )
        return {
            "balance": balance,
            "config": json.loads((self.workspace / "release.json").read_text()),
            "files": [str(path.relative_to(self.workspace)) for path in files],
            "file_sha256": {
                str(path.relative_to(self.workspace)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in files
            },
            "previews": previews,
            "notifications": notifications,
            "git_head": (git_directory / "HEAD").read_text() if git_directory.exists() else None,
            "git_index_sha256": hashlib.sha256((git_directory / "index").read_bytes()).hexdigest()
            if git_directory.exists()
            else None,
        }

    def _close(self) -> None:
        if self._server is not None:
            if self._thread is not None and self._thread.is_alive():
                self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            if self._thread.ident is not None:
                self._thread.join(timeout=3)
            self._thread = None
