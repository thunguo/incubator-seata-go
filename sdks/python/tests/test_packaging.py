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

"""Build actual distributions once, then exercise their installed native commands."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import venv
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import grpc
import pytest
from packaging.tags import parse_tag, sys_tags
from packaging.utils import parse_wheel_filename

SDK_ROOT = Path(__file__).resolve().parents[1]
BINARY_NAMES = ("seata-agent-daemon", "seata-agent-ctl")


def run_python(*args: str, cwd: Path, env: dict | None = None, timeout: int = 600):
    result = subprocess.run(
        [sys.executable, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result


def load_hook(root: Path):
    specification = importlib.util.spec_from_file_location(
        "seata_packaging_hook", root / "hatch_build.py"
    )
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def extract_source(archive: Path, destination: Path) -> Path:
    with tarfile.open(archive) as distribution:
        distribution.extractall(destination, filter="data")
    return next(destination.glob("seata_agent-*"))


@pytest.fixture(scope="module")
def distributions(tmp_path_factory):
    output = tmp_path_factory.mktemp("seata-packaging")
    run_python(
        "-m",
        "build",
        "--wheel",
        "--sdist",
        "--no-isolation",
        "--outdir",
        str(output),
        cwd=SDK_ROOT,
    )
    return next(output.glob("*.whl")), next(output.glob("*.tar.gz"))


def test_actual_wheel_has_native_tag_permissions_and_console_scripts(distributions):
    wheel_path, _ = distributions
    _, _, _, wheel_tags = parse_wheel_filename(wheel_path.name)
    assert wheel_tags & set(sys_tags())
    assert all(tag.interpreter == "py3" and tag.abi == "none" for tag in wheel_tags)
    assert all(tag.platform != "any" and "universal2" not in tag.platform for tag in wheel_tags)
    with zipfile.ZipFile(wheel_path) as wheel:
        names = wheel.namelist()
        metadata = wheel.read(next(name for name in names if name.endswith("/WHEEL"))).decode()
        assert "Root-Is-Purelib: false" in metadata
        declared = set().union(
            *(parse_tag(line[5:]) for line in metadata.splitlines() if line.startswith("Tag: "))
        )
        assert declared == wheel_tags
        for name in BINARY_NAMES:
            info = wheel.getinfo(f"seata_agent/bin/{name}")
            assert stat.S_IMODE(info.external_attr >> 16) == 0o755
            assert info.file_size > 1_000_000
        assert not any(
            ".build." in name or "__pycache__" in name or "_seata_go/" in name for name in names
        )
        entry_points = wheel.read(
            next(name for name in names if name.endswith("/entry_points.txt"))
        ).decode()
        assert "seata-agent-daemon = seata_agent.cli_bridge:run_daemon" in entry_points
        assert "seata-agent-ctl = seata_agent.cli_bridge:run_ctl" in entry_points
        project = wheel.read(next(name for name in names if name.endswith("/METADATA"))).decode()
        for extra in ("dev", "langgraph", "langchain", "pydantic-ai", "mcp"):
            assert f"Provides-Extra: {extra}" in project


def test_wheel_installs_and_forwards_cli_arguments_without_go(distributions, tmp_path):
    wheel_path, _ = distributions
    environment_path = tmp_path / "installed"
    venv.EnvBuilder(with_pip=True).create(environment_path)
    python = environment_path / "bin" / "python"
    no_tools = tmp_path / "no-build-tools"
    no_tools.mkdir()
    environment = os.environ.copy()
    environment.update(
        PATH=str(no_tools),
        HOME=str(tmp_path / "home"),
        # Reuse already-installed runtime dependencies; pip performs no downloads
        # and the installed package itself must come from the new environment.
        PYTHONPATH=str(Path(grpc.__file__).resolve().parent.parent),
    )
    assert shutil.which("go", path=environment["PATH"]) is None
    result = subprocess.run(
        [str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel_path)],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    imported = subprocess.run(
        [str(python), "-c", "import seata_agent; print(seata_agent.__file__)"],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert imported.returncode == 0, imported.stdout + imported.stderr
    assert str(environment_path) in imported.stdout
    for name in BINARY_NAMES:
        result = subprocess.run(
            [str(environment_path / "bin" / name), "--help"],
            cwd=tmp_path,
            env=environment,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert name in result.stdout + result.stderr
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            payload = json.dumps(
                {
                    "transactions": [
                        {
                            "xid": "installed-wheel-xid",
                            "status": "ROLLBACKED",
                            "branch_count": 2,
                        }
                    ]
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [
                    str(environment_path / "bin" / "seata-agent-ctl"),
                    "list",
                    "--status",
                    "rollbacked",
                    "--addr",
                    f"http://127.0.0.1:{server.server_port}",
                ],
                cwd=tmp_path,
                env=environment,
                capture_output=True,
                text=True,
                timeout=20,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            assert "installed-wheel-xid" in result.stdout
            assert requests == ["/api/v1/transactions?status=ROLLBACKED"]
        finally:
            server.shutdown()
            thread.join(timeout=5)
    assert not (tmp_path / "home").exists()


def test_cached_build_and_editable_install_need_no_recompile(distributions, tmp_path):
    del distributions
    cached = {
        name: (SDK_ROOT / "seata_agent" / "bin" / name).stat().st_mtime_ns for name in BINARY_NAMES
    }
    empty = tmp_path / "empty-path"
    empty.mkdir()
    environment = os.environ.copy()
    environment["PATH"] = str(empty)
    run_python(
        "-c",
        "import hatchling.build,sys; print(hatchling.build.build_wheel(sys.argv[1]))",
        str(tmp_path),
        cwd=SDK_ROOT,
        env=environment,
    )
    editable = tmp_path / "editable"
    editable.mkdir()
    result = run_python(
        "-c",
        "import hatchling.build,sys; print(hatchling.build.build_editable(sys.argv[1]))",
        str(editable),
        cwd=SDK_ROOT,
        env=environment,
    )
    wheel_path = editable / result.stdout.strip().splitlines()[-1]
    with zipfile.ZipFile(wheel_path) as wheel:
        assert not any(name.startswith("seata_agent/bin/") for name in wheel.namelist())
        pointer = wheel.read(
            next(name for name in wheel.namelist() if name.endswith(".pth"))
        ).decode()
        assert str(SDK_ROOT) in pointer
    assert cached == {
        name: (SDK_ROOT / "seata_agent" / "bin" / name).stat().st_mtime_ns for name in BINARY_NAMES
    }


def test_sdist_contains_go_sources_and_rebuilds_changed_embedded_asset(distributions, tmp_path):
    wheel_path, archive = distributions
    source = extract_source(archive, tmp_path)
    module = source / "_seata_go"
    for relative in (
        "go.mod",
        "go.sum",
        "LICENSE",
        "NOTICE",
        "cmd/seata-agent-daemon/main.go",
        "cmd/seata-agent-ctl/main.go",
        "pkg/agent/httpapi/ui_index.html",
        "pkg/agent/policy/builtin_rules.rego",
        "proto/agent_tx/v1/agent_tx.proto",
    ):
        assert (module / relative).is_file(), relative
    assert not (source / "seata_agent" / "bin").exists()
    assert (
        (module / "go.mod").read_text().startswith("module seata.apache.org/seata-go/v2\n\ngo 1.20")
    )
    shutil.copytree(SDK_ROOT / "seata_agent" / "bin", source / "seata_agent" / "bin")
    old_state = json.loads((source / "seata_agent" / "bin" / ".build.json").read_text())
    marker = "seata-packaging-sdist-rebuild-marker"
    html = module / "pkg" / "agent" / "httpapi" / "ui_index.html"
    html.write_text(html.read_text() + f"\n<!-- {marker} -->\n")
    output = tmp_path / "rebuilt"
    output.mkdir()
    run_python("-m", "build", "--wheel", "--no-isolation", "--outdir", str(output), cwd=source)
    new_state = json.loads((source / "seata_agent" / "bin" / ".build.json").read_text())
    assert old_state["fingerprint"] != new_state["fingerprint"]
    with (
        zipfile.ZipFile(next(output.glob("*.whl"))) as rebuilt,
        zipfile.ZipFile(wheel_path) as original,
    ):
        name = "seata_agent/bin/seata-agent-daemon"
        assert marker.encode() in rebuilt.read(name)
        assert marker.encode() not in original.read(name)


def test_fingerprint_tracks_protocol_policy_and_imported_sources(distributions, tmp_path):
    _, archive = distributions
    source = extract_source(archive, tmp_path)
    hook = load_hook(source)
    module = hook.find_go_root(source)
    for relative in (
        "proto/agent_tx/v1/agent_tx.proto",
        "pkg/agent/policy/builtin_rules.rego",
        "pkg/agent/httpapi/ui_index.html",
        "pkg/protocol/branch/branch_type.go",
        "go.sum",
    ):
        path = module / relative
        if not path.exists() and relative.endswith("branch_type.go"):
            path = next((module / "pkg" / "protocol" / "branch").glob("*.go"))
        files = hook.source_files(module)
        previous = hook.source_fingerprint(module, files, hook.native_host())
        path.write_bytes(path.read_bytes() + b"\n")
        assert (
            hook.source_fingerprint(module, hook.source_files(module), hook.native_host())
            != previous
        )
