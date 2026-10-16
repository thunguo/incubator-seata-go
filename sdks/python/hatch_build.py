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

"""Build native executables for wheels and retain Go sources in source archives.

Editable wheels contain only a source pointer. Their native executables live in
that source tree, so Hatchling's universal editable tag carries no host binaries.
Installing a published native wheel never invokes this hook or requires Go.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

MODULE = "seata.apache.org/seata-go/v2"
BINARIES = ("seata-agent-daemon", "seata-agent-ctl")
SOURCE_DIRECTORY = "_seata_go"
BUILD_FLAGS = ("-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w")
BUILD_ENVIRONMENT = (
    "GOTOOLCHAIN",
    "GOFLAGS",
    "CGO_ENABLED",
    "CC",
    "CXX",
    "CGO_CFLAGS",
    "CGO_CPPFLAGS",
    "CGO_CXXFLAGS",
    "CGO_LDFLAGS",
    "GOEXPERIMENT",
    "GOAMD64",
    "GOARM64",
    "MACOSX_DEPLOYMENT_TARGET",
)


def find_go_root(sdk_root: Path) -> Path:
    """Find the canonical module in a checkout or an extracted source archive."""
    for candidate in (sdk_root / SOURCE_DIRECTORY, sdk_root, *sdk_root.parents):
        module = candidate / "go.mod"
        if not module.is_file():
            continue
        if not re.search(rf"(?m)^module\s+{re.escape(MODULE)}\s*$", module.read_text()):
            continue
        if all((candidate / "cmd" / name / "main.go").is_file() for name in BINARIES):
            return candidate.resolve()
    raise RuntimeError(
        "The Seata Go module sources are missing. Install a published native wheel, "
        "use the complete repository, or build from the source distribution."
    )


def source_files(go_root: Path) -> list[Path]:
    """Include imported local packages, protobufs, and all embedded assets."""
    files = [go_root / name for name in ("go.mod", "go.sum", "LICENSE", "NOTICE")]
    for directory in [
        go_root / "pkg",
        go_root / "proto",
        *(go_root / "cmd" / name for name in BINARIES),
    ]:
        files.extend(
            path
            for path in directory.rglob("*")
            if path.is_file()
            and not path.name.endswith((".test", ".pyc"))
            and not any(
                part.startswith(".") or part in {"__pycache__", "node_modules", "dist", "build"}
                for part in path.relative_to(directory).parts
            )
        )
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f"Go distribution input must be a regular file: {path}")
    return sorted(files, key=lambda path: path.relative_to(go_root).as_posix())


def native_host() -> tuple[str, str]:
    system = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system())
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "AMD64": "amd64"}.get(
        platform.machine()
    )
    if system is None or arch is None:
        raise RuntimeError(
            "Seata Agent native builds currently support Linux/macOS on x86_64/arm64."
        )
    for key, expected in (("GOOS", system), ("GOARCH", arch)):
        if os.environ.get(key, expected) != expected:
            raise RuntimeError(
                f"{key} must match this Python host ({expected}); cross-built wheels are unsafe."
            )
    if os.environ.get("CGO_ENABLED", "1") != "1":
        raise RuntimeError("CGO_ENABLED=1 is required for the embedded SQLite transaction engine.")
    return system, arch


def source_fingerprint(go_root: Path, files: list[Path], host: tuple[str, str]) -> str:
    digest = hashlib.sha256()
    identity = {
        "format": 1,
        "host": host,
        "flags": BUILD_FLAGS,
        "environment": {key: os.environ.get(key, "") for key in BUILD_ENVIRONMENT},
    }
    digest.update(json.dumps(identity, sort_keys=True).encode())
    for path in files:
        digest.update(b"\0" + path.relative_to(go_root).as_posix().encode() + b"\0")
        digest.update(path.read_bytes())
    return digest.hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def binary_platform(path: Path, host: tuple[str, str]) -> tuple[int, int]:
    """Verify native architecture and read the actual Mach-O deployment target."""
    system, arch = host
    with path.open("rb") as binary:
        header = binary.read(64)
        if system == "linux":
            machine = {"amd64": 62, "arm64": 183}[arch]
            if len(header) < 20 or header[:6] != b"\x7fELF\x02\x01":
                raise RuntimeError(f"Expected a native 64-bit ELF executable: {path}")
            if struct.unpack_from("<H", header, 18)[0] != machine:
                raise RuntimeError(f"Native executable architecture mismatch: {path}")
            return (0, 0)
        cpu = {"amd64": 0x01000007, "arm64": 0x0100000C}[arch]
        if len(header) < 32 or header[:4] != b"\xcf\xfa\xed\xfe":
            raise RuntimeError(f"Expected a native 64-bit Mach-O executable: {path}")
        if struct.unpack_from("<I", header, 4)[0] != cpu:
            raise RuntimeError(f"Native executable architecture mismatch: {path}")
        count, commands_size = struct.unpack_from("<II", header, 16)
        if commands_size > 16 * 1024 * 1024:
            raise RuntimeError(f"Invalid Mach-O load commands: {path}")
        binary.seek(32)
        commands = binary.read(commands_size)
        offset = 0
        for _ in range(count):
            if offset + 8 > len(commands):
                break
            command, size = struct.unpack_from("<II", commands, offset)
            if size < 8 or offset + size > len(commands):
                break
            if command in (0x24, 0x32) and size >= (16 if command == 0x24 else 24):
                version = struct.unpack_from(
                    "<I", commands, offset + (8 if command == 0x24 else 12)
                )[0]
                return (version >> 16, (version >> 8) & 0xFF)
            offset += size
    raise RuntimeError(f"The executable has no macOS deployment target: {path}")


def build_native(sdk_root: Path, go_root: Path, files: list[Path]) -> tuple[list[Path], str]:
    """Serialize builds and atomically cache only complete, verified binary pairs."""
    import fcntl

    host = native_host()
    output = sdk_root / "seata_agent" / "bin"
    output.mkdir(parents=True, exist_ok=True)
    binaries = [output / name for name in BINARIES]
    with (output / ".build.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        fingerprint = source_fingerprint(go_root, files, host)
        stamp = output / ".build.json"
        try:
            cached = json.loads(stamp.read_text())
            ready = cached["fingerprint"] == fingerprint and all(
                path.is_file()
                and not path.is_symlink()
                and file_digest(path) == cached["binaries"][path.name]
                for path in binaries
            )
        except (OSError, ValueError, KeyError, TypeError):
            ready = False
        if not ready:
            compiler = shutil.which("go")
            if compiler is None:
                raise RuntimeError(
                    "Go is required when building Seata Agent from source. Install Go 1.20+ "
                    "with a C compiler, or install a published native wheel."
                )
            environment = os.environ.copy()
            environment.update(GOOS=host[0], GOARCH=host[1], CGO_ENABLED="1", GOWORK="off")
            with tempfile.TemporaryDirectory(prefix=".native-", dir=output) as temporary:
                result = subprocess.run(
                    [
                        compiler,
                        "build",
                        *BUILD_FLAGS,
                        "-o",
                        temporary + os.sep,
                        *(f"./cmd/{name}" for name in BINARIES),
                    ],
                    cwd=go_root,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=600,
                )
                if result.returncode:
                    raise RuntimeError(
                        f"Building native Seata Agent executables failed:\n{result.stderr}"
                    )
                if source_fingerprint(go_root, source_files(go_root), host) != fingerprint:
                    raise RuntimeError("Go sources changed during compilation; retry the build.")
                for path in binaries:
                    built = Path(temporary) / path.name
                    binary_platform(built, host)
                    built.chmod(0o755)
                for path in binaries:
                    os.replace(Path(temporary) / path.name, path)
            cache = {
                "fingerprint": fingerprint,
                "binaries": {p.name: file_digest(p) for p in binaries},
            }
            pending_stamp = output / ".build.json.tmp"
            pending_stamp.write_text(json.dumps(cache, sort_keys=True) + "\n")
            os.replace(pending_stamp, stamp)
        for binary in binaries:
            binary.chmod(0o755)
        minimum = max(binary_platform(binary, host) for binary in binaries)
    if host[0] == "darwin":
        tag = f"macosx_{minimum[0]}_{minimum[1]}_{'arm64' if host[1] == 'arm64' else 'x86_64'}"
    else:
        tag = f"linux_{'aarch64' if host[1] == 'arm64' else 'x86_64'}"
    return binaries, tag


class CustomBuildHook(BuildHookInterface):
    """Hatch's custom hook entry point for native wheels and portable sdists."""

    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict) -> None:
        sdk_root = Path(self.root).resolve()
        go_root = find_go_root(sdk_root)
        files = source_files(go_root)
        if self.target_name == "sdist":
            for source in files:
                relative = source.relative_to(go_root).as_posix()
                build_data["force_include"][str(source)] = f"{SOURCE_DIRECTORY}/{relative}"
            return
        if self.target_name != "wheel":
            return
        binaries, tag = build_native(sdk_root, go_root, files)
        if version != "editable":
            build_data["pure_python"] = False
            build_data["tag"] = f"py3-none-{tag}"
            for binary in binaries:
                build_data["force_include"][str(binary)] = f"seata_agent/bin/{binary.name}"
        for name in ("LICENSE", "NOTICE"):
            build_data["force_include"][str(go_root / name)] = f"seata_agent/{name}"
