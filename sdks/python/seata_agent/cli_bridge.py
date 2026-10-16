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

"""Console entry points that replace Python with the bundled native commands."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import NoReturn


def _exec_binary(name: str) -> NoReturn:
    binary = Path(__file__).resolve().parent / "bin" / name
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(
            f"Bundled executable is missing or not executable: {binary}. Reinstall seata-agent."
        )
    os.execvp(str(binary), [str(binary), *sys.argv[1:]])


def run_daemon() -> NoReturn:
    """Forward every argument and process signal to seata-agent-daemon."""
    _exec_binary("seata-agent-daemon")


def run_ctl() -> NoReturn:
    """Forward every argument and process signal to seata-agent-ctl."""
    _exec_binary("seata-agent-ctl")
