#!/usr/bin/env bash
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

set -euo pipefail
cd "$(dirname "$0")/../.."
# Run with the SDK virtual environment on PATH; install .[dev] first.
python3 -m grpc_tools.protoc -I proto/agent_tx/v1 \
  --python_out=sdks/python/seata_agent/pb \
  --grpc_python_out=sdks/python/seata_agent/pb \
  proto/agent_tx/v1/agent_tx.proto
python3 - <<'PY'
from pathlib import Path

directory = Path("sdks/python/seata_agent/pb")
header = (directory / "__init__.py").read_text().split('"""', 1)[0]
for name in ("agent_tx_pb2.py", "agent_tx_pb2_grpc.py"):
    path = directory / name
    source = path.read_text().replace(
        "import agent_tx_pb2 as agent__tx__pb2",
        "from . import agent_tx_pb2 as agent__tx__pb2",
    )
    path.write_text(header + source)
PY
