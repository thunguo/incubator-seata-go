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

"""Seata-Agent asynchronous transaction SDK (Python 3.11+)."""

from .client import SeataAgentClient
from .decorators import SideEffectLevel, ToolSpec
from .errors import (
    SeataError,
    SeataLoopBreakerError,
    SeataRecoveryPendingError,
    SeataRetryableCallbackError,
    SeataToolDeniedError,
    SeataTransactionRolledBackError,
)

# Registration and construction remain memory-only. The native sidecar and
# callback transport are opened by the first transaction's __aenter__.
agent_tx = SeataAgentClient(auto_start_daemon=True)

__all__ = [
    "agent_tx",
    "SeataAgentClient",
    "SideEffectLevel",
    "ToolSpec",
    "SeataError",
    "SeataLoopBreakerError",
    "SeataRecoveryPendingError",
    "SeataRetryableCallbackError",
    "SeataToolDeniedError",
    "SeataTransactionRolledBackError",
]
