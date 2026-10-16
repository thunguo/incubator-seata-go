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

"""Transaction outcomes distinguish physical completion from pending recovery."""


class SeataError(RuntimeError):
    """Base SDK exception."""


class SeataToolDeniedError(SeataError):
    """A tool was denied before execution or its result requires rollback."""


class SeataRecoveryPendingError(SeataError):
    """The physical outcome is unresolved; caller messages remain unchanged."""

    def __init__(self, message, *, xid="", operation=""):
        super().__init__(message)
        self.xid = xid
        self.operation = operation


class SeataTransactionRolledBackError(SeataError):
    """Physical rollback completed and the supplied context was rewound."""

    def __init__(self, rewind_memory):
        super().__init__(rewind_memory.abort_reason or "transaction rolled back")
        self.rewind_memory = rewind_memory
        self.xid = rewind_memory.xid


class SeataRetryableCallbackError(SeataError):
    """The callback contract proves a new attempt can safely execute.

    Raise this only when the provider rejected an operation before producing a
    side effect, or when its own idempotency contract makes retry safe.
    """


class SeataLoopBreakerError(SeataTransactionRolledBackError):
    """Repeated failed actions exhausted the coordinator loop-breaker budget."""

    abort_code = "ABORTED_BY_LOOP_BREAKER"
