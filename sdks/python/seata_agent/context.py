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

"""Context-local transaction state and the physical/context outcome boundary."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import time
from dataclasses import dataclass, field

from .errors import (
    SeataError,
    SeataRecoveryPendingError,
    SeataToolDeniedError,
    SeataTransactionRolledBackError,
)
from .pb import agent_tx_pb2 as pb
from .rewind import apply_rewind

active_transaction = contextvars.ContextVar("seata_active_transaction", default=None)
current_callback_command = contextvars.ContextVar("seata_callback_command", default=None)
forward_execution = contextvars.ContextVar("seata_forward_execution", default=None)


@dataclass
class Transaction:
    client: object
    context_messages: list | None = None
    context_message_index: int | None = None
    rewind_message_factory: object = None
    transaction_name: str = "agent-transaction"
    timeout_ms: int = 60000
    swallow_rollback_exception: bool = False
    metadata: dict = field(default_factory=dict)
    xid: str = field(default="", init=False)
    aborted: bool = field(default=False, init=False)
    failure: BaseException | None = field(default=None, init=False)
    rewind_memory: object = field(default=None, init=False)
    commit_pending: bool = field(default=False, init=False)
    last_branch_id: int = field(default=0, init=False)
    execution_lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False)
    _next_step: int = field(default=0, init=False)
    _keys: dict = field(default_factory=dict, init=False)
    _lease_task: object = field(default=None, init=False)
    _token: object = field(default=None, init=False)
    _deadline_ms: int = field(default=0, init=False)
    _terminal: bool = field(default=False, init=False)

    def ensure_active(self):
        if self.aborted:
            raise SeataToolDeniedError("transaction has already been aborted") from self.failure
        if self.commit_pending or self._terminal:
            raise SeataRecoveryPendingError(
                "transaction no longer accepts forward execution", xid=self.xid
            )
        if self._deadline_ms and time.time() * 1000 >= self._deadline_ms:
            raise SeataToolDeniedError("transaction lease expired before forward execution")

    def abort(self, failure):
        self.aborted = True
        if self.failure is None:
            self.failure = failure

    def reserve_step(self, key=None, step_index=None):
        if key is not None and key in self._keys:
            return self._keys[key]
        step = self._next_step if step_index is None else step_index
        if not isinstance(step, int) or isinstance(step, bool) or step < 0 or step >= 2**31 - 1:
            raise ValueError("transaction step must be a nonnegative int32")
        self._next_step = max(self._next_step, step + 1)
        if key is not None:
            self._keys[key] = step
        return step

    async def __aenter__(self):
        if active_transaction.get() is not None:
            raise SeataError("nested transactions require participation in the existing context")
        if not isinstance(self.timeout_ms, int) or not 0 < self.timeout_ms < 2**31:
            raise ValueError("transaction timeout_ms must be a positive int32")
        await self.client.start()
        index = self.context_message_index
        if index is None:
            index = len(self.context_messages) if self.context_messages is not None else 0
        if not isinstance(index, int) or index < 0 or index >= 2**31:
            raise ValueError("context checkpoint must be a nonnegative int32")
        if self.context_messages is not None and index > len(self.context_messages):
            raise ValueError("context checkpoint exceeds supplied history")
        response = await self.client._rpc(
            "BeginTransaction",
            pb.BeginTransactionRequest(
                session_id=self.client.session_id,
                transaction_name=self.transaction_name,
                timeout_ms=self.timeout_ms,
                context_message_index=index,
                metadata=self.metadata,
            ),
        )
        self.xid, self._deadline_ms = response.xid, response.deadline_unix_ms
        self._token = active_transaction.set(self)
        self.client._transactions[self.xid] = self
        self._lease_task = asyncio.create_task(self._renew_lease(), name="seata-lease")
        return self

    async def _renew_lease(self):
        interval = self.client.lease_interval or max(0.05, min(20, self.timeout_ms / 3000))
        while True:
            await asyncio.sleep(interval)
            if self._terminal or self.commit_pending:
                return
            try:
                response = await self.client._rpc(
                    "RenewTransactionLease",
                    pb.RenewLeaseRequest(xid=self.xid, extend_ms=self.timeout_ms),
                )
                if response.renewed:
                    self._deadline_ms = response.new_deadline_unix_ms
            except asyncio.CancelledError:
                raise
            except Exception:
                # The daemon's deadline remains authoritative. A temporary
                # disconnect does not prove that the transaction rolled back.
                if time.time() * 1000 >= self._deadline_ms:
                    return

    async def _rewound(self, payload):
        if payload.xid != self.xid:
            raise SeataError("rewind payload belongs to another transaction")
        apply_rewind(self.context_messages, payload, self.rewind_message_factory)
        self.rewind_memory = payload
        self.aborted = self._terminal = True
        self.commit_pending = False
        await self.client._release_transaction(self.xid)
        return payload

    async def rollback(self, reason="transaction aborted", failed_tool_name=""):
        if self.commit_pending or (self._terminal and not self.aborted):
            raise SeataRecoveryPendingError(
                "commit decision prevents rollback; inspect durable transaction status",
                xid=self.xid,
                operation="commit",
            )
        if self._terminal:
            return self.rewind_memory
        self.aborted = True
        end = asyncio.get_running_loop().time() + self.client.recovery_timeout
        last_error = None
        while True:
            try:
                response = await self.client._rpc(
                    "RollbackTransaction",
                    pb.RollbackTransactionRequest(
                        xid=self.xid,
                        abort_reason=str(reason),
                        failed_tool_name=failed_tool_name,
                    ),
                )
                if response.rolled_back:
                    return await self._rewound(response.rewind_memory)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                last_error = exc
            if asyncio.get_running_loop().time() >= end:
                raise SeataRecoveryPendingError(
                    "rollback is pending; conversation history was preserved",
                    xid=self.xid,
                    operation="rollback",
                ) from last_error
            await asyncio.sleep(0.1)

    async def commit(self):
        if self.aborted:
            raise SeataToolDeniedError("aborted transactions cannot commit") from self.failure
        if self._terminal:
            return
        end = asyncio.get_running_loop().time() + self.client.recovery_timeout
        while True:
            try:
                response = await self.client._rpc(
                    "CommitTransaction", pb.CommitTransactionRequest(xid=self.xid)
                )
            except asyncio.CancelledError:
                # Cancellation after sending Commit is an unknown decision,
                # never evidence that it is safe to issue Rollback.
                self.commit_pending = True
                raise SeataRecoveryPendingError(
                    "commit decision is unresolved after cancellation",
                    xid=self.xid,
                    operation="commit",
                ) from None
            except Exception as exc:
                self.commit_pending = True
                raise SeataRecoveryPendingError(
                    "commit response was lost; inspect durable status before recovery",
                    xid=self.xid,
                    operation="commit",
                ) from exc
            if response.committed:
                self._terminal = True
                self.commit_pending = False
                await self.client._release_transaction(self.xid)
                return
            if response.auto_rolled_back:
                raise SeataTransactionRolledBackError(await self._rewound(response.rewind_memory))
            if response.awaiting_human_approval:
                # Keep the worker, captured tool contexts, and lease alive until
                # the external control plane resolves the one-shot approval.
                try:
                    await asyncio.sleep(0.2)
                except asyncio.CancelledError:
                    payload = await self.rollback("approval wait cancelled")
                    raise SeataTransactionRolledBackError(payload) from None
                end = asyncio.get_running_loop().time() + self.client.recovery_timeout
                continue
            self.commit_pending = True
            try:
                states = await self.client._rpc("ListTransactions", pb.ListTransactionsRequest())
                state = next(
                    (item.status for item in states.transactions if item.xid == self.xid), ""
                )
                if state.startswith("ROLLBACK"):
                    self.commit_pending = False
                    raise SeataTransactionRolledBackError(
                        await self.rollback("commit validation caused rollback")
                    )
            except (SeataTransactionRolledBackError, SeataRecoveryPendingError):
                raise
            except Exception:
                pass
            if asyncio.get_running_loop().time() >= end:
                raise SeataRecoveryPendingError(
                    "durable commit is pending; conversation history was preserved",
                    xid=self.xid,
                    operation="commit",
                )
            await asyncio.sleep(0.1)

    async def __aexit__(self, exc_type, exc, traceback):
        try:
            if self._terminal:
                return bool(self.aborted and self.swallow_rollback_exception)
            if self.commit_pending:
                raise SeataRecoveryPendingError(
                    "commit recovery remains pending; rollback was not requested",
                    xid=self.xid,
                    operation="commit",
                ) from exc
            if exc is not None or self.aborted:
                payload = await self.rollback(str(exc or self.failure or "transaction aborted"))
                if self.swallow_rollback_exception:
                    return True
                raise SeataTransactionRolledBackError(payload) from exc
            try:
                await self.commit()
            except SeataTransactionRolledBackError:
                if self.swallow_rollback_exception:
                    return True
                raise
            return False
        finally:
            if self._lease_task is not None:
                self._lease_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self._lease_task
            if self._token is not None:
                active_transaction.reset(self._token)
