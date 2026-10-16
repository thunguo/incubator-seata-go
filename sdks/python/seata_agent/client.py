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

"""Async daemon client with durable callback and forward-result replay."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import inspect
import json
import math
import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import grpc

from .context import Transaction, active_transaction, current_callback_command, forward_execution
from .daemon_supervisor import default_socket_path, ensure_daemon_running, runtime_state_directory
from .decorators import ToolSpec, transactional_tool
from .errors import (
    SeataError,
    SeataRecoveryPendingError,
    SeataRetryableCallbackError,
    SeataToolDeniedError,
    SeataTransactionRolledBackError,
)
from .outbox import CallbackOutbox, OutboxConflict
from .pb import agent_tx_pb2 as pb
from .pb import agent_tx_pb2_grpc as rpc
from .sql import TransactionalSQL


def _json_default(value):
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json", by_alias=True, exclude_none=True)
    if dataclasses.is_dataclass(value):
        return dataclasses.asdict(value)
    raise TypeError(f"tool result is not JSON serializable: {type(value).__name__}")


def _json(value):
    return json.dumps(
        value, default=_json_default, allow_nan=False, separators=(",", ":"), sort_keys=True
    )


@dataclass(frozen=True)
class _Callback:
    function: object
    takes_mapping: bool


class SeataAgentClient:
    """One callback session, shared by independent context-local transactions.

    Use a stable session_id and journal_path to reconnect a restarted worker.
    Cached callback results remain durable after daemon acknowledgement. A
    callback that was executing when the worker died is never blindly rerun.
    """

    def __init__(
        self,
        socket_path=None,
        *,
        session_id=None,
        daemon_bin=None,
        auto_start=True,
        auto_start_daemon=None,
        journal_path=None,
        rpc_timeout=30,
        lease_interval=None,
        recovery_timeout=5,
    ):
        self.socket_path = default_socket_path() if socket_path is None else os.fspath(socket_path)
        self.session_id = session_id or str(uuid.uuid4())
        if not self.session_id or len(self.session_id.encode()) > 512:
            raise ValueError("session_id must contain at most 512 UTF-8 bytes")
        for name, value in (("rpc_timeout", rpc_timeout), ("recovery_timeout", recovery_timeout)):
            if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be positive and finite")
        if lease_interval is not None and (
            not math.isfinite(lease_interval) or lease_interval <= 0
        ):
            raise ValueError("lease_interval must be positive and finite")
        self.daemon_bin = daemon_bin
        self.auto_start = auto_start if auto_start_daemon is None else auto_start_daemon
        self.auto_start_daemon = self.auto_start
        self.rpc_timeout, self.recovery_timeout = rpc_timeout, recovery_timeout
        self.lease_interval = lease_interval
        identity = hashlib.sha256(
            (
                os.path.abspath(os.path.expanduser(self.socket_path)) + "\0" + self.session_id
            ).encode()
        ).hexdigest()
        self._default_journal = journal_path is None
        self._journal_identity = identity
        self.journal_path = Path(journal_path) if journal_path is not None else None
        self.sql = TransactionalSQL(self)
        self._loop = None
        self._sync_runner = None
        self._reset_runtime()
        self._callbacks = {}
        self._tx_callbacks = {}
        self._branch_callbacks = {}
        self._pre_callbacks = {}
        self._transactions = {}
        self._transaction_cleanups = {}
        self.unknown_callbacks = set()

    def _reset_runtime(self):
        # Constructing these primitives is memory-only. Every transport lifetime
        # gets fresh primitives so a cleanly closed client can move to a new loop.
        self._start_lock = asyncio.Lock()
        self._close_lock = asyncio.Lock()
        self._close_task = None
        self._flush_lock = asyncio.Lock()
        self._ready = asyncio.Event()
        self._channel = self._stub = self._outbox = None
        self._worker_task = self._post_task = None
        self._outgoing = None
        self._closed = False
        self._closing = False
        self._command_tasks = {}
        self._command_fingerprints = {}
        self._forward_tasks = set()
        self.callback_error = None

    @property
    def _connected(self):
        return self._stub is not None and self._ready.is_set() and not self._closed

    @property
    def current_transaction(self):
        tx = active_transaction.get()
        return tx if tx is not None and tx.client is self else None

    @property
    def current_callback_command(self):
        return current_callback_command.get()

    @property
    def stub(self):
        if self._stub is None:
            raise SeataError("client has not started")
        return self._stub

    def transaction(self, **options):
        return Transaction(self, **options)

    def sync_transaction(self, **options):
        from .sync import SyncTransaction

        return SyncTransaction(self, **options)

    def _dispatch_tool(self, coroutine_factory):
        from .sync import sync_scope

        scope = sync_scope.get()
        if scope is not None and scope.client is self:
            return scope.call(coroutine_factory)
        return coroutine_factory()

    def close_sync(self, *, force=False):
        from .sync import close_sync

        return close_sync(self, force=force)

    async def run_with_autoreplan(
        self, agent_fn, context_messages, max_attempts=3, **transaction_options
    ):
        from .autoreplan import run_with_autoreplan

        return await run_with_autoreplan(
            self, agent_fn, context_messages, max_attempts=max_attempts, **transaction_options
        )

    def autoreplan(self, max_attempts=3, **transaction_options):
        from .autoreplan import autoreplan

        return autoreplan(self, max_attempts=max_attempts, **transaction_options)

    def tool(self, function=None, **options):
        return transactional_tool(self, function, **options)

    def register_callback(self, name, function, *, takes_mapping=False, xid=None):
        if not name or not callable(function):
            raise ValueError("callback requires a function name and callable")
        tx = self.current_transaction
        xid = xid if xid is not None else (tx.xid if tx else None)
        binding = _Callback(function, takes_mapping)
        if xid:
            self._tx_callbacks.setdefault(xid, {})[name] = binding
        else:
            self._callbacks[name] = binding
        return function

    def _require_transaction(self):
        if self._closed or self._closing:
            raise SeataError("client is closing or closed")
        tx = self.current_transaction
        if tx is None:
            raise SeataError("tool execution requires an active client.transaction() context")
        tx.ensure_active()
        if forward_execution.get() is tx:
            error = SeataError(
                "transactional tools cannot invoke another transactional tool recursively"
            )
            tx.abort(error)
            raise error
        return tx

    async def _release_transaction(self, xid):
        self._transactions.pop(xid, None)
        self._tx_callbacks.pop(xid, None)
        self._pre_callbacks.pop(xid, None)
        for key in [key for key in self._branch_callbacks if key[0] == xid]:
            del self._branch_callbacks[key]
        for cleanup in self._transaction_cleanups.pop(xid, []):
            await self._call_python(cleanup)

    def register_transaction_cleanup(self, xid, cleanup):
        if xid not in self._transactions or not callable(cleanup):
            raise SeataError("resource cleanup requires an owned nonterminal transaction")
        self._transaction_cleanups.setdefault(xid, []).append(cleanup)

    async def recover_transaction(self, xid):
        tx = self._transactions.get(xid)
        if tx is None:
            raise SeataError("transaction is not retained by this client")
        if tx.commit_pending:
            try:
                await tx.commit()
            except SeataTransactionRolledBackError:
                pass
        elif tx.aborted:
            await tx.rollback()
        else:
            raise SeataError("transaction is still active; its owner must choose an outcome")
        return tx

    async def start(self):
        loop = asyncio.get_running_loop()
        if self._loop is not None and self._loop is not loop and not self._closed:
            raise SeataError(
                "client is connected to another event loop; close it on its owning loop first"
            )
        if self._closed:
            if self._close_task is not None and not self._close_task.done():
                raise SeataError("client is still closing")
            if any(not tx._terminal for tx in self._transactions.values()):
                raise SeataRecoveryPendingError(
                    "closed client retains unresolved transactions; use a recovery client",
                    operation="connect",
                )
            self._reset_runtime()
        self._loop = loop
        created = False
        async with self._start_lock:
            if self._closed or self._closing:
                raise SeataError("client is closing or closed")
            if self._worker_task is None:
                created = True
                if self.auto_start:
                    await asyncio.to_thread(
                        ensure_daemon_running, self.socket_path, self.daemon_bin
                    )
                    if self._closed or self._closing:
                        raise SeataError("client closed while daemon startup was in flight")
                if self._default_journal:
                    base = await asyncio.to_thread(runtime_state_directory)
                    self.journal_path = (
                        base / "python" / self._journal_identity / "callbacks.sqlite"
                    )
                self._outbox = CallbackOutbox(self.journal_path)
                self.unknown_callbacks.update(
                    command.command_id
                    for command in self._outbox.executing_commands(self.session_id)
                )
                self._channel = grpc.aio.insecure_channel(
                    "unix://" + os.path.abspath(self.socket_path),
                    options=[
                        ("grpc.max_send_message_length", 8 << 20),
                        ("grpc.max_receive_message_length", 8 << 20),
                        ("grpc.initial_reconnect_backoff_ms", 100),
                        ("grpc.max_reconnect_backoff_ms", 2000),
                        ("grpc.keepalive_time_ms", 30000),
                        ("grpc.keepalive_timeout_ms", 10000),
                    ],
                )
                self._stub = rpc.AgentTransactionServiceStub(self._channel)
                self._worker_task = asyncio.create_task(
                    self._callback_loop(), name="seata-callback-stream"
                )
                self._post_task = asyncio.create_task(self._post_loop(), name="seata-result-outbox")
        try:
            await asyncio.wait_for(self._ready.wait(), 5)
        except asyncio.CancelledError:
            if created and not self._ready.is_set() and not self._transactions:
                await asyncio.shield(self.close(force=True))
            raise
        except TimeoutError as exc:
            if created and not self._ready.is_set() and not self._transactions:
                await self.close(force=True)
            raise SeataError("callback worker did not become ready within five seconds") from (
                self.callback_error or exc
            )
        return self

    connect = start

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, exc_type, exc, traceback):
        if isinstance(exc, SeataRecoveryPendingError):
            # The caller retains this client for explicit recovery. Disconnecting
            # here would discard live runtime bindings needed by phase two.
            return False
        await self.close()

    async def _rpc(self, name, request):
        if self._closed or self._stub is None:
            raise SeataError("client is not connected")
        return await getattr(self._stub, name)(request, timeout=self.rpc_timeout)

    async def _call_python(self, function, *args, **kwargs):
        if inspect.iscoroutinefunction(function):
            result = function(*args, **kwargs)
        else:
            result = await asyncio.to_thread(function, *args, **kwargs)
        return await result if inspect.isawaitable(result) else result

    async def _invoke(self, binding, arguments):
        if binding.takes_mapping:
            return await self._call_python(binding.function, arguments)
        return await self._call_python(binding.function, **arguments)

    async def _outbox_call(self, function, *args):
        # Cancelling an asyncio waiter does not stop its filesystem thread.
        # Join a submitted journal operation before service teardown can close
        # SQLite, particularly after a command has been read from the stream.
        operation = asyncio.create_task(asyncio.to_thread(function, *args))
        try:
            return await asyncio.shield(operation)
        except asyncio.CancelledError:
            await asyncio.shield(operation)
            raise

    async def _queue_receipt(self, response):
        queue = self._outgoing
        if queue is not None and self._ready.is_set():
            try:
                await asyncio.wait_for(queue.put(response), 1)
            except TimeoutError:
                # The immutable result is already durable and reconnect imports
                # it. An overloaded/disconnected stream never reexecutes it.
                return

    async def _callback_loop(self):
        delay = 0.1
        while not self._closed:
            call = writer = replay = None
            self._ready.clear()
            try:
                if self.auto_start:
                    await asyncio.to_thread(
                        ensure_daemon_running, self.socket_path, self.daemon_bin
                    )
                call = self.stub.EstablishCallbackStream()
                await call.write(pb.WorkerCallbackResponse(worker_session_id=self.session_id))
                hello = await call.read()
                if (
                    hello is grpc.aio.EOF
                    or hello.command_id
                    or hello.session_id != self.session_id
                    or hello.command_type
                ):
                    raise SeataError("invalid callback registration acknowledgement")
                queue = asyncio.Queue(maxsize=64)
                self._outgoing = queue

                async def write_responses():
                    while True:
                        await call.write(await queue.get())

                writer = asyncio.create_task(write_responses(), name="seata-callback-writer")
                writer.add_done_callback(
                    lambda task, stream=call: self._observe_transport(task, stream)
                )
                self._ready.set()
                self.callback_error = None
                delay = 0.1

                async def replay_receipts():
                    while True:
                        for receipt in await self._outbox_call(
                            self._outbox.pending_receipts, self.session_id, 16
                        ):
                            await queue.put(receipt)
                        await asyncio.sleep(0.5)

                replay = asyncio.create_task(replay_receipts(), name="seata-receipt-replay")
                replay.add_done_callback(
                    lambda task, stream=call: self._observe_transport(task, stream)
                )
                while not self._closed:
                    command = await call.read()
                    if command is grpc.aio.EOF:
                        break
                    if command.session_id != self.session_id:
                        raise SeataError("callback command belongs to another worker")
                    if command.command_type == pb.SidecarCallbackCommand.COMMAND_TYPE_UNSPECIFIED:
                        if not command.command_id:
                            raise SeataError("unexpected callback registration acknowledgement")
                        await self._outbox_call(self._outbox.acknowledge, command)
                        self.unknown_callbacks.discard(command.command_id)
                        continue
                    if not command.command_id or command.command_type not in (1, 2, 3):
                        raise SeataError("invalid callback command")
                    await self._outbox_call(self._outbox.receive, command)
                    self._schedule_callback(command)
            except asyncio.CancelledError:
                if self._closed or asyncio.current_task().cancelling():
                    raise
                # A failed writer cancels its stream to wake the reader. That
                # cancellation is transport recovery, not worker-task shutdown.
            except Exception as exc:
                self.callback_error = exc
                if isinstance(exc, OutboxConflict):
                    # Forged/changed receipt identities are quarantined instead
                    # of creating an endless reconnect-and-replay loop.
                    return
            finally:
                self._ready.clear()
                self._outgoing = None
                if call is not None:
                    call.cancel()
                transport_tasks = [task for task in (replay, writer) if task is not None]
                for task in transport_tasks:
                    task.cancel()
                if transport_tasks:
                    await asyncio.gather(*transport_tasks, return_exceptions=True)
            if not self._closed:
                await asyncio.sleep(delay)
                delay = min(2, delay * 2)

    def _binding_for(self, command):
        return (
            self._branch_callbacks.get((command.xid, command.branch_id), {}).get(
                command.target_function_name
            )
            or self._pre_callbacks.get(command.xid, {}).get(command.target_function_name)
            or self._tx_callbacks.get(command.xid, {}).get(command.target_function_name)
            or self._callbacks.get(command.target_function_name)
        )

    def _schedule_callback(self, command):
        if self._closing or self._closed:
            # The reader has already persisted delivery. Leave it unclaimed
            # until a refused close resumes service or another worker opens it.
            return
        existing = self._command_tasks.get(command.command_id)
        encoded = command.SerializeToString(deterministic=True)
        if existing is not None and not existing.done():
            if self._command_fingerprints.get(command.command_id) != encoded:
                raise OutboxConflict("live callback command ID has a changed payload")
            return
        self._command_fingerprints[command.command_id] = encoded
        task = asyncio.create_task(self._execute_callback(command), name="seata-physical-callback")
        self._command_tasks[command.command_id] = task
        task.add_done_callback(
            lambda task, key=command.command_id: self._observe_callback(key, task)
        )

    def _observe_transport(self, task, stream):
        if not task.cancelled():
            error = task.exception()
            if error is not None:
                self.callback_error = error
                stream.cancel()

    def _observe_callback(self, key, task):
        if self._command_tasks.get(key) is task:
            self._command_tasks.pop(key, None)
            self._command_fingerprints.pop(key, None)
        if not task.cancelled():
            error = task.exception()
            if error is not None:
                self.callback_error = error

    async def _execute_callback(self, command):
        state, response = await self._outbox_call(self._outbox.receive, command)
        if state == "completed":
            await self._queue_receipt(response)
            return
        if state == "executing":
            self.unknown_callbacks.add(command.command_id)
            return
        binding = self._binding_for(command)
        if binding is None:
            # Delivery is durable, but no execution intent has been claimed.
            # Registration after connect/restart can resume this received queue.
            return
        state, response = await self._outbox_call(self._outbox.claim, command)
        if state == "completed":
            await self._queue_receipt(response)
            return
        if state != "new":
            self.unknown_callbacks.add(command.command_id)
            return
        response = pb.WorkerCallbackResponse(
            worker_session_id=self.session_id,
            command_id=command.command_id,
            xid=command.xid,
            branch_id=command.branch_id,
        )
        token = current_callback_command.set(command)
        try:
            if binding is None:
                raise SeataError(
                    f"callback function is not registered: {command.target_function_name}"
                )
            arguments = json.loads(command.args_json or "{}")
            if not isinstance(arguments, dict):
                raise SeataError("callback arguments must be a JSON object")
            result = await self._invoke(binding, arguments)
            response.result_json = _json(result)
            response.success = not (isinstance(result, Mapping) and result.get("isError") is True)
            if not response.success:
                response.error_message = "MCP callback returned isError"
        except asyncio.CancelledError:
            # Cancellation cannot establish whether a sync thread or external
            # provider produced an effect. Keep its execution fence unresolved.
            self.unknown_callbacks.add(command.command_id)
            raise
        except (SeataRecoveryPendingError, TimeoutError, ConnectionError) as exc:
            # The provider may still produce a side effect after losing its
            # response. No failed receipt can establish the physical outcome.
            self.unknown_callbacks.add(command.command_id)
            self.callback_error = exc
            return
        except Exception as exc:
            response.success = False
            response.error_message = str(exc)
            response.retryable = isinstance(exc, SeataRetryableCallbackError)
            response.result_json = "null"
        finally:
            current_callback_command.reset(token)
        await self._outbox_call(self._outbox.complete, command, response)
        await self._queue_receipt(response)

    async def _post_loop(self):
        while not self._closed:
            try:
                await self._ready.wait()
                for command in await self._outbox_call(
                    self._outbox.pending_commands, self.session_id
                ):
                    if self._binding_for(command) is not None:
                        self._schedule_callback(command)
                await self._flush_posts()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.callback_error = exc
            await asyncio.sleep(0.2)

    async def _flush_posts(self):
        if self._outbox is None:
            return
        async with self._flush_lock:
            for request in await self._outbox_call(self._outbox.pending_posts):
                try:
                    response = await self._rpc("ReportToolPostExecute", request)
                    if response.recorded:
                        await self._outbox_call(
                            self._outbox.acknowledge_post, request.xid, request.idempotency_key
                        )
                except grpc.aio.AioRpcError as exc:
                    if exc.code() == grpc.StatusCode.FAILED_PRECONDITION:
                        states = await self._rpc("ListTransactions", pb.ListTransactionsRequest())
                        state = next(
                            (
                                item.status
                                for item in states.transactions
                                if item.xid == request.xid
                            ),
                            "",
                        )
                        if state in ("COMMITTED", "ROLLBACKED", "ABORTED_BY_LOOP_BREAKER"):
                            await self._outbox_call(
                                self._outbox.acknowledge_post, request.xid, request.idempotency_key
                            )
                            continue
                    # Post reports are immutable and idempotent; only their
                    # delivery is retried, never the physical forward function.
                    continue

    async def execute_tool(
        self,
        name,
        args,
        spec,
        executor=None,
        *,
        idempotency_key=None,
        output_taint_tags=(),
        staged_result_transform=None,
    ):
        if not isinstance(spec, ToolSpec):
            raise TypeError("tool requires an explicit ToolSpec")
        tx = self._require_transaction()
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str)
            or not idempotency_key
            or len(idempotency_key.encode()) > 2048
        ):
            raise ValueError(
                "idempotency_key must be a nonempty string of at most 2048 UTF-8 bytes"
            )
        if not isinstance(args, Mapping):
            raise TypeError("tool arguments must be a mapping")
        arguments = json.loads(_json(dict(args)))
        callbacks = dict(self._callbacks)
        callbacks.update(self._tx_callbacks.get(tx.xid, {}))
        binding = _Callback(executor, True) if executor is not None else callbacks.get(name)
        if binding is None:
            raise SeataError(f"tool function is not registered: {name}")
        callbacks[name] = binding
        async with tx.execution_lock:
            tx.ensure_active()
            await asyncio.wait_for(self._ready.wait(), 5)
            step = tx.reserve_step(key=idempotency_key)
            key = idempotency_key or f"{self.session_id}:{step}"
            self._tx_callbacks.setdefault(tx.xid, {})[name] = binding
            self._pre_callbacks[tx.xid] = callbacks
            lock_key = spec.lock_key(arguments) if callable(spec.lock_key) else spec.lock_key
            workspace = (
                spec.workspace_dir(arguments)
                if callable(spec.workspace_dir)
                else spec.workspace_dir
            )
            if workspace:
                workspace = os.path.realpath(os.fspath(workspace))
            request = pb.ToolPreExecuteRequest(
                xid=tx.xid,
                session_id=self.session_id,
                step_index=step,
                tool_name=name,
                level=int(spec.level),
                idempotency_key=key,
                forward_args_json=_json(arguments),
                compensate_tool_name=spec.compensate_tool_name,
                compensate_arg_cel=dict(spec.compensate_arg_cel),
                before_probe_tool_name=spec.before_probe_tool_name,
                before_probe_arg_cel=dict(spec.before_probe_arg_cel),
                resource_id_extractor_cel=spec.resource_id_extractor_cel,
                lock_key=lock_key,
                workspace_dir=workspace,
                require_human_approval=spec.require_human_approval,
                custom_mock_receipt_json=spec.custom_mock_receipt_json,
                taint_tags=spec.taint_tags,
            )
            try:
                pre = await self._rpc("InterceptToolPreExecute", request)
            except BaseException as exc:
                tx.abort(exc)
                raise
            tx.last_branch_id = pre.branch_id
            if pre.branch_id:
                self._branch_callbacks.setdefault((tx.xid, pre.branch_id), callbacks)
            self._pre_callbacks.pop(tx.xid, None)
            if pre.decision in (
                pb.PRE_EXECUTE_DECISION_STAGED_MOCK,
                pb.PRE_EXECUTE_DECISION_CACHED_IDEMPOTENT,
            ):
                result = json.loads(pre.mock_or_cached_result_json)
                staged = pre.decision == pb.PRE_EXECUTE_DECISION_STAGED_MOCK
                if not staged and isinstance(result, Mapping):
                    staged = result.get("_seata_staged") is True
                if not staged:

                    def contains_reference(value):
                        if isinstance(value, str):
                            return "__seata_ref://" in value
                        if isinstance(value, Mapping):
                            return any(contains_reference(item) for item in value.values())
                        if isinstance(value, list):
                            return any(contains_reference(item) for item in value)
                        return False

                    staged = contains_reference(result)
                if staged and staged_result_transform is not None:
                    return staged_result_transform(result)
                return result
            if pre.decision != pb.PRE_EXECUTE_DECISION_PROCEED:
                error = SeataToolDeniedError(pre.deny_reason or "tool execution denied")
                tx.abort(error)
                raise error
            if self._closing or self._closed:
                error = SeataRecoveryPendingError(
                    "client closed while forward permission was in flight",
                    xid=tx.xid,
                    operation="forward",
                )
                tx.abort(error)
                raise error
            task = asyncio.create_task(
                self._execute_forward(
                    tx,
                    name,
                    arguments,
                    binding,
                    pre.branch_id,
                    key,
                    output_taint_tags or spec.taint_tags,
                ),
                name="seata-forward-result",
            )
            self._forward_tasks.add(task)
            task.add_done_callback(self._observe_forward)
            try:
                return await asyncio.shield(task)
            except asyncio.CancelledError as exc:
                tx.abort(exc)
                try:
                    await asyncio.wait_for(asyncio.shield(task), self.recovery_timeout)
                except TimeoutError:
                    raise SeataRecoveryPendingError(
                        "forward execution is still running after cancellation",
                        xid=tx.xid,
                        operation="forward",
                    ) from None
                except Exception:
                    pass
                raise

    def _observe_forward(self, task):
        self._forward_tasks.discard(task)
        if not task.cancelled():
            error = task.exception()
            if error is not None:
                self.callback_error = error

    async def _execute_forward(self, tx, name, arguments, binding, branch_id, key, tags):
        result, failure = None, None
        token = forward_execution.set(tx)
        try:
            result = await self._invoke(binding, arguments)
            result_json = _json(result)
            if isinstance(result, Mapping) and result.get("isError") is True:
                failure = SeataToolDeniedError("MCP tool returned isError")
        except asyncio.CancelledError:
            raise
        except (SeataRecoveryPendingError, TimeoutError, ConnectionError) as exc:
            tx.abort(exc)
            raise SeataRecoveryPendingError(
                "tool physical outcome is unknown; no failed result was reported",
                xid=tx.xid,
                operation="forward",
            ) from exc
        except Exception as exc:
            failure = exc
            result_json = "null"
        finally:
            forward_execution.reset(token)
        post_request = pb.ToolPostExecuteRequest(
            xid=tx.xid,
            branch_id=branch_id,
            idempotency_key=key,
            execution_succeeded=failure is None,
            forward_result_json=result_json,
            error_message=str(failure or ""),
            output_taint_tags=tags,
        )
        await self._outbox_call(self._outbox.save_post, post_request)
        try:
            post = await self._rpc("ReportToolPostExecute", post_request)
            if not post.recorded:
                raise SeataError("daemon did not record the tool outcome")
            await self._outbox_call(self._outbox.acknowledge_post, tx.xid, key)
        except Exception as exc:
            tx.abort(exc)
            raise SeataRecoveryPendingError(
                "forward result is journaled but daemon acknowledgement is pending",
                xid=tx.xid,
                operation="post",
            ) from exc
        if failure is not None or post.trigger_immediate_rollback:
            failure = failure or SeataToolDeniedError(
                post.policy_violation_reason or "tool result requires rollback"
            )
            tx.abort(failure)
            raise failure
        return result

    async def register_security_claim(
        self, claim_id, bound_file_paths, *, branch_id=None, claim_type="validation"
    ):
        tx = self._require_transaction()
        producer = branch_id if branch_id is not None else tx.last_branch_id
        if not producer:
            raise ValueError("claim requires a completed producer branch")
        return await self._rpc(
            "RegisterSecurityClaim",
            pb.RegisterClaimRequest(
                xid=tx.xid,
                session_id=self.session_id,
                branch_id=producer,
                claim_id=claim_id,
                claim_type=claim_type,
                bound_file_paths=[os.path.realpath(os.fspath(path)) for path in bound_file_paths],
            ),
        )

    async def list_transactions(self, status_filter=""):
        await self.start()
        return await self._rpc(
            "ListTransactions", pb.ListTransactionsRequest(status_filter=status_filter)
        )

    async def close(self, *, force=False):
        async with self._close_lock:
            if self._close_task is None or self._close_task.done():
                if self._closed:
                    return
                self._closing = True
                self._close_task = asyncio.create_task(
                    self._close_and_resume(force=force), name="seata-client-shutdown"
                )
                # A caller may stop waiting while shutdown continues. Observe
                # any refusal/error without cancelling this resource owner.
                self._close_task.add_done_callback(
                    lambda task: None if task.cancelled() else task.exception()
                )
            shutdown = self._close_task
        await asyncio.shield(shutdown)

    async def _close_and_resume(self, *, force):
        try:
            await self._close(force=force)
        finally:
            if not self._closed:
                # A refused close keeps the same worker and received queue usable.
                self._closing = False

    async def _close(self, *, force):
        if self._closed:
            return
        if not force and any(not tx._terminal for tx in self._transactions.values()):
            raise SeataRecoveryPendingError(
                "client owns nonterminal transactions; recover them or explicitly close(force=True)",
                operation="close",
            )
        # Stop admitting physical callbacks before taking the task snapshot.
        # Receipt intake remains durable and existing executions can still
        # publish their result while this close waits for them to finish.
        self._closing = True
        # Allow known executions to finish and journal their exact outcome even
        # after a network disconnect. Never cancel them just to reconnect.
        tasks = [
            task
            for task in [*self._command_tasks.values(), *self._forward_tasks]
            if not task.done()
        ]
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=self.recovery_timeout)
            if pending:
                if not force:
                    raise SeataRecoveryPendingError(
                        "client still owns physical executions; keep it open for recovery",
                        operation="close",
                    )
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
        self._closed = True
        service_tasks = [task for task in (self._worker_task, self._post_task) if task is not None]
        for task in service_tasks:
            task.cancel()
        if service_tasks:
            await asyncio.gather(*service_tasks, return_exceptions=True)
        try:
            if self._channel is not None:
                await self._channel.close()
        finally:
            try:
                for xid in list(self._transaction_cleanups):
                    for cleanup in self._transaction_cleanups.pop(xid, []):
                        await self._call_python(cleanup)
            finally:
                if self._outbox is not None:
                    await self._outbox_call(self._outbox.close)

    aclose = close
