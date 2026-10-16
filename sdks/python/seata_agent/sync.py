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

"""Synchronous transaction scopes on an owned, bounded background event loop."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import threading
from dataclasses import dataclass

from .context import active_transaction
from .errors import SeataError

sync_scope = contextvars.ContextVar("seata_sync_scope", default=None)
_runners_lock = threading.Lock()


def _require_sync_caller():
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return
    raise SeataError("sync_transaction cannot block an active event loop; use async with")


class _LoopRunner:
    def __init__(self):
        self.ready = threading.Event()
        self.loop = None
        self.scope_lock = threading.Lock()
        self.thread = threading.Thread(target=self._serve, name="seata-sync-loop", daemon=True)
        self.thread.start()
        if not self.ready.wait(5):
            raise SeataError("synchronous transaction loop did not start")

    def _serve(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.ready.set()
        try:
            self.loop.run_forever()
        finally:
            self.loop.run_until_complete(self.loop.shutdown_asyncgens())
            self.loop.run_until_complete(self.loop.shutdown_default_executor())
            self.loop.close()

    def submit(self, factory):
        async def invoke():
            return await factory()

        return asyncio.run_coroutine_threadsafe(invoke(), self.loop)

    def stop(self):
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        if self.thread.is_alive():
            raise SeataError("synchronous transaction loop did not stop")


@dataclass
class _Command:
    factory: object
    result: concurrent.futures.Future
    exit_args: tuple | None = None


class SyncTransaction:
    """Keep entry, tool calls and exit in the same asyncio task/context.

    A terminal scope closes its transport and stops its thread. If physical
    recovery is pending, its callback worker remains alive; close_sync() can
    explicitly join or force-close that retained owner.
    """

    def __init__(self, client, **options):
        self.client = client
        self.transaction = client.transaction(**options)
        self.runner = None
        self.commands = None
        self.task = None
        self.active = False
        self._transaction_token = self._scope_token = None

    async def _serve(self, entered):
        self.commands = asyncio.Queue()
        try:
            await self.transaction.__aenter__()
        except BaseException as error:
            try:
                if (
                    self.client._loop is asyncio.get_running_loop()
                    and not self.client._transactions
                ):
                    await self.client.close()
            finally:
                entered.set_exception(error)
            return
        entered.set_result(self.transaction)
        try:
            while True:
                command = await self.commands.get()
                try:
                    if command.exit_args is not None:
                        result = await self.transaction.__aexit__(*command.exit_args)
                    else:
                        result = await command.factory()
                except BaseException as error:
                    command.result.set_exception(error)
                else:
                    command.result.set_result(result)
                if command.exit_args is not None:
                    break
        finally:
            if not any(not tx._terminal for tx in self.client._transactions.values()):
                await self.client.close()

    def __enter__(self):
        _require_sync_caller()
        if active_transaction.get() is not None:
            raise SeataError("nested transactions require participation in the existing context")
        with _runners_lock:
            runner = self.client._sync_runner
            if runner is None or not runner.thread.is_alive():
                runner = self.client._sync_runner = _LoopRunner()
            if not runner.scope_lock.acquire(blocking=False):
                raise SeataError("a synchronous transaction is already active on this client")
        self.runner = runner
        entered = concurrent.futures.Future()
        self.task = runner.submit(lambda: self._serve(entered))
        try:
            transaction = entered.result()
        except BaseException:
            try:
                self.task.result()
            finally:
                with _runners_lock:
                    if self.client._closed or self.client._loop is not runner.loop:
                        runner.stop()
                        self.client._sync_runner = None
                    runner.scope_lock.release()
            raise
        self.active = True
        self._transaction_token = active_transaction.set(transaction)
        self._scope_token = sync_scope.set(self)
        return transaction

    def call(self, factory):
        if not self.active:
            raise SeataError("synchronous transaction scope has ended")
        result = concurrent.futures.Future()
        self.runner.loop.call_soon_threadsafe(self.commands.put_nowait, _Command(factory, result))
        return result.result()

    def __exit__(self, exc_type, error, traceback):
        result = concurrent.futures.Future()
        try:
            self.runner.loop.call_soon_threadsafe(
                self.commands.put_nowait,
                _Command(None, result, (exc_type, error, traceback)),
            )
            try:
                return result.result()
            finally:
                self.task.result()
        finally:
            self.active = False
            active_transaction.reset(self._transaction_token)
            sync_scope.reset(self._scope_token)
            with _runners_lock:
                if self.client._closed:
                    self.runner.stop()
                    self.client._sync_runner = None
                self.runner.scope_lock.release()


def close_sync(client, *, force=False):
    _require_sync_caller()
    if sync_scope.get() is not None:
        raise SeataError("leave the synchronous transaction before closing its client")
    with _runners_lock:
        runner = client._sync_runner
        if runner is None:
            if client._loop is not None and not client._closed:
                raise SeataError("close an async client on its owning event loop")
            return
        if not runner.scope_lock.acquire(blocking=False):
            raise SeataError("leave the active synchronous transaction before closing its client")
    try:
        return runner.submit(lambda: client.close(force=force)).result()
    finally:
        with _runners_lock:
            if client._closed:
                runner.stop()
                client._sync_runner = None
            runner.scope_lock.release()
