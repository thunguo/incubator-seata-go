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

"""Retry agent reasoning only after durable environment and context rollback.

Unknown callback outcomes, commit decisions, cancellation and pending approval
never authorize a fresh attempt. The coordinator remains the authority for the
loop-breaker terminal state.
"""

from __future__ import annotations

import asyncio
import inspect
from functools import wraps

from .errors import (
    SeataLoopBreakerError,
    SeataRecoveryPendingError,
    SeataTransactionRolledBackError,
)
from .pb import agent_tx_pb2 as pb


def _validate(max_attempts, transaction_options):
    if type(max_attempts) is not int or not 1 <= max_attempts <= 1000:
        raise ValueError("max_attempts must be an integer between 1 and 1000")
    if transaction_options.get("swallow_rollback_exception"):
        raise ValueError("autoreplan requires rollback exceptions to remain observable")


def _arguments(agent_fn, context_messages):
    if not callable(agent_fn):
        raise TypeError("agent_fn must be callable")
    signature = inspect.signature(agent_fn)
    try:
        signature.bind(context_messages)
    except TypeError:
        try:
            signature.bind()
        except TypeError as exc:
            raise TypeError("agent_fn must accept the message list or no arguments") from exc
        return ()
    return (context_messages,)


def _cancelled(failure):
    task = asyncio.current_task()
    if task is not None and task.cancelling():
        return True
    # A scope can finish its required rollback before surfacing cancellation as
    # a rollback exception. Preserve even an explicitly raised CancelledError.
    pending = [failure]
    visited = set()
    while pending and len(visited) < 64:
        error = pending.pop()
        if error is None or id(error) in visited:
            continue
        if isinstance(error, asyncio.CancelledError):
            return True
        visited.add(id(error))
        pending.extend((error.__cause__, error.__context__))
    return False


async def run_with_autoreplan(
    client, agent_fn, context_messages, *, max_attempts=3, **transaction_options
):
    """Run fresh transactions against one caller-owned, rewound message list.

    ``agent_fn`` may take that list as one positional argument or take no
    arguments and capture it. All of its tools participate in the same attempt.
    The last rollback is raised if the configured attempt budget is exhausted.
    """
    _validate(max_attempts, transaction_options)
    if not isinstance(context_messages, list):
        raise TypeError("context_messages must be a mutable message list")
    arguments = _arguments(agent_fn, context_messages)
    for attempt in range(max_attempts):
        transaction = client.transaction(context_messages=context_messages, **transaction_options)
        try:
            async with transaction:
                result = await client._call_python(agent_fn, *arguments)
            return result
        except SeataTransactionRolledBackError as failure:
            if _cancelled(failure):
                raise asyncio.CancelledError() from failure
            if not (
                transaction._terminal
                and transaction.aborted
                and transaction.rewind_memory is not None
                and transaction.xid == failure.xid
            ):
                raise
            try:
                states = await client._rpc("ListTransactions", pb.ListTransactionsRequest())
            except Exception as exc:
                raise SeataRecoveryPendingError(
                    "cannot verify the terminal state before replanning",
                    xid=transaction.xid,
                    operation="autoreplan",
                ) from exc
            state = next(
                (item.status for item in states.transactions if item.xid == transaction.xid),
                "",
            )
            if state == "ABORTED_BY_LOOP_BREAKER":
                raise SeataLoopBreakerError(failure.rewind_memory) from failure
            if state != "ROLLBACKED":
                raise SeataRecoveryPendingError(
                    "rollback is not terminal; a new attempt was not started",
                    xid=transaction.xid,
                    operation="autoreplan",
                ) from failure
            if attempt + 1 == max_attempts:
                raise
    raise AssertionError("validated attempt budget must produce a result or exception")


def autoreplan(client, *, max_attempts=3, **transaction_options):
    """Decorate ``async def plan(context_messages, ...)`` with the retry scope.

    A uniquely supplied list argument is also accepted for functions that call
    their history parameter ``messages`` or ``history``. Other bound arguments
    keep their exact values across attempts; only the message list is rewound.
    """
    _validate(max_attempts, transaction_options)

    def decorate(function):
        signature = inspect.signature(function)

        @wraps(function)
        async def wrapped(*args, **kwargs):
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            if "context_messages" in bound.arguments:
                messages = bound.arguments["context_messages"]
            else:
                candidates = [
                    value for value in bound.arguments.values() if isinstance(value, list)
                ]
                if len(candidates) != 1:
                    raise ValueError(
                        "autoreplan needs a context_messages parameter or one list argument"
                    )
                messages = candidates[0]

            async def invoke():
                return await client._call_python(function, *bound.args, **bound.kwargs)

            return await run_with_autoreplan(
                client, invoke, messages, max_attempts=max_attempts, **transaction_options
            )

        return wrapped

    return decorate
