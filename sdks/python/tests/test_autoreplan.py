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

"""Autoreplan against real gRPC, callback streams and durable transaction state."""

import asyncio

import pytest

from seata_agent import SeataRecoveryPendingError, SeataTransactionRolledBackError, SideEffectLevel
from seata_agent.autoreplan import autoreplan, run_with_autoreplan
from seata_agent.pb import agent_tx_pb2 as pb


async def test_autoreplan_decorator_preserves_arguments_and_rewinds(client):
    calls = []
    history = [{"role": "user", "content": "finish the deployment"}]

    @client.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def validate(attempt):
        calls.append(attempt)
        if attempt == 1:
            raise ValueError("change the release strategy")
        return {"ok": True}

    @autoreplan(client, max_attempts=3)
    async def plan(context_messages, region="local"):
        attempt = len(calls) + 1
        if attempt == 2:
            assert len(context_messages) == 2
            assert "seata_transaction_rewind" in context_messages[-1]["content"]
        context_messages.append({"role": "assistant", "content": f"attempt {attempt}"})
        await validate(attempt)
        return region

    assert await plan(history, region="isolated") == "isolated"
    assert calls == [1, 2]
    assert history[-1]["content"] == "attempt 2"
    assert all(item["content"] != "attempt 1" for item in history)


async def test_autoreplan_does_not_retry_unknown_physical_commit(client, tmp_path):
    client.recovery_timeout = 0.2
    deliveries = tmp_path / "physical-deliveries.txt"
    attempts = []
    history = []

    @client.tool(level=SideEffectLevel.L3_DEFERRED_TCC)
    async def submit():
        with deliveries.open("a") as output:
            output.write("submitted\n")
        raise TimeoutError("provider acknowledgement was lost after submit")

    async def plan(messages):
        attempts.append(1)
        await submit()
        messages.append({"role": "assistant", "content": "submission pending"})

    with pytest.raises(SeataRecoveryPendingError):
        await run_with_autoreplan(client, plan, history, max_attempts=3)
    assert attempts == [1]
    assert deliveries.read_text() == "submitted\n"
    assert history == [{"role": "assistant", "content": "submission pending"}]
    states = await client.stub.ListTransactions(pb.ListTransactionsRequest())
    assert len(states.transactions) == 1
    assert states.transactions[0].status in ("COMMITTING", "COMMIT_RETRYING")


async def test_autoreplan_exhaustion_keeps_last_real_rewind(client):
    attempts = []
    history = []

    @client.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def failure(strategy):
        attempts.append(strategy)
        raise ValueError("known failed attempt")

    async def plan():
        await failure(len(attempts))

    with pytest.raises(SeataTransactionRolledBackError) as raised:
        await run_with_autoreplan(client, plan, history, max_attempts=2)
    assert attempts == [0, 1]
    assert raised.value.rewind_memory.xid
    assert all(item["role"] == "system" for item in history)


async def test_autoreplan_validates_before_creating_transactions(client):
    before = await client.stub.ListTransactions(pb.ListTransactionsRequest())

    async def plan(messages):
        return messages

    for invalid in (0, -1, True, 1.5, 1001):
        with pytest.raises(ValueError):
            await run_with_autoreplan(client, plan, [], max_attempts=invalid)
    with pytest.raises(ValueError):
        await run_with_autoreplan(client, plan, [], swallow_rollback_exception=True)
    with pytest.raises(TypeError):
        await run_with_autoreplan(client, plan, None)
    after = await client.stub.ListTransactions(pb.ListTransactionsRequest())
    assert len(before.transactions) == len(after.transactions)


@pytest.mark.parametrize("cancel_task", [True, False], ids=["caller-cancel", "explicit-cancel"])
async def test_autoreplan_preserves_cancellation_after_real_rollback(client, cancel_task):
    began = asyncio.Event()
    attempts = []
    history = []

    async def plan(messages):
        attempts.append(len(attempts) + 1)
        messages.append({"role": "assistant", "content": "cancelled plan"})
        began.set()
        if len(attempts) > 1:
            return "unexpected replan"
        if cancel_task:
            await asyncio.Event().wait()
        raise asyncio.CancelledError("planner cancelled")

    task = asyncio.create_task(run_with_autoreplan(client, plan, history, max_attempts=3))
    try:
        await asyncio.wait_for(began.wait(), 5)
        if cancel_task:
            task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert attempts == [1]
        states = await client.stub.ListTransactions(pb.ListTransactionsRequest())
        assert len(states.transactions) == 1
        assert states.transactions[0].status == "ROLLBACKED"
        assert len(history) == 1
        assert history[0]["role"] == "system"
        assert "seata_transaction_rewind" in history[0]["content"]
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_autoreplan_named_none_does_not_rewind_a_business_list(client):
    before = await client.stub.ListTransactions(pb.ListTransactionsRequest())
    items = ["sku-123", "sku-456"]
    executions = []

    @autoreplan(client)
    async def plan(items, *, context_messages=None):
        executions.append(items)
        raise ValueError("should fail validation before executing the plan")

    with pytest.raises(TypeError, match="mutable message list"):
        await plan(items)
    with pytest.raises(TypeError, match="mutable message list"):
        await plan(items, context_messages=None)
    assert items == ["sku-123", "sku-456"]
    assert executions == []
    after = await client.stub.ListTransactions(pb.ListTransactionsRequest())
    assert len(after.transactions) == len(before.transactions)
