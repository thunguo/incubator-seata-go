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

"""Real PydanticAI agent runs and toolset resources, without model network calls."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import pytest

try:
    from pydantic import BaseModel
    from pydantic_ai import (
        Agent,
        ApprovalRequired,
        CallDeferred,
        ModelRetry,
        RunContext,
        ToolFailed,
    )
    from pydantic_ai.messages import (
        ModelRequest,
        ModelResponse,
        SystemPromptPart,
        TextPart,
        ToolCallPart,
        UserPromptPart,
    )
    from pydantic_ai.models.function import FunctionModel
    from pydantic_ai.models.test import TestModel
    from pydantic_ai.toolsets import FunctionToolset
except ImportError:
    pytest.skip("Install seata-agent[pydantic-ai] to run these tests", allow_module_level=True)

from seata_agent import (
    SeataError,
    SeataRecoveryPendingError,
    SeataTransactionRolledBackError,
    ToolSpec,
)
from seata_agent.integrations.pydantic_ai import SeataToolset, transactional_run

pytestmark = pytest.mark.asyncio


@dataclass
class Dependencies:
    value: str


class Notification(BaseModel):
    value: int


async def test_actual_agent_preserves_runcontext_and_typed_history(client):
    toolset = FunctionToolset()
    observed = []
    dependency = Dependencies("original-dependency")

    @toolset.tool
    def inspect_context(ctx: RunContext[Dependencies], value: int) -> str:
        """Inspect a validated integer and the original injected dependency."""
        assert ctx.deps is dependency
        observed.append((ctx.run_id, ctx.tool_call_id, value))
        return ctx.deps.value

    wrapped = SeataToolset(toolset, client, {"inspect_context": ToolSpec(level=1)})
    agent = Agent(TestModel(), toolsets=[wrapped])
    history = []
    result = await transactional_run(
        agent, client, "Inspect context", context_messages=history, deps=dependency
    )
    assert "original-dependency" in result.output
    assert len(observed) == 1 and observed[0][0] and observed[0][1]
    assert isinstance(observed[0][2], int)
    assert history == result.all_messages()
    assert all(isinstance(message, (ModelRequest, ModelResponse)) for message in history)
    assert (await client.list_transactions()).transactions[0].status == "COMMITTED"


async def test_model_retry_aborts_once_and_restores_typed_history(client, daemon):
    workspace = daemon.dir / "pydantic-workspace"
    workspace.mkdir()
    config = workspace / "config"
    config.write_text("before")
    calls = []
    toolset = FunctionToolset()

    @toolset.tool_plain
    def edit_config() -> dict:
        """Edit a file whose before image is owned by the daemon."""
        calls.append("edit")
        config.write_text("after")
        return {"edited": True}

    @toolset.tool_plain
    def fail_step() -> str:
        """Request a model retry after the transaction has already produced effects."""
        calls.append("fail")
        raise ModelRetry("Do not retry under this transaction")

    @toolset.tool_plain
    def late_step() -> str:
        """This later tool must not run after the failed tool."""
        calls.append("late")
        return "unexpected"

    wrapped = SeataToolset(
        toolset,
        client,
        {
            "edit_config": ToolSpec(level=4, workspace_dir=str(workspace)),
            "fail_step": ToolSpec(level=1),
            "late_step": ToolSpec(level=1),
        },
    )
    model_calls = []

    def model(messages, info):
        model_calls.append(True)
        if len(model_calls) != 1:
            raise AssertionError("A model must not retry after this tool transaction aborts")
        return ModelResponse(
            parts=[
                ToolCallPart("edit_config", {}, tool_call_id="edit"),
                ToolCallPart("fail_step", {}, tool_call_id="fail"),
                ToolCallPart("late_step", {}, tool_call_id="late"),
            ]
        )

    agent = Agent(FunctionModel(model), toolsets=[wrapped])
    prefix = [
        ModelRequest(parts=[UserPromptPart("previous task")]),
        ModelResponse(parts=[TextPart("previous answer")]),
    ]
    history = list(prefix)
    with pytest.raises(SeataTransactionRolledBackError) as failure:
        await transactional_run(agent, client, "Edit safely", context_messages=history)
    assert calls == ["edit", "fail"], failure.value.rewind_memory.abort_reason
    assert len(model_calls) == 1
    assert config.read_text() == "before"
    assert history[:2] == prefix
    assert len(history) == 3
    assert isinstance(history[-1], ModelRequest)
    assert isinstance(history[-1].parts[0], SystemPromptPart)
    assert "seata_transaction_rewind" in history[-1].parts[0].content
    assert (await client.list_transactions()).transactions[0].status == "ROLLBACKED"


async def test_deferred_same_name_calls_keep_resources_and_individual_context(client):
    class ResourceToolset(FunctionToolset):
        entered = 0

        async def __aenter__(self):
            self.entered += 1
            return await super().__aenter__()

        async def __aexit__(self, *args):
            try:
                return await super().__aexit__(*args)
            finally:
                self.entered -= 1

    toolset = ResourceToolset()
    calls = []
    dependency = Dependencies("deferred-context")

    @toolset.tool
    def notify(ctx: RunContext[Dependencies], payload: Notification) -> Notification:
        """Execute only when its staged branch is confirmed."""
        assert isinstance(payload, Notification)
        assert toolset.entered > 0
        assert ctx.deps is dependency
        assert client.current_callback_command is not None
        calls.append((payload.value, ctx.tool_call_id))
        return payload

    model_calls = []

    def model(messages, info):
        model_calls.append(True)
        if len(model_calls) == 1:
            assert [tool.name for tool in info.function_tools] == ["notify"]
            return ModelResponse(
                parts=[
                    ToolCallPart("notify", {"payload": {"value": 1}}, tool_call_id="first-notify"),
                    ToolCallPart("notify", {"payload": {"value": 2}}, tool_call_id="second-notify"),
                ]
            )
        return ModelResponse(parts=[TextPart("Notifications staged")])

    wrapped = SeataToolset(toolset, client, {"notify": ToolSpec(level=5)})
    agent = Agent(FunctionModel(model), toolsets=[wrapped])
    history = []
    result = await transactional_run(
        agent, client, "Notify two recipients", context_messages=history, deps=dependency
    )
    assert result.output == "Notifications staged"
    assert calls == [(1, "first-notify"), (2, "second-notify")]
    assert toolset.entered == 0
    assert len(model_calls) == 2
    assert history == result.all_messages()


async def test_saga_probe_and_compensation_keep_original_runcontext(client):
    toolset = FunctionToolset()
    dependency = Dependencies("saga-dependency")
    state = {"quota": 10}
    callbacks = []

    @toolset.tool
    def probe_quota(ctx: RunContext[Dependencies], account: str) -> dict:
        """Capture the account quota before the forward mutation."""
        assert ctx.deps is dependency
        callbacks.append(("probe", ctx.tool_call_id, ctx.tool_name))
        return {"quota": state["quota"]}

    @toolset.tool
    def update_quota(ctx: RunContext[Dependencies], account: str, quota: int) -> dict:
        """Mutate a compensatable quota."""
        assert ctx.deps is dependency
        state["quota"] = quota
        return {"account": account}

    @toolset.tool
    def restore_quota(ctx: RunContext[Dependencies], account: str, quota: int) -> dict:
        """Restore the exact before image using the original dependency."""
        assert ctx.deps is dependency
        callbacks.append(("restore", ctx.tool_call_id, ctx.tool_name))
        state["quota"] = quota
        return {"restored": quota}

    @toolset.tool_plain
    def fail_step() -> str:
        """Abort the transaction after the quota changed."""
        raise ValueError("restore the quota")

    def model(messages, info):
        assert {tool.name for tool in info.function_tools} == {"update_quota", "fail_step"}
        return ModelResponse(
            parts=[
                ToolCallPart(
                    "update_quota", {"account": "customer", "quota": 3}, tool_call_id="quota-change"
                ),
                ToolCallPart("fail_step", {}, tool_call_id="failure"),
            ]
        )

    wrapped = SeataToolset(
        toolset,
        client,
        {
            "update_quota": ToolSpec(
                level=3,
                before_probe_tool_name="probe_quota",
                before_probe_arg_cel={"account": "forward_args.account"},
                compensate_tool_name="restore_quota",
                compensate_arg_cel={
                    "account": "forward_args.account",
                    "quota": "before_image.quota",
                },
            ),
            "fail_step": ToolSpec(level=1),
        },
    )
    history = []
    with pytest.raises(SeataTransactionRolledBackError):
        await transactional_run(
            Agent(FunctionModel(model), toolsets=[wrapped]),
            client,
            "Update quota",
            context_messages=history,
            deps=dependency,
        )
    assert state == {"quota": 10}
    assert callbacks == [
        ("probe", "quota-change", "probe_quota"),
        ("restore", "quota-change", "restore_quota"),
    ]
    assert isinstance(history[-1].parts[0], SystemPromptPart)


async def test_toolset_requires_owner_and_run_helper_rejects_nested_lifetime(client):
    toolset = FunctionToolset()

    @toolset.tool_plain
    def inspect_value() -> str:
        """Return one harmless value."""
        return "value"

    agent = Agent(
        TestModel(), toolsets=[SeataToolset(toolset, client, {"inspect_value": ToolSpec(level=1)})]
    )
    with pytest.raises(SeataError, match="require transactional_run"):
        await agent.run("No transaction")
    history = []
    async with client.transaction(context_messages=history):
        with pytest.raises(SeataError, match="cannot nest"):
            await transactional_run(agent, client, "Nested run", context_messages=history)
    assert len((await client.list_transactions()).transactions) == 1


@pytest.mark.parametrize("control", ["failed", "approval", "deferred"])
async def test_framework_control_exceptions_abort_without_model_continuation(client, control):
    toolset = FunctionToolset()
    model_calls = []

    @toolset.tool_plain
    def controlled_failure() -> str:
        """Raise control flow that Pydantic would otherwise consume internally."""
        if control == "failed":
            raise ToolFailed("failed tool")
        if control == "approval":
            raise ApprovalRequired()
        raise CallDeferred()

    def model(messages, info):
        model_calls.append(True)
        assert len(model_calls) == 1, "Do not continue a model loop after physical abort"
        return ModelResponse(parts=[ToolCallPart("controlled_failure", {}, tool_call_id="control")])

    agent = Agent(
        FunctionModel(model),
        toolsets=[SeataToolset(toolset, client, {"controlled_failure": ToolSpec(level=1)})],
    )
    history = []
    with pytest.raises(SeataTransactionRolledBackError):
        await transactional_run(agent, client, "Abort control flow", context_messages=history)
    assert len(model_calls) == 1
    assert isinstance(history[-1].parts[0], SystemPromptPart)
    assert (await client.list_transactions()).transactions[0].status == "ROLLBACKED"


async def test_pending_commit_retains_agent_resources_until_explicit_recovery(client):
    class ResourceToolset(FunctionToolset):
        entered = 0

        async def __aenter__(self):
            self.entered += 1
            return await super().__aenter__()

        async def __aexit__(self, *args):
            try:
                return await super().__aexit__(*args)
            finally:
                self.entered -= 1

    toolset = ResourceToolset()
    release = asyncio.Event()
    completed = asyncio.Event()
    calls = []

    @toolset.tool_plain
    async def slow_notification() -> dict:
        """Hold an actual callback open past the daemon's callback timeout."""
        calls.append("started")
        assert toolset.entered > 0
        await release.wait()
        assert toolset.entered > 0, "Pending recovery must retain provider resources"
        completed.set()
        return {"sent": True}

    agent = Agent(
        TestModel(),
        toolsets=[SeataToolset(toolset, client, {"slow_notification": ToolSpec(level=5)})],
    )
    history = []
    original_timeout = client.recovery_timeout
    client.recovery_timeout = 0.1
    try:
        with pytest.raises(SeataRecoveryPendingError) as pending:
            await transactional_run(
                agent, client, "Wait for notification", context_messages=history
            )
        assert pending.value.xid
        assert toolset.entered > 0
        assert history and all(isinstance(m, (ModelRequest, ModelResponse)) for m in history)
        assert all(
            not isinstance(part, SystemPromptPart)
            for message in history
            if isinstance(message, ModelRequest)
            for part in message.parts
        )
        saved_history = list(history)
        release.set()
        await asyncio.wait_for(completed.wait(), 2)
        client.recovery_timeout = 3
        await client.recover_transaction(pending.value.xid)
        assert toolset.entered == 0
        assert history == saved_history
        assert calls == ["started"], "Explicit recovery must not repeat the physical callback"
        assert (await client.list_transactions()).transactions[0].status == "COMMITTED"
    finally:
        release.set()
        client.recovery_timeout = original_timeout


async def test_pending_rollback_preserves_partial_typed_history_until_recovery(client):
    class ResourceToolset(FunctionToolset):
        entered = 0

        async def __aenter__(self):
            self.entered += 1
            return await super().__aenter__()

        async def __aexit__(self, *args):
            try:
                return await super().__aexit__(*args)
            finally:
                self.entered -= 1

    toolset = ResourceToolset()
    resources = []
    release = asyncio.Event()
    completed = asyncio.Event()
    compensations = []

    @toolset.tool_plain
    def create_resource() -> dict:
        """Create a resource whose compensation will remain pending."""
        resources.append("resource-1")
        return {"id": "resource-1"}

    @toolset.tool_plain
    async def remove_resource(resource_id: str) -> dict:
        """Wait for provider availability while retaining the toolset resource."""
        compensations.append(resource_id)
        assert toolset.entered > 0
        await release.wait()
        assert toolset.entered > 0
        resources.remove(resource_id)
        completed.set()
        return {"removed": resource_id}

    @toolset.tool_plain
    def fail_step() -> str:
        """Abort after creating the resource."""
        raise ValueError("trigger compensation")

    def model(messages, info):
        return ModelResponse(
            parts=[
                ToolCallPart("create_resource", {}, tool_call_id="create"),
                ToolCallPart("fail_step", {}, tool_call_id="fail"),
            ]
        )

    wrapped = SeataToolset(
        toolset,
        client,
        {
            "create_resource": ToolSpec(
                level=3,
                compensate_tool_name="remove_resource",
                compensate_arg_cel={"resource_id": "forward_result.id"},
            ),
            "fail_step": ToolSpec(level=1),
        },
    )
    agent = Agent(FunctionModel(model), toolsets=[wrapped])
    history = []
    original_timeout = client.recovery_timeout
    client.recovery_timeout = 0.1
    try:
        with pytest.raises(SeataRecoveryPendingError) as pending:
            await transactional_run(agent, client, "Create then abort", context_messages=history)
        assert pending.value.operation == "rollback"
        assert resources == ["resource-1"]
        assert toolset.entered > 0
        assert any(
            isinstance(message, ModelResponse)
            and any(isinstance(part, ToolCallPart) for part in message.parts)
            for message in history
        ), "Pending rollback retains typed model tool calls from the failed run"
        assert all(
            not isinstance(part, SystemPromptPart)
            for message in history
            if isinstance(message, ModelRequest)
            for part in message.parts
        )
        release.set()
        await asyncio.wait_for(completed.wait(), 2)
        client.recovery_timeout = 3
        await client.recover_transaction(pending.value.xid)
        assert resources == []
        assert compensations == ["resource-1"]
        assert toolset.entered == 0
        assert len(history) == 1
        assert isinstance(history[0], ModelRequest)
        assert isinstance(history[0].parts[0], SystemPromptPart)
        assert "seata_transaction_rewind" in history[0].parts[0].content
        assert (await client.list_transactions()).transactions[0].status == "ROLLBACKED"
    finally:
        release.set()
        client.recovery_timeout = original_timeout
