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

"""PydanticAI toolset and agent-run transactions with typed message rewind.

Only tool names present in ``specs`` are model-visible. Other wrapped tools may
serve as compensation or before-probe callbacks. Use transactional_run for an
owned transaction, or keep ``async with agent`` open around a caller-owned
``client.transaction`` and invoke agent.run directly.
"""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from contextlib import AsyncExitStack
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, TypeVar

try:
    from pydantic_ai import (
        ApprovalRequired,
        CallDeferred,
        ModelRetry,
        RunContext,
        ToolFailed,
        capture_run_messages,
    )
    from pydantic_ai.messages import ModelRequest, SystemPromptPart
    from pydantic_ai.toolsets import ToolsetTool, WrapperToolset
except ImportError as exc:
    raise ImportError("Install seata-agent[pydantic-ai] to use PydanticAI integration") from exc

from ..decorators import SideEffectLevel, ToolSpec
from ..errors import SeataError, SeataRecoveryPendingError

if TYPE_CHECKING:
    from ..client import SeataAgentClient


DepsT = TypeVar("DepsT")


def rewind_message(xml: str) -> ModelRequest:
    return ModelRequest(parts=[SystemPromptPart(content=xml)])


async def _validate_callback_args(tool: ToolsetTool, args: Mapping, ctx: RunContext) -> dict:
    validated = tool.args_validator.validate_python(dict(args), context=ctx.validation_context)
    if tool.args_validator_func is not None:
        result = tool.args_validator_func(ctx, **validated)
        if inspect.isawaitable(result):
            await result
    return validated


@dataclass
class SeataToolset(WrapperToolset[DepsT]):
    """Classify tools while delegating execution with their original RunContext.

    This remains a dataclass because WrapperToolset creates per-run replacements
    with dataclasses.replace. The wrapper never opens an independent transaction.
    """

    client: SeataAgentClient
    specs: Mapping[str, ToolSpec]

    def __post_init__(self):
        self.specs = dict(self.specs)
        if any(not isinstance(spec, ToolSpec) for spec in self.specs.values()):
            raise TypeError("PydanticAI tools require ToolSpec values")

    async def get_tools(self, ctx: RunContext[DepsT]) -> dict[str, ToolsetTool[DepsT]]:
        available = await super().get_tools(ctx)
        return {
            name: replace(tool, tool_def=replace(tool.tool_def, sequential=True))
            for name, tool in available.items()
            if name in self.specs
        }

    async def call_tool(
        self, name: str, tool_args: dict[str, Any], ctx: RunContext[DepsT], tool: ToolsetTool[DepsT]
    ) -> Any:
        active = self.client.current_transaction
        if active is None:
            raise SeataError("PydanticAI tools require transactional_run or client.transaction")
        if active.aborted:
            raise SeataError("PydanticAI transaction has already been aborted") from active.failure
        spec = self.specs.get(name)
        if spec is None:
            raise SeataError(f"Unclassified PydanticAI tool {name!r}")
        available = await self.wrapped.get_tools(ctx)
        for callback_name in {spec.before_probe_tool_name, spec.compensate_tool_name} - {""}:
            callback_tool = available.get(callback_name)
            if callback_tool is None:
                continue  # A stateless, explicitly registered SDK callback may supply it.
            callback_ctx = replace(ctx, tool_name=callback_name)

            async def callback(
                args, target=callback_name, target_tool=callback_tool, run=callback_ctx
            ):
                validated = await _validate_callback_args(target_tool, args, run)
                return await self.wrapped.call_tool(target, validated, run, target_tool)

            self.client.register_callback(callback_name, callback, takes_mapping=True)

        async def executor(args):
            # Deferred confirmation reconstructs JSON args after the model run.
            # Revalidate the same schema to restore typed models before delegation.
            validated = tool.args_validator.validate_python(
                dict(args), context=ctx.validation_context
            )
            if spec.level == SideEffectLevel.L3_DEFERRED_TCC:
                validated = await _validate_callback_args(tool, validated, ctx)
            try:
                return await self.wrapped.call_tool(name, validated, ctx, tool)
            except (ModelRetry, ToolFailed, ApprovalRequired, CallDeferred) as exc:
                # These exceptions are consumed as framework control flow. They
                # must not resume a model loop after the physical branch aborted.
                raise SeataError(
                    "PydanticAI tool requested framework retry/defer/failure; "
                    "abort the transaction and replan"
                ) from exc

        key = f"pydantic:{ctx.run_id}:{ctx.tool_call_id}" if ctx.tool_call_id else None
        return await self.client.execute_tool(
            name, tool_args, spec, executor=executor, idempotency_key=key
        )


async def transactional_run(
    agent,
    client: SeataAgentClient,
    user_prompt=None,
    *,
    context_messages: list,
    transaction_name: str = "pydantic-agent",
    timeout_ms: int = 60000,
    **run_kwargs,
):
    """Run an actual agent with resource lifetime covering deferred commit.

    The caller's history is updated before committing, so a confirmed rollback
    can atomically truncate the new trajectory and append a typed ModelRequest.
    Pending outcomes retain the complete typed history for explicit recovery.
    """
    if client.current_transaction is not None:
        raise SeataError(
            "transactional_run cannot nest inside an active transaction; keep async with agent "
            "around your own client.transaction and call agent.run directly"
        )
    if not isinstance(context_messages, list):
        raise TypeError("context_messages must be a mutable list")
    if "message_history" in run_kwargs:
        raise ValueError("pass message history through context_messages")
    if "conversation" in run_kwargs:
        raise ValueError("Conversation-managed history is unsupported; pass context_messages")
    checkpoint = len(context_messages)
    async with AsyncExitStack() as resources:
        await resources.enter_async_context(agent)
        # Agent.__aenter__ covers constructor toolsets; per-run additions have
        # their own resource lifetime and must remain open until after commit too.
        for toolset in run_kwargs.get("toolsets") or ():
            await resources.enter_async_context(toolset)
        transaction = client.transaction(
            context_messages=context_messages,
            context_message_index=checkpoint,
            rewind_message_factory=rewind_message,
            transaction_name=transaction_name,
            timeout_ms=timeout_ms,
        )
        try:
            async with transaction:
                # Public capture records typed partial messages even if the
                # framework run fails. Publish them before transaction exit so
                # pending rollback retains the actual trajectory for recovery.
                with capture_run_messages() as run_messages:
                    try:
                        result = await agent.run(
                            user_prompt, message_history=context_messages, **run_kwargs
                        )
                    finally:
                        if run_messages:
                            context_messages[:] = run_messages
        except SeataRecoveryPendingError:
            # An unresolved physical callback still owns these toolset resources.
            # Transfer them to the client instead of closing them on exception.
            # Explicit recover_transaction proves a terminal outcome and releases
            # the resource lease; no background model run or rewind is started.
            retained = resources.pop_all()
            client.register_transaction_cleanup(transaction.xid, retained.aclose)
            raise
        return result
