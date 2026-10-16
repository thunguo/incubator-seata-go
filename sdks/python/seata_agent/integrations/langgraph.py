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

"""Transactional LangGraph ToolNode with reducer-aware, typed rewind messages.

Use this async node in a StateGraph whose message key has the add_messages
reducer. Tools execute serially in their model-request order. Callback-only tools
can be supplied separately so compensation functions are not exposed to a model.
LangGraph Command-returning tools are unsupported: graph state updates cannot be
included in the daemon's external compensation contract.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Optional

try:
    from langchain_core.messages import AIMessage, RemoveMessage, SystemMessage, ToolMessage
    from langchain_core.runnables import RunnableConfig
    from langchain_core.tools import BaseTool
    from langgraph.graph.message import REMOVE_ALL_MESSAGES
    from langgraph.prebuilt import ToolNode
    from langgraph.runtime import Runtime
except ImportError as exc:
    raise ImportError("Install seata-agent[langgraph] to use the LangGraph integration") from exc

from ..decorators import ToolSpec
from ..errors import SeataError, SeataTransactionRolledBackError

if TYPE_CHECKING:
    from ..client import SeataAgentClient


def _payload(message: ToolMessage) -> Any:
    """Recover the JSON payload ToolNode encodes in a normal ToolMessage."""
    if not isinstance(message, ToolMessage):
        raise SeataError("LangGraph Command/state-changing tool returns are unsupported")
    if message.status == "error":
        raise SeataError(f"LangGraph tool returned an error: {message.content}")
    if isinstance(message.content, str):
        try:
            return json.loads(message.content)
        except (TypeError, ValueError):
            return message.content
    return message.content


def _message_content(value: Any) -> str | list:
    if isinstance(value, str):
        return value
    if isinstance(value, list) and all(isinstance(item, dict) and "type" in item for item in value):
        return value
    return json.dumps(value, ensure_ascii=False)


class SeataToolNode:
    """An async graph node that commits one model tool-call batch atomically.

    A caller-owned transaction is joined without nesting; rollback errors then
    propagate to that owner. Otherwise a completed physical rollback is returned
    as an add_messages reducer update containing the retained prefix and a typed
    SystemMessage. Pending recovery always propagates and preserves graph state.
    """

    def __init__(
        self,
        client: SeataAgentClient,
        tools: Sequence[BaseTool | Any],
        specs: Mapping[str, ToolSpec],
        *,
        callback_tools: Sequence[BaseTool | Any] = (),
        messages_key: str = "messages",
        transaction_name: str = "langgraph-tools",
        timeout_ms: int = 60000,
    ):
        if not messages_key:
            raise ValueError("messages_key must not be empty")
        self.client = client
        self.specs = dict(specs)
        self.messages_key = messages_key
        self.transaction_name = transaction_name
        self.timeout_ms = timeout_ms
        forward = ToolNode(list(tools), handle_tool_errors=False)
        callbacks = ToolNode(list(callback_tools), handle_tool_errors=False)
        self._forward_tools = dict(forward.tools_by_name)
        self._callback_tools = dict(callbacks.tools_by_name)
        if self._forward_tools.keys() & self._callback_tools.keys():
            raise ValueError("forward and callback tool names must be distinct")
        for name in self._forward_tools:
            if not isinstance(self.specs.get(name), ToolSpec):
                raise ValueError(f"ToolSpec is required for LangGraph tool {name!r}")
        self._all_tools = {**self._forward_tools, **self._callback_tools}

    @property
    def tools_by_name(self) -> dict[str, BaseTool]:
        """Only forward tools should be bound to the model."""
        return dict(self._forward_tools)

    async def __call__(self, state: dict, config: RunnableConfig, runtime: Runtime):
        return await self.ainvoke(state, config, runtime=runtime)

    async def ainvoke(
        self,
        state: Mapping[str, Any],
        config: Optional[RunnableConfig] = None,
        *,
        runtime: Optional[Runtime] = None,
    ) -> dict:
        if not isinstance(state, Mapping) or not isinstance(state.get(self.messages_key), list):
            raise TypeError("SeataToolNode requires graph state with a message list")
        messages = list(state[self.messages_key])
        checkpoint = next(
            (
                index
                for index in range(len(messages) - 1, -1, -1)
                if isinstance(messages[index], AIMessage)
            ),
            None,
        )
        if checkpoint is None or not messages[checkpoint].tool_calls:
            raise ValueError("SeataToolNode requires an AIMessage containing tool calls")

        # ToolNode's async implementation uses gather even with max_concurrency=1.
        # Keep ordering and prevent queued calls from running after a sibling fails.
        lock = asyncio.Lock()
        batch_failure: BaseException | None = None

        async def intercept(request, execute):
            nonlocal batch_failure
            async with lock:
                active = self.client.current_transaction
                if batch_failure is not None or active is None or active.aborted:
                    raise SeataError("LangGraph tool batch is already aborted") from batch_failure
                name = request.tool_call["name"]
                if name not in self._forward_tools:
                    batch_failure = SeataError(f"Unclassified LangGraph tool {name!r}")
                    raise batch_failure
                spec = self.specs[name]
                callbacks = {spec.before_probe_tool_name, spec.compensate_tool_name} - {""}
                for callback_name in callbacks:
                    callback_tool = self._all_tools.get(callback_name)
                    if callback_tool is None:
                        continue  # An explicitly registered SDK callback may supply it.

                    async def callback(args, target=callback_name, tool=callback_tool):
                        callback_request = request.override(
                            tool=tool,
                            tool_call={
                                **request.tool_call,
                                "name": target,
                                "args": dict(args),
                            },
                        )
                        return _payload(await execute(callback_request))

                    self.client.register_callback(callback_name, callback, takes_mapping=True)

                actual: list[ToolMessage] = []

                async def executor(args):
                    tool_request = request.override(
                        tool_call={**request.tool_call, "args": dict(args)}
                    )
                    result = await execute(tool_request)
                    value = _payload(result)  # Reject Commands before graph state is updated.
                    actual[:] = [result]
                    return value

                try:
                    value = await self.client.execute_tool(
                        name,
                        request.tool_call["args"],
                        spec,
                        executor=executor,
                        idempotency_key=f"langgraph:{request.tool_call['id']}",
                    )
                    if actual:
                        return actual[0]
                    return ToolMessage(
                        content=_message_content(value),
                        name=name,
                        tool_call_id=request.tool_call["id"],
                    )
                except BaseException as exc:
                    batch_failure = exc
                    raise

        node = ToolNode(
            list(self._all_tools.values()),
            handle_tool_errors=False,
            messages_key=self.messages_key,
            awrap_tool_call=intercept,
        )
        node_runtime = runtime if runtime is not None else Runtime()
        if self.client.current_transaction is not None:
            return await node.ainvoke(dict(state), config, runtime=node_runtime)
        try:
            async with self.client.transaction(
                context_messages=messages,
                context_message_index=checkpoint,
                rewind_message_factory=SystemMessage,
                transaction_name=self.transaction_name,
                timeout_ms=self.timeout_ms,
            ):
                result = await node.ainvoke(dict(state), config, runtime=node_runtime)
            return result
        except SeataTransactionRolledBackError:
            return {
                self.messages_key: [RemoveMessage(id=REMOVE_ALL_MESSAGES), *messages],
            }


SeataTransactionalToolNode = SeataToolNode
