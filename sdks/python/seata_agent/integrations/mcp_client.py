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

"""Transaction interception for the official MCP 1.x ClientSession."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

try:
    from mcp import ClientSession
    from mcp.types import CallToolResult, ListToolsResult, TextContent
except ImportError as error:
    raise ImportError("MCP integration requires the seata-agent[mcp] extra") from error

from ..decorators import SideEffectLevel, ToolSpec
from ..errors import SeataError, SeataRecoveryPendingError, SeataToolDeniedError

if TYPE_CHECKING:
    from ..client import SeataAgentClient


class UnclassifiedMCPToolError(SeataToolDeniedError):
    """A tool has no explicit, locally configured side-effect classification."""


class TransactionalMCPClient:
    """Wrap an initialized official MCP session with explicit transaction policies.

    The upstream session remains caller-owned and must outlive pending commit or
    rollback recovery. Callback executors are scoped to each transaction XID, so
    concurrent sessions exposing the same tool names cannot steal compensation.
    """

    def __init__(
        self,
        session: ClientSession,
        client: SeataAgentClient,
        tools: Mapping[str, ToolSpec],
    ):
        if not isinstance(session, ClientSession):
            raise TypeError("MCP integration requires an official mcp.ClientSession")
        if not tools or any(not isinstance(name, str) or not name for name in tools):
            raise ValueError("MCP tools require nonempty explicit tool classifications")
        if any(not isinstance(spec, ToolSpec) for spec in tools.values()):
            raise TypeError("every MCP tool classification must be a ToolSpec")
        self.session = session
        self.client = client
        self.tools = dict(tools)
        self._executors: dict[str, Any] = {}

    async def list_tools(self, cursor: str | None = None) -> ListToolsResult:
        """Preserve discovery metadata and pagination while hiding unknown tools."""
        result = await self.session.list_tools(cursor=cursor)
        return result.model_copy(
            update={"tools": [tool for tool in result.tools if tool.name in self.tools]}
        )

    def _executor(self, name: str):
        if name in self._executors:
            return self._executors[name]

        async def execute(arguments: Mapping[str, Any]) -> dict[str, Any]:
            command = getattr(self.client, "current_callback_command", None)
            meta: dict[str, Any] = {}
            if command is not None:
                meta = {
                    "seata/command_id": command.command_id,
                    "seata/xid": command.xid,
                    "seata/branch_id": command.branch_id,
                }
            else:
                transaction = self.client.current_transaction
                if transaction is not None:
                    meta = {
                        "seata/xid": transaction.xid,
                        "seata/branch_id": transaction.last_branch_id,
                    }
            try:
                result = await self.session.call_tool(name, dict(arguments), meta=meta or None)
                # Public serialization retains text, image, audio, embedded resources,
                # links, structuredContent, and provider _meta without unwrapping.
                payload = result.model_dump(mode="json", by_alias=True, exclude_none=True)
            except Exception as exc:
                # ClientSession wraps transport closure/timeouts in McpError,
                # and validates output after a provider may have produced its
                # effect. Neither an exception nor a JSON-RPC error establishes
                # that execution failed. Only an actual result can do that.
                raise SeataRecoveryPendingError(
                    "MCP tool outcome is unresolved after an upstream transport or result error"
                ) from exc
            status = payload.get("status")
            if (
                isinstance(status, str) and status in {"input_required", "input-required"}
            ) or "task" in payload:
                raise SeataRecoveryPendingError(
                    "MCP asynchronous/input_required physical outcome is unsupported and unresolved"
                )
            return payload

        self._executors[name] = execute
        return execute

    def _bind_callbacks(self, xid: str, spec: ToolSpec) -> None:
        for name in (spec.compensate_tool_name, spec.before_probe_tool_name):
            if name:
                self.client.register_callback(
                    name, self._executor(name), takes_mapping=True, xid=xid
                )

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        idempotency_key: str | None = None,
        output_taint_tags: Iterable[str] = (),
    ) -> CallToolResult:
        """Execute a classified tool, staging L3 until the transaction commits."""
        spec = self.tools.get(name)
        if spec is None:
            raise UnclassifiedMCPToolError(f"MCP tool {name!r} has no explicit ToolSpec")
        transaction = self.client.current_transaction
        if transaction is None:
            raise SeataError("MCP tools require an active client.transaction context")
        self._bind_callbacks(transaction.xid, spec)
        tags = tuple(dict.fromkeys((*spec.taint_tags, *output_taint_tags)))
        result = await self.client.execute_tool(
            name,
            dict(arguments or {}),
            spec,
            executor=self._executor(name),
            idempotency_key=idempotency_key,
            output_taint_tags=tags,
        )
        if isinstance(result, CallToolResult):
            return result
        if spec.level == SideEffectLevel.L3_DEFERRED_TCC and (
            not isinstance(result, Mapping) or "content" not in result
        ):
            receipt = dict(result) if isinstance(result, Mapping) else {"receipt": result}
            return CallToolResult(
                content=[TextContent(type="text", text=json.dumps(receipt, ensure_ascii=False))],
                structuredContent=receipt,
            )
        return CallToolResult.model_validate(result)


SeataMCPClient = TransactionalMCPClient
