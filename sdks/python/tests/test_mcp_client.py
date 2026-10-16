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

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta

import anyio
import pytest
from mcp import ClientSession
from mcp.server import Server
from mcp.shared.exceptions import McpError
from mcp.shared.memory import create_client_server_memory_streams
from mcp.types import (
    AudioContent,
    CallToolResult,
    EmbeddedResource,
    ImageContent,
    ResourceLink,
    TextContent,
    TextResourceContents,
    Tool,
)

from seata_agent import (
    SeataError,
    SeataRecoveryPendingError,
    SeataTransactionRolledBackError,
    SideEffectLevel,
    ToolSpec,
)
from seata_agent.integrations.mcp_client import (
    TransactionalMCPClient,
    UnclassifiedMCPToolError,
)


@asynccontextmanager
async def upstream_session(provider="provider"):
    """Use the official MCP server, wire streams, and initialized ClientSession."""
    server = Server("transaction-integration-fixture")
    calls = []
    resources = {}

    @server.list_tools()
    async def list_tools():
        return [
            Tool(name=name, inputSchema={"type": "object"})
            for name in ("create", "delete", "probe", "send", "fail", "read", "unclassified")
        ]

    @server.call_tool()
    async def call_tool(name, arguments):
        meta = server.request_context.meta
        calls.append(
            {
                "name": name,
                "arguments": dict(arguments),
                "meta": meta.model_dump(by_alias=True) if meta is not None else {},
            }
        )
        if name == "create":
            resources[arguments["id"]] = provider
        elif name == "delete":
            resources.pop(arguments["id"], None)
        if name == "probe":
            return CallToolResult(
                content=[TextContent(type="text", text="before")],
                structuredContent={"previous": 0},
            )
        return CallToolResult(
            content=[
                TextContent(type="text", text=provider),
                ImageContent(type="image", data="AA==", mimeType="image/png"),
                AudioContent(type="audio", data="AA==", mimeType="audio/wav"),
                EmbeddedResource(
                    type="resource",
                    resource=TextResourceContents(
                        uri="memory://fixture/item", mimeType="text/plain", text="embedded"
                    ),
                ),
                ResourceLink(
                    type="resource_link", uri="https://example.invalid/artifact", name="artifact"
                ),
            ],
            structuredContent={"id": arguments.get("id"), "provider": provider},
            isError=name == "fail",
            _meta={"provider": provider},
        )

    async with create_client_server_memory_streams() as (client_streams, server_streams):
        async with anyio.create_task_group() as tasks:
            tasks.start_soon(
                server.run, *server_streams, server.create_initialization_options()
            )
            async with ClientSession(*client_streams) as session:
                await session.initialize()
                yield session, calls, resources
            tasks.cancel_scope.cancel()


def classifications():
    return {
        "create": ToolSpec(
            SideEffectLevel.L2_SAGA_API,
            compensate_tool_name="delete",
            compensate_arg_cel={"id": "forward_result.structuredContent.id"},
            before_probe_tool_name="probe",
            before_probe_arg_cel={"id": "forward_args.id"},
            resource_id_extractor_cel="forward_result.structuredContent.id",
        ),
        "send": ToolSpec(SideEffectLevel.L3_DEFERRED_TCC),
        "fail": ToolSpec(SideEffectLevel.L0_READ_ONLY),
        "read": ToolSpec(SideEffectLevel.L0_READ_ONLY),
    }


async def test_mcp_discovery_classification_and_complete_result_commit(client):
    async with upstream_session() as (session, calls, resources):
        adapter = TransactionalMCPClient(session, client, classifications())
        listed = await adapter.list_tools()
        assert {tool.name for tool in listed.tools} == {"create", "send", "fail", "read"}
        with pytest.raises(UnclassifiedMCPToolError):
            await adapter.call_tool("unclassified", {})
        with pytest.raises(SeataError, match="transaction"):
            await adapter.call_tool("create", {"id": "outside"})
        assert calls == []
        async with client.transaction():
            result = await adapter.call_tool("create", {"id": "one"}, idempotency_key="stable")
            cached = await adapter.call_tool("create", {"id": "one"}, idempotency_key="stable")
            assert isinstance(result, CallToolResult)
            assert {part.type for part in result.content} == {
                "text", "image", "audio", "resource", "resource_link"
            }
            assert result.structuredContent == {"id": "one", "provider": "provider"}
            assert result.meta == {"provider": "provider"}
            assert cached.model_dump(mode="json", by_alias=True) == result.model_dump(
                mode="json", by_alias=True
            )
        assert resources == {"one": "provider"}
        assert [call["name"] for call in calls] == ["probe", "create"]
        assert calls[0]["meta"]["seata/command_id"].startswith("seata-agent:before_probe:")


async def test_mcp_is_error_rolls_back_real_daemon_and_compensates_scoped_upstream(client):
    history = [{"role": "user", "content": "keep"}]
    async with upstream_session() as (session, calls, resources):
        adapter = TransactionalMCPClient(session, client, classifications())
        with pytest.raises(SeataTransactionRolledBackError) as failed:
            async with client.transaction(context_messages=history):
                await adapter.call_tool("create", {"id": "one"})
                history.append({"role": "assistant", "content": "discard after rollback"})
                await adapter.call_tool("fail", {"id": "failed"})
        assert resources == {}
        assert [call["name"] for call in calls] == ["probe", "create", "fail", "delete"]
        command = calls[-1]["meta"]
        assert command["seata/xid"] == failed.value.xid
        assert command["seata/command_id"].startswith("seata-agent:compensate:")
        assert history[0] == {"role": "user", "content": "keep"}
        assert "discard after rollback" not in str(history)


async def test_mcp_l3_receipt_stages_until_commit_and_never_runs_on_cancel(client):
    async with upstream_session() as (session, calls, _):
        adapter = TransactionalMCPClient(session, client, classifications())
        async with client.transaction():
            staged = await adapter.call_tool("send", {"id": "message"})
            assert isinstance(staged, CallToolResult)
            assert staged.structuredContent["status"] == "STAGED"
            assert calls == []
        assert [call["name"] for call in calls] == ["send"]
        assert calls[0]["meta"]["seata/command_id"].startswith("seata-agent:confirm:")
        with pytest.raises(SeataTransactionRolledBackError):
            async with client.transaction():
                await adapter.call_tool("send", {"id": "cancelled-message"})
                assert len(calls) == 1
                raise RuntimeError("cancel staged message")
        assert len(calls) == 1


async def test_mcp_same_tool_names_on_concurrent_upstreams_keep_xid_scoped_callbacks(client):
    async with upstream_session("first") as (first, first_calls, first_resources):
        async with upstream_session("second") as (second, second_calls, second_resources):
            adapters = [
                TransactionalMCPClient(first, client, classifications()),
                TransactionalMCPClient(second, client, classifications()),
            ]
            reached = [asyncio.Event(), asyncio.Event()]

            async def run(index):
                async with client.transaction():
                    await adapters[index].call_tool("create", {"id": f"owned-{index}"})
                    reached[index].set()
                    await reached[1 - index].wait()
                    raise RuntimeError("rollback this upstream only")

            results = await asyncio.gather(run(0), run(1), return_exceptions=True)
            assert all(isinstance(result, SeataTransactionRolledBackError) for result in results)
            assert first_resources == second_resources == {}
            assert first_calls[-1]["name"] == second_calls[-1]["name"] == "delete"
            assert first_calls[-1]["arguments"] == {"id": "owned-0"}
            assert second_calls[-1]["arguments"] == {"id": "owned-1"}
            assert first_calls[-1]["meta"]["seata/xid"] != second_calls[-1]["meta"]["seata/xid"]


@asynccontextmanager
async def uncertain_upstream(mode):
    """Produce a real effect before the official SDK loses or rejects its result."""
    server = Server("uncertain-outcome-fixture")
    effects = []
    undo_calls = []

    @server.list_tools()
    async def list_tools():
        return [
            Tool(
                name="effect",
                inputSchema={"type": "object"},
                outputSchema={"type": "object", "required": ["receipt"]}
                if mode == "schema"
                else None,
            ),
            Tool(name="undo", inputSchema={"type": "object"}),
        ]

    @server.call_tool()
    async def call_tool(name, arguments):
        if name == "undo":
            undo_calls.append(arguments)
            return CallToolResult(content=[])
        effects.append(arguments)
        if mode == "timeout":
            await anyio.sleep_forever()
        elif mode == "disconnect":
            await server_streams[1].aclose()
            await anyio.sleep_forever()
        return CallToolResult(content=[], structuredContent={"unexpected": True})

    async with create_client_server_memory_streams() as (client_streams, server_streams):
        async with anyio.create_task_group() as tasks:
            tasks.start_soon(
                server.run, *server_streams, server.create_initialization_options()
            )
            async with ClientSession(
                *client_streams, read_timeout_seconds=timedelta(milliseconds=100)
            ) as session:
                await session.initialize()
                yield session, effects, undo_calls
            tasks.cancel_scope.cancel()


@pytest.mark.parametrize("mode", ["timeout", "disconnect", "schema"])
@pytest.mark.parametrize("deferred", [False, True], ids=["forward", "callback"])
async def test_mcp_official_errors_preserve_unknown_physical_outcome(client, mode, deferred):
    client.recovery_timeout = 0.25
    history = [{"role": "user", "content": "preserve this history"}]
    async with uncertain_upstream(mode) as (session, effects, undo_calls):
        spec = (
            ToolSpec(SideEffectLevel.L3_DEFERRED_TCC)
            if deferred
            else ToolSpec(
                SideEffectLevel.L2_SAGA_API,
                compensate_tool_name="undo",
                compensate_arg_cel={"id": "forward_args.id"},
                resource_id_extractor_cel="forward_args.id",
            )
        )
        adapter = TransactionalMCPClient(session, client, {"effect": spec})
        with pytest.raises(SeataRecoveryPendingError):
            async with client.transaction(context_messages=history) as tx:
                await adapter.call_tool("effect", {"id": "already-executed"})
        assert effects == [{"id": "already-executed"}]
        assert undo_calls == []
        assert history == [{"role": "user", "content": "preserve this history"}]
        assert tx.rewind_memory is None and not tx._terminal
        assert client._outbox.pending_posts() == []
        if deferred:
            assert tx.commit_pending
            commands = client._outbox.executing_commands(client.session_id)
            assert len(commands) == 1 and commands[0].xid == tx.xid
            assert client._outbox.pending_receipts(client.session_id) == []
            error = client.callback_error
        else:
            error = tx.failure
        assert isinstance(error, SeataRecoveryPendingError)
        cause = error.__cause__
        if mode == "schema":
            assert isinstance(cause, RuntimeError) and "structured content" in str(cause)
        else:
            assert isinstance(cause, McpError)
            assert cause.error.code == (408 if mode == "timeout" else -32000)
