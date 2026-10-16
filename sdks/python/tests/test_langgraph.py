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

"""Exercise real LangGraph reducers/ToolNode against the real local daemon."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import pytest

try:
    from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
    from langchain_core.tools import tool
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolRuntime
    from langgraph.types import Command
except ImportError:
    pytest.skip("Install seata-agent[langgraph] to run these tests", allow_module_level=True)

from seata_agent import ToolSpec
from seata_agent.integrations.langgraph import SeataToolNode

pytestmark = pytest.mark.asyncio


@dataclass
class Dependencies:
    value: str


def graph_for(node):
    graph = StateGraph(MessagesState, context_schema=Dependencies)
    graph.add_node("tools", node)
    graph.add_edge(START, "tools")
    graph.add_edge("tools", END)
    return graph.compile()


def call(name, identifier, **args):
    return {"name": name, "args": args, "id": identifier, "type": "tool_call"}


async def test_real_toolnode_serializes_and_preserves_runtime(client):
    observed = []

    @tool
    async def inspect_runtime(label: str, runtime: ToolRuntime[Dependencies]) -> dict:
        """Inspect original graph state and its run-scoped dependencies."""
        observed.append(("start", label, runtime.tool_call_id, runtime.context.value))
        assert isinstance(runtime.state["messages"][-1], AIMessage)
        assert client.current_transaction is not None
        await asyncio.sleep(0.01)
        observed.append(("end", label, runtime.tool_call_id, runtime.context.value))
        return {"label": label}

    node = SeataToolNode(client, [inspect_runtime], {"inspect_runtime": ToolSpec(level=1)})
    messages = [
        HumanMessage("Inspect two values"),
        AIMessage(
            "",
            tool_calls=[
                call("inspect_runtime", "one", label="first"),
                call("inspect_runtime", "two", label="second"),
            ],
        ),
    ]
    result = await graph_for(node).ainvoke(
        {"messages": messages}, context=Dependencies("original-context")
    )
    assert [(phase, label) for phase, label, _, _ in observed] == [
        ("start", "first"),
        ("end", "first"),
        ("start", "second"),
        ("end", "second"),
    ]
    assert [value[2] for value in observed] == ["one", "one", "two", "two"]
    assert all(value[3] == "original-context" for value in observed)
    assert [
        message.tool_call_id for message in result["messages"] if isinstance(message, ToolMessage)
    ] == ["one", "two"]
    transactions = await client.list_transactions()
    assert [transaction.status for transaction in transactions.transactions] == ["COMMITTED"]


async def test_repeated_deferred_tool_keeps_each_original_runtime(client):
    calls = []

    @tool
    async def notify(label: str, runtime: ToolRuntime[Dependencies]) -> dict:
        """Record a local stand-in for an irreversible notification."""
        calls.append((label, runtime.tool_call_id, runtime.context.value))
        assert client.current_callback_command is not None
        return {"sent": label}

    node = SeataToolNode(client, [notify], {"notify": ToolSpec(level=5)})
    messages = [
        HumanMessage("Notify two recipients"),
        AIMessage(
            "",
            tool_calls=[
                call("notify", "first-call", label="first"),
                call("notify", "second-call", label="second"),
            ],
        ),
    ]
    result = await graph_for(node).ainvoke(
        {"messages": messages}, context=Dependencies("notify-context")
    )
    assert calls == [
        ("first", "first-call", "notify-context"),
        ("second", "second-call", "notify-context"),
    ]
    assert len([message for message in result["messages"] if isinstance(message, ToolMessage)]) == 2
    assert (await client.list_transactions()).transactions[0].status == "COMMITTED"


async def test_completed_rollback_replaces_graph_history_and_restores_files(client, daemon):
    workspace = daemon.dir / "langgraph-workspace"
    workspace.mkdir()
    config = workspace / "config.txt"
    config.write_text("before")
    late_calls = []

    @tool
    async def edit_config() -> dict:
        """Edit the local configuration within the sandbox branch."""
        config.write_text("after")
        return {"changed": True}

    @tool
    async def fail_step() -> str:
        """Fail the execution trajectory."""
        raise ValueError("deliberate graph failure")

    @tool
    async def late_step() -> str:
        """This queued tool must never execute after its sibling fails."""
        late_calls.append(True)
        return "unexpected"

    node = SeataToolNode(
        client,
        [edit_config, fail_step, late_step],
        {
            "edit_config": ToolSpec(level=4, workspace_dir=str(workspace)),
            "fail_step": ToolSpec(level=1),
            "late_step": ToolSpec(level=1),
        },
    )
    messages = [
        HumanMessage("Fix the configuration"),
        AIMessage(
            "",
            tool_calls=[
                call("edit_config", "edit"),
                call("fail_step", "fail"),
                call("late_step", "late"),
            ],
        ),
    ]
    result = await graph_for(node).ainvoke({"messages": messages}, context=Dependencies("rollback"))
    assert config.read_text() == "before"
    assert late_calls == []
    assert len(result["messages"]) == 2
    assert isinstance(result["messages"][0], HumanMessage)
    assert isinstance(result["messages"][1], SystemMessage)
    assert "seata_transaction_rewind" in result["messages"][1].content
    assert "deliberate graph failure" in result["messages"][1].content
    assert (await client.list_transactions()).transactions[0].status == "ROLLBACKED"


async def test_saga_callback_preserves_forward_runtime_and_json_payload(client):
    resources = {}
    compensated = []

    @tool
    async def create_resource(runtime: ToolRuntime[Dependencies]) -> dict:
        """Create a compensatable resource."""
        resources["resource-1"] = "created"
        return {"id": "resource-1"}

    @tool
    async def remove_resource(id: str, runtime: ToolRuntime[Dependencies]) -> dict:
        """Delete the exact created resource during deterministic compensation."""
        compensated.append((id, runtime.tool_call_id, runtime.context.value))
        resources.pop(id)
        return {"removed": id}

    @tool
    async def fail_step() -> str:
        """Force a Saga compensation."""
        raise RuntimeError("rollback Saga")

    node = SeataToolNode(
        client,
        [create_resource, fail_step],
        {
            "create_resource": ToolSpec(
                level=3,
                compensate_tool_name="remove_resource",
                compensate_arg_cel={"id": "forward_result.id"},
            ),
            "fail_step": ToolSpec(level=1),
        },
        callback_tools=[remove_resource],
    )
    messages = [
        HumanMessage("Create safely"),
        AIMessage(
            "", tool_calls=[call("create_resource", "create-1"), call("fail_step", "fail-2")]
        ),
    ]
    result = await graph_for(node).ainvoke(
        {"messages": messages}, context=Dependencies("original-saga-runtime")
    )
    assert resources == {}
    assert compensated == [("resource-1", "create-1", "original-saga-runtime")]
    assert isinstance(result["messages"][-1], SystemMessage)
    assert set(node.tools_by_name) == {"create_resource", "fail_step"}


async def test_unsupported_command_rolls_back_before_graph_state_update(client, daemon):
    workspace = daemon.dir / "command-workspace"
    workspace.mkdir()
    config = workspace / "config"
    config.write_text("before")

    @tool
    async def graph_command(runtime: ToolRuntime[Dependencies]) -> Command:
        """Return an unsupported graph mutation after a compensatable file edit."""
        config.write_text("after")
        return Command(
            update={"messages": [ToolMessage("unsafe update", tool_call_id=runtime.tool_call_id)]}
        )

    node = SeataToolNode(
        client, [graph_command], {"graph_command": ToolSpec(level=4, workspace_dir=str(workspace))}
    )
    result = await graph_for(node).ainvoke(
        {
            "messages": [
                HumanMessage("Keep graph state safe"),
                AIMessage("", tool_calls=[call("graph_command", "command-1")]),
            ]
        },
        context=Dependencies("command"),
    )
    assert config.read_text() == "before"
    assert len(result["messages"]) == 2
    assert isinstance(result["messages"][-1], SystemMessage)
    assert "Command/state-changing" in result["messages"][-1].content
    assert all(not isinstance(message, ToolMessage) for message in result["messages"])


async def test_toolnode_joins_existing_transaction_without_nesting(client):
    observed = []

    @tool
    async def inspect_xid() -> str:
        """Return the transaction that owns this tool call."""
        observed.append(client.current_transaction.xid)
        return "joined"

    node = SeataToolNode(client, [inspect_xid], {"inspect_xid": ToolSpec(level=1)})
    messages = [
        HumanMessage("Participate"),
        AIMessage("", tool_calls=[call("inspect_xid", "join")]),
    ]
    async with client.transaction(context_messages=messages, transaction_name="owner") as owner:
        result = await node.ainvoke({"messages": messages})
        assert client.current_transaction is owner
        assert observed == [owner.xid]
        assert isinstance(result["messages"][0], ToolMessage)
    assert len((await client.list_transactions()).transactions) == 1
