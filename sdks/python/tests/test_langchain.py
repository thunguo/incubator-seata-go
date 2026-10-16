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

"""Real StructuredTool dispatch and filesystem rollback through the SDK daemon."""

from __future__ import annotations

import asyncio
import gc
import inspect
import threading
import warnings
from typing import Annotated

import pytest

pytest.importorskip("langchain_core")

from langchain_core.messages import ToolMessage
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field, ValidationError

from seata_agent import (
    SeataAgentClient,
    SeataError,
    SeataTransactionRolledBackError,
    SideEffectLevel,
)
from seata_agent.integrations.langchain import as_langchain_tool


async def test_ainvoke_sync_and_async_cow_tools_executes_and_restores(client, daemon):
    workspace = daemon.dir / "langchain-cow"
    workspace.mkdir()
    config = workspace / "config.txt"
    config.write_text("before")
    calls = []
    loop_thread = threading.get_ident()

    @as_langchain_tool
    @client.tool(level=SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace))
    def write_config(value: str) -> dict:
        """Write the actual local configuration synchronously."""
        calls.append(("sync", threading.get_ident()))
        config.write_text(value)
        return {"written": config.read_text()}

    @as_langchain_tool
    @client.tool(level=SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace))
    async def append_config(value: str) -> dict:
        """Append to the actual local configuration asynchronously."""
        await asyncio.sleep(0)
        calls.append(("async", threading.get_ident()))
        config.write_text(config.read_text() + value)
        return {"written": config.read_text()}

    assert isinstance(write_config, StructuredTool) and write_config.coroutine is not None
    assert write_config.name == "write_config" and write_config.args["value"]["type"] == "string"
    with pytest.raises(SeataTransactionRolledBackError):
        async with client.transaction():
            result = await write_config.ainvoke({"value": "sync"})
            assert result == {"written": "sync"} and not inspect.isawaitable(result)
            message = await append_config.ainvoke(
                {
                    "type": "tool_call",
                    "id": "append-call",
                    "name": "append_config",
                    "args": {"value": "+async"},
                }
            )
            assert isinstance(message, ToolMessage) and message.tool_call_id == "append-call"
            assert "sync+async" in message.content and "coroutine" not in message.content
            assert config.read_text() == "sync+async"
            raise ValueError("force rollback after actual LangChain calls")
    assert config.read_text() == "before"
    assert len(calls) == 2 and calls[0][1] != loop_thread and calls[1][1] == loop_thread
    assert (await client.list_transactions()).transactions[0].status == "ROLLBACKED"


async def test_accidental_invoke_under_async_owner_fails_without_coroutine_leak(client):
    calls = []

    @as_langchain_tool
    @client.tool(level=SideEffectLevel.L0_READ_ONLY)
    def lookup(value: str) -> dict:
        """Return one validated value."""
        calls.append(value)
        return {"value": value}

    with warnings.catch_warnings(record=True) as captured:
        warnings.simplefilter("always")
        with pytest.raises(SeataError, match="ainvoke"):
            lookup.invoke({"value": "outside"})
        async with client.transaction():
            with pytest.raises(SeataError, match="ainvoke"):
                lookup.invoke({"value": "wrong-dispatch"})
            assert await lookup.ainvoke({"value": "awaited"}) == {"value": "awaited"}
        gc.collect()
    assert calls == ["awaited"]
    assert not any("never awaited" in str(item.message) for item in captured)


def test_invoke_supports_sync_scope_for_sync_and_async_tools(daemon):
    client = SeataAgentClient(
        socket_path=daemon.socket_path,
        auto_start=False,
        journal_path=daemon.dir / "sync-langchain.sqlite",
    )
    workspace = daemon.dir / "langchain-sync"
    workspace.mkdir()
    path = workspace / "value.txt"
    path.write_text("before")

    @as_langchain_tool
    @client.tool(level=SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace))
    def write_sync(value: str) -> dict:
        """Write a value from a synchronous physical function."""
        path.write_text(value)
        return {"value": value}

    @as_langchain_tool
    @client.tool(level=SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace))
    async def write_async(value: str) -> dict:
        """Write a value from an asynchronous physical function."""
        path.write_text(value)
        return {"value": value}

    try:
        with pytest.raises(SeataTransactionRolledBackError):
            with client.sync_transaction():
                assert write_sync.invoke({"value": "sync"}) == {"value": "sync"}
                assert path.read_text() == "sync"
                assert write_async.invoke({"value": "async"}) == {"value": "async"}
                assert path.read_text() == "async"
                raise ValueError("restore both actual writes")
        assert path.read_text() == "before"
    finally:
        client.close_sync(force=True)


class Arguments(BaseModel):
    value: int = Field(ge=1, le=4)


async def test_explicit_schema_and_original_annotated_constraints_are_preserved(client):
    @client.tool(level=SideEffectLevel.L0_READ_ONLY, name="physical_lookup")
    def original(value: Annotated[int, Field(ge=1, le=4)]) -> dict:
        """Read a bounded value from the provider."""
        return {"value": value}

    inferred = as_langchain_tool(original)
    assert inferred.name == "physical_lookup"
    assert inferred.description == "Read a bounded value from the provider."
    assert inferred.args["value"]["minimum"] == 1 and inferred.args["value"]["maximum"] == 4
    explicit = as_langchain_tool(
        original,
        name="public_lookup",
        description="Explicit public description.",
        args_schema=Arguments,
        return_direct=True,
    )
    assert explicit.name == "public_lookup" and explicit.args_schema is Arguments
    assert explicit.description == "Explicit public description." and explicit.return_direct
    async with client.transaction():
        with pytest.raises(ValidationError):
            await inferred.ainvoke({"value": 0})
        assert await inferred.ainvoke({"value": 2}) == {"value": 2}
        assert await explicit.ainvoke({"value": 3}) == {"value": 3}


def test_adapter_requires_sdk_classification():
    def plain(value: str):
        """An unclassified function is not silently exposed."""
        return value

    with pytest.raises(TypeError, match="SDK @client.tool"):
        as_langchain_tool(plain)
