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

import inspect

import pytest

from seata_agent import (
    SeataAgentClient,
    SeataRecoveryPendingError,
    SeataTransactionRolledBackError,
    SideEffectLevel,
    ToolSpec,
)
from seata_agent.auto_cel import infer_compensation


def test_signature_inference_aliases_defaults_and_full_contexts():
    def forward(name):
        raise AssertionError("inference must not execute functions")

    def undo(
        vm_id, /, region="default", *args, result=None, forward_args=None, before_image=None, **kw
    ):
        raise AssertionError("inference must not execute functions")

    inferred = infer_compensation(forward, undo)
    assert set(inferred.compensate_arg_cel) == {
        "vm_id",
        "region",
        "result",
        "forward_args",
        "before_image",
    }
    identity = inferred.compensate_arg_cel["vm_id"]
    assert (
        identity.index("forward_result")
        < identity.index("before_image")
        < identity.index("forward_args")
    )
    assert 'forward_result["id"]' in identity
    assert '"default"' in inferred.compensate_arg_cel["region"]
    assert inferred.compensate_arg_cel["result"] == "forward_result"
    assert inferred.compensate_arg_cel["forward_args"] == "forward_args"
    assert inferred.compensate_arg_cel["before_image"] == "before_image"
    assert inferred.resource_id_extractor_cel.startswith("string(")
    assert not identity.endswith("null)")


def test_explicit_cel_has_priority_and_unsupported_defaults_fail_early():
    def forward():
        pass

    sentinel = object()

    def undo(id, adapter=sentinel):
        pass

    with pytest.raises(ValueError, match="JSON values"):
        infer_compensation(forward, undo)
    inferred = infer_compensation(
        forward,
        undo,
        arg_overrides={"id": 'forward_result["custom"]', "adapter": '"manual"'},
        resource_id_extractor_cel='"explicit-id"',
    )
    assert inferred.compensate_arg_cel == {"id": 'forward_result["custom"]', "adapter": '"manual"'}
    assert inferred.resource_id_extractor_cel == '"explicit-id"'


async def test_decoration_registers_stable_callbacks_without_connecting(tmp_path, monkeypatch):
    client = SeataAgentClient(auto_start=False, journal_path=tmp_path / "not-created.sqlite")

    async def no_io(*args, **kwargs):
        raise AssertionError("decoration must not connect or invoke callbacks")

    monkeypatch.setattr(client, "start", no_io)

    async def undo(vm_id, region="default"):
        return {"id": vm_id, "region": region}

    async def create(region):
        return {"id": "real", "region": region}

    first = client.tool(create, level=SideEffectLevel.L2_SAGA_API, compensate_fn=undo)
    second = client.tool(create, level=SideEffectLevel.L2_SAGA_API, compensate_fn=undo)
    spec = first.__seata_tool_spec__
    assert spec.compensate_tool_name == second.__seata_tool_spec__.compensate_tool_name
    assert spec.compensate_tool_name.startswith("__seata_comp_")
    binding = client._callbacks[spec.compensate_tool_name]
    assert await binding.function({"vm_id": "vm"}) == {"id": "vm", "region": "default"}
    with pytest.raises(TypeError):
        await binding.function({})
    assert inspect.iscoroutinefunction(first)
    assert not tmp_path.joinpath("not-created.sqlite").exists()
    assert client._channel is None


def test_compensation_collision_and_explicit_spec_backcompat(tmp_path):
    client = SeataAgentClient(auto_start=False, journal_path=tmp_path / "journal")

    def undo(id):
        return id

    def other(id):
        return id

    def create():
        return {"id": "real"}

    explicit = ToolSpec(
        SideEffectLevel.L2_SAGA_API,
        compensate_tool_name="delete_owned",
        compensate_arg_cel={"id": '"manual"'},
        resource_id_extractor_cel='"manual-resource"',
    )
    decorated = client.tool(create, spec=explicit, compensate_fn=undo)
    assert decorated.__seata_tool_spec__ == explicit
    assert decorated.__seata_execute_async__ is not None
    with pytest.raises(ValueError, match="collision"):
        client.tool(create, spec=explicit, compensate_fn=other)
    with pytest.raises(ValueError, match="ToolSpec or"):
        client.tool(create, spec=explicit, level=3)
    assert client.tool(create, spec=ToolSpec(1)).__seata_tool_spec__.level == 1


async def test_inferred_cel_real_daemon_result_before_args_and_numeric_resource(client, daemon):
    effects = daemon.dir / "numeric-resource"
    received = []

    async def probe():
        return {"restored": "before-value", "region": "before-region"}

    client.register_callback("read_before", probe)

    async def undo(
        vm_id,
        /,
        region="default",
        *,
        restored="fallback",
        result=None,
        forward_args=None,
        before_image=None,
    ):
        received.append((vm_id, region, restored, result, forward_args, before_image))
        effects.unlink()
        return {"deleted": vm_id}

    @client.tool(
        level=SideEffectLevel.L2_SAGA_API,
        compensate_fn=undo,
        before_probe_tool_name="read_before",
    )
    async def create(region):
        effects.write_text("allocated")
        return {"id": 42, "region": "provider-region"}

    with pytest.raises(SeataTransactionRolledBackError) as rolled:
        async with client.transaction():
            assert await create("argument-region") == {"id": 42, "region": "provider-region"}
            raise ValueError("force resource rollback")
    assert not effects.exists()
    assert len(received) == 1
    assert received[0] == (
        42,
        "provider-region",
        "before-value",
        {"id": 42, "region": "provider-region"},
        {"region": "argument-region"},
        {"restored": "before-value", "region": "before-region"},
    )
    assert list(rolled.value.rewind_memory.invalidated_resource_ids) == ["42"]


async def test_inferred_cel_real_daemon_honors_absent_python_defaults(client):
    received = []

    async def undo(id, region="default", enabled=True, tags=None):
        received.append((id, region, enabled, tags))
        return {"deleted": id}

    @client.tool(level=SideEffectLevel.L2_SAGA_API, compensate_fn=undo)
    async def create():
        return {"id": "no-optional-fields"}

    with pytest.raises(SeataTransactionRolledBackError):
        async with client.transaction():
            await create()
            raise ValueError("roll back")
    assert received == [("no-optional-fields", "default", True, None)]


async def test_required_missing_value_fails_closed_before_compensation_dispatch(client):
    received = []
    client.recovery_timeout = 0.3

    async def undo(id, required_missing):
        received.append((id, required_missing))

    @client.tool(level=SideEffectLevel.L2_SAGA_API, compensate_fn=undo)
    async def create():
        return {"id": "known-resource"}

    with pytest.raises(SeataRecoveryPendingError, match="rollback is pending"):
        async with client.transaction():
            await create()
            raise ValueError("cannot infer required compensation data")
    assert received == []


async def test_context_only_compensation_without_resource_id_is_valid(client):
    received = []

    async def undo(result, forward_args, before_image):
        received.append((result, forward_args, before_image))
        return {"undone": True}

    @client.tool(level=SideEffectLevel.L2_SAGA_API, compensate_fn=undo)
    async def create(count):
        return {"ok": True}

    with pytest.raises(SeataTransactionRolledBackError) as rolled:
        async with client.transaction():
            assert await create(2) == {"ok": True}
            raise ValueError("restore batch state")
    assert received == [({"ok": True}, {"count": 2}, {})]
    assert list(rolled.value.rewind_memory.invalidated_resource_ids) == []


async def test_tool_registered_in_transaction_retains_compensation_when_reused(client):
    received = []

    async def undo(id):
        received.append(id)
        return {"deleted": id}

    async def create(name):
        return {"id": name}

    async with client.transaction():
        wrapped = client.tool(create, level=SideEffectLevel.L2_SAGA_API, compensate_fn=undo)
        await wrapped("committed")
    with pytest.raises(SeataTransactionRolledBackError):
        async with client.transaction():
            await wrapped("rolled-back")
            raise ValueError("roll back second use")
    assert received == ["rolled-back"]
