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
import json
from dataclasses import dataclass, field
from typing import NotRequired, Required, TypedDict

import pytest
from pydantic import BaseModel, ConfigDict, Field

from seata_agent import SeataAgentClient, SideEffectLevel
from seata_agent.schema_mock import SchemaMockError, make_schema_mock, schema_mock_for_function


@dataclass
class Order:
    id: str
    status: str = "queued"


class Detail(BaseModel):
    model_config = ConfigDict(extra="forbid")
    receipt_id: str


class Receipt(BaseModel):
    model_config = ConfigDict(extra="forbid")
    transfer_id: str
    detail: Detail
    status: str = "queued"


class Audit(TypedDict, total=False):
    id: Required[str]
    transfer_id: Required[str]
    note: NotRequired[str]


@dataclass
class Envelope:
    receipt: Receipt
    audit: Audit


@dataclass
class Defaults:
    id: str = ""
    amount: int = 0
    tags: tuple[str, ...] = ("queued",)
    detail: Detail | None = None


def staged(schema, branch_id=12):
    return json.loads(schema.receipt_json.replace("{{branch_id}}", str(branch_id)))


def test_models_nested_typeddict_and_defaults_are_real_types():
    schema = make_schema_mock(Envelope)
    value = schema.restore_staged(staged(schema))
    assert isinstance(value, Envelope) and isinstance(value.receipt, Receipt)
    assert isinstance(value.receipt.detail, Detail)
    assert value.receipt.transfer_id == "__seata_ref://branch_12/$.receipt.transfer_id"
    assert value.receipt.detail.receipt_id == "__seata_ref://branch_12/$.receipt.detail.receipt_id"
    assert value.receipt.status == "queued"
    assert value.audit == {
        "id": "__seata_ref://branch_12/$.audit.id",
        "transfer_id": "__seata_ref://branch_12/$.audit.transfer_id",
    }
    assert make_schema_mock(dict) is None
    assert make_schema_mock(str) is None
    with pytest.raises(SchemaMockError, match="daemon staged"):
        schema.restore_staged({"id": "physical"})


def test_numeric_ids_constraints_factories_and_unsupported_fields_fail_honestly():
    @dataclass
    class Numeric:
        id: int = 0

    @dataclass
    class Amount:
        id: str
        amount: int

    class Constrained(BaseModel):
        id: str = Field(max_length=8)

    class Factory(BaseModel):
        id: str
        status: str = Field(default_factory=lambda: "must-not-run")

    calls = []

    @dataclass
    class DataclassFactory:
        id: str
        children: list = field(default_factory=lambda: calls.append("bad"))

    for model in (Numeric, Amount, Constrained, Factory, DataclassFactory):
        with pytest.raises(SchemaMockError):
            make_schema_mock(model)
    assert calls == []


def test_declared_defaults_and_explicit_mock_have_priority(tmp_path):
    schema = make_schema_mock(Defaults)
    value = schema.restore_staged(staged(schema))
    assert value == Defaults("__seata_ref://branch_12/$.id", 0, ("queued",), None)
    assert isinstance(value.tags, tuple)
    client = SeataAgentClient(auto_start=False, journal_path=tmp_path / "journal")

    async def numeric_result() -> int:
        return 1

    custom = '{"id":"custom-staged"}'
    wrapped = client.tool(numeric_result, level=5, custom_mock_receipt_json=custom)
    assert wrapped.__seata_tool_spec__.custom_mock_receipt_json == custom
    assert wrapped.__seata_return_transform__ is None


def test_typing_extensions_typeddict_is_supported_without_a_required_dependency():
    extensions = pytest.importorskip("typing_extensions")
    schema_type = extensions.TypedDict(
        "ExtensionReceipt", {"id": extensions.Required[str], "note": extensions.NotRequired[str]}
    )
    schema = make_schema_mock(schema_type)
    assert schema.restore_staged(staged(schema)) == {"id": "__seata_ref://branch_12/$.id"}


def test_return_annotation_closure_and_no_constructor_during_registration(tmp_path):
    calls = []

    @dataclass
    class Local:
        id: str

        def __post_init__(self):
            calls.append(self.id)

    async def forward() -> Local:
        return Local("physical")

    schema = schema_mock_for_function(forward)
    assert calls == []
    value = schema.restore_staged(staged(schema))
    assert isinstance(value, Local) and calls == ["__seata_ref://branch_12/$.id"]
    client = SeataAgentClient(auto_start=False, journal_path=tmp_path / "journal")
    wrapped = client.tool(forward, level=5)
    assert inspect.iscoroutinefunction(wrapped)
    assert client._channel is None and not tmp_path.joinpath("journal").exists()
    assert wrapped.__seata_return_transform__ is not None
    assert "{{branch_id}}" in wrapped.__seata_tool_spec__.custom_mock_receipt_json


async def test_real_daemon_typed_l3_chain_is_staged_then_resolves_once(client, daemon):
    calls = []
    delivered = daemon.dir / "typed-delivery"

    @client.tool(level=SideEffectLevel.L3_DEFERRED_TCC)
    async def create_order() -> Order:
        calls.append("create")
        return Order("order-real", "settled")

    @client.tool(level=SideEffectLevel.L3_DEFERRED_TCC)
    async def create_receipt(transfer_id: str) -> Receipt:
        calls.append(("receipt", transfer_id))
        return Receipt(transfer_id=transfer_id, detail=Detail(receipt_id="receipt-real"))

    @client.tool(level=SideEffectLevel.L3_DEFERRED_TCC)
    async def audit_receipt(transfer_id: str) -> Audit:
        calls.append(("audit", transfer_id))
        delivered.write_text(transfer_id)
        return {"id": "audit-real", "transfer_id": transfer_id}

    async with client.transaction():
        order = await create_order()
        receipt = await create_receipt(order.id)
        audit = await audit_receipt(receipt.detail.receipt_id)
        assert isinstance(order, Order) and order.status == "queued"
        assert isinstance(receipt, Receipt) and isinstance(receipt.detail, Detail)
        assert audit["id"].startswith("__seata_ref://branch_")
        assert calls == [] and not delivered.exists()
    assert calls == ["create", ("receipt", "order-real"), ("audit", "receipt-real")]
    assert delivered.read_text() == "receipt-real"


async def test_physical_model_return_type_is_preserved_for_read_tool(client):
    @client.tool(level=SideEffectLevel.L0_READ_ONLY)
    def read_order() -> Order:
        return Order("physical", "ready")

    assert not inspect.iscoroutinefunction(read_order)
    async with client.transaction():
        result = await read_order()
        assert isinstance(result, Order) and result.id == "physical" and result.status == "ready"
