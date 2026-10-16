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

"""Exercise the public zero-configuration API in a fresh Python process."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from pydantic import BaseModel

from seata_agent import SeataTransactionRolledBackError, SideEffectLevel, agent_tx
from seata_agent.pb import agent_tx_pb2 as pb


@dataclass
class Transfer:
    id: str
    status: str = "queued"


class Receipt(BaseModel):
    transfer_id: str
    receipt_id: str
    status: str = "queued"


class Audit(TypedDict):
    id: str
    transfer_id: str


case = sys.argv[1]
root = Path(sys.argv[2])


async def initialize():
    async with agent_tx.transaction(context_messages=[]):
        pass
    metadata = json.loads((Path.home() / ".seata-agent/run/daemon.json").read_text())
    return metadata


def database():
    return sqlite3.connect(Path.home() / ".seata-agent/data/business.sqlite")


def setup_accounts():
    with database() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS zero_dx_accounts(id INTEGER PRIMARY KEY,balance INTEGER NOT NULL)"
        )
        db.execute("INSERT OR REPLACE INTO zero_dx_accounts VALUES(1,1000)")


def balance():
    with database() as db:
        return db.execute("SELECT balance FROM zero_dx_accounts WHERE id=1").fetchone()[0]


async def rollback():
    await initialize()
    setup_accounts()
    workspace = root / "workspace"
    workspace.mkdir()
    path = workspace / "release.sh"
    path.write_text("original\n")
    path.chmod(0o755)
    resources = root / "resources"
    resources.mkdir()
    compensations = []
    deliveries = []

    async def delete_vm(vm_id: str, region: str = "default"):
        (resources / vm_id).unlink()
        compensations.append((vm_id, region))
        return {"deleted": vm_id}

    @agent_tx.tool(level=SideEffectLevel.L2_SAGA_API, compensate_fn=delete_vm)
    async def create_vm(region: str, spec: str) -> dict:
        (resources / "vm-local").write_text(spec)
        return {"id": "vm-local", "region": region}

    @agent_tx.tool(level=SideEffectLevel.L2_SANDBOX_COW, workspace_dir=str(workspace))
    async def edit_release(content: str) -> dict:
        path.write_text(content)
        path.chmod(0o600)
        (workspace / "untracked.tmp").write_text("temporary")
        return {"written": True}

    @agent_tx.tool(level=SideEffectLevel.L3_DEFERRED_TCC)
    async def send_release(body: str) -> dict:
        deliveries.append(body)
        return {"id": "delivered"}

    @agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def validate_release(reason: str) -> dict:
        raise ValueError(reason)

    messages = [{"role": "user", "content": "release the local service"}]
    try:
        async with agent_tx.transaction(context_messages=messages):
            await agent_tx.sql.execute(
                "default", "UPDATE zero_dx_accounts SET balance=250 WHERE id=1"
            )
            created = await create_vm(region="local-test", spec="small")
            messages.append({"role": "assistant", "content": "created " + created["id"]})
            await edit_release("changed\n")
            receipt = await send_release("must remain staged")
            assert receipt["_seata_staged"] and deliveries == []
            await validate_release("release validation failed")
    except SeataTransactionRolledBackError as exc:
        memory = exc.rewind_memory
    else:
        raise AssertionError("failing transaction committed")
    assert balance() == 1000 and not list(resources.iterdir()) and deliveries == []
    assert compensations == [("vm-local", "local-test")]
    assert path.read_text() == "original\n" and path.stat().st_mode & 0o777 == 0o755
    assert not (workspace / "untracked.tmp").exists()
    assert len(messages) == 2 and messages[-1]["role"] == "system"
    assert list(memory.invalidated_resource_ids) == ["vm-local"]
    assert "release.sh" in messages[-1]["content"] and "zero_dx_accounts" in messages[-1]["content"]
    return {
        "levels": ["L1", "L2_SAGA", "L2_COW", "L3"],
        "compensations": len(compensations),
        "rewind": True,
    }


async def symbolic():
    await initialize()
    with database() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS zero_dx_transfers(id INTEGER PRIMARY KEY AUTOINCREMENT,amount INTEGER)"
        )
        db.execute("DELETE FROM zero_dx_transfers")
    calls = []

    @agent_tx.tool(level=SideEffectLevel.L3_DEFERRED_TCC)
    async def create_transfer(amount: int) -> Transfer:
        with database() as db:
            row = db.execute("INSERT INTO zero_dx_transfers(amount) VALUES(?)", (amount,))
            identity = "bank-" + str(row.lastrowid)
        calls.append(("create", identity))
        return Transfer(identity, "settled")

    @agent_tx.tool(level=SideEffectLevel.L3_DEFERRED_TCC)
    async def write_receipt(transfer_id: str) -> Receipt:
        calls.append(("receipt", transfer_id))
        (root / "receipt.txt").write_text(transfer_id)
        return Receipt(transfer_id=transfer_id, receipt_id="receipt-real", status="written")

    @agent_tx.tool(level=SideEffectLevel.L3_DEFERRED_TCC)
    async def write_audit(transfer_id: str) -> Audit:
        calls.append(("audit", transfer_id))
        return {"id": "audit-real", "transfer_id": transfer_id}

    async with agent_tx.transaction(context_messages=[]):
        transfer = await create_transfer(250)
        assert isinstance(transfer, Transfer) and transfer.id.startswith("__seata_ref://branch_")
        receipt = await write_receipt(transfer.id)
        assert isinstance(receipt, Receipt) and receipt.transfer_id.startswith(
            "__seata_ref://branch_"
        )
        audit = await write_audit(receipt.transfer_id)
        assert isinstance(audit, dict) and audit["id"].startswith("__seata_ref://branch_")
        assert calls == [] and not (root / "receipt.txt").exists()
    assert len(calls) == 3 and calls[0][0] == "create"
    identity = calls[0][1]
    assert calls == [("create", identity), ("receipt", identity), ("audit", identity)]
    assert (root / "receipt.txt").read_text() == identity and "__seata_ref" not in identity
    return {
        "typed_receipts": ["dataclass", "Pydantic", "TypedDict"],
        "physical_calls": 3,
        "late_binding": True,
    }


async def autoreplan():
    await initialize()
    setup_accounts()
    resources = root / "resources"
    resources.mkdir()
    deleted = []
    attempts = []

    async def delete_resource(resource_id: str):
        (resources / resource_id).unlink()
        deleted.append(resource_id)
        return {"deleted": resource_id}

    @agent_tx.tool(level=SideEffectLevel.L2_SAGA_API, compensate_fn=delete_resource)
    async def create_resource(strategy: str) -> dict:
        identity = "res-" + strategy
        (resources / identity).write_text(strategy)
        return {"resource_id": identity}

    @agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def validation(strategy: str) -> dict:
        if strategy == "first":
            raise ValueError("use an alternate resource strategy")
        return {"ok": True}

    messages = [{"role": "user", "content": "recover the deployment"}]

    async def plan(history):
        assert history is messages
        strategy = "first" if not attempts else "alternate"
        if attempts:
            assert len(history) == 2 and history[-1]["role"] == "system"
            assert "res-first" in history[-1]["content"]
        attempts.append(strategy)
        result = await create_resource(strategy)
        history.append({"role": "assistant", "content": "created " + result["resource_id"]})
        await agent_tx.sql.execute("default", "UPDATE zero_dx_accounts SET balance=750 WHERE id=1")
        await validation(strategy)
        return result["resource_id"]

    result = await agent_tx.run_with_autoreplan(plan, messages, max_attempts=3)
    assert result == "res-alternate" and attempts == ["first", "alternate"]
    assert deleted == ["res-first"] and not (resources / "res-first").exists()
    assert (resources / "res-alternate").exists() and balance() == 750
    assert all(
        "res-first" not in item["content"] for item in messages if item["role"] == "assistant"
    )
    return {"attempts": len(attempts), "actual_compensation": True, "successful_replan": result}


async def loop_breaker():
    await initialize()
    executions = []
    attempts = []
    messages = []

    @agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def fail_same_action(path: str) -> dict:
        executions.append(path)
        raise ValueError("deterministic failure")

    async def plan(history):
        attempts.append(len(attempts))
        await fail_same_action("/same/action")

    try:
        await agent_tx.run_with_autoreplan(plan, messages, max_attempts=6)
    except Exception as exc:
        assert "LOOP_BREAKER" in str(exc), repr(exc)
    else:
        raise AssertionError("repeated invalid trajectory was not stopped")
    states = await agent_tx.stub.ListTransactions(pb.ListTransactionsRequest())
    assert any(item.status == "ABORTED_BY_LOOP_BREAKER" for item in states.transactions)
    assert len(attempts) == 3 and len(executions) == 1, (attempts, executions)
    return {"attempts": len(attempts), "physical_executions": len(executions), "aborted": True}


def sync_then_async():
    @agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
    def echo(value: str) -> dict:
        return {"value": value}

    for value in ("one", "two"):
        with agent_tx.sync_transaction(context_messages=[]):
            assert echo(value) == {"value": value}

    setup_accounts()
    try:
        with agent_tx.sync_transaction(context_messages=[]):
            result = agent_tx.sql.execute(
                "default", "UPDATE zero_dx_accounts SET balance=50 WHERE id=1"
            )
            assert result.branch_id and balance() == 50
            raise ValueError("restore synchronous SQL")
    except SeataTransactionRolledBackError:
        pass
    else:
        raise AssertionError("synchronous SQL failure did not roll back")
    assert balance() == 1000

    async def another():
        async with agent_tx.transaction(context_messages=[]):
            assert await echo("async") == {"value": "async"}
        await agent_tx.close()

    asyncio.run(another())
    asyncio.run(another())
    return {"sync_transactions": 3, "async_event_loops": 2}


if case == "import":

    @agent_tx.tool(level=SideEffectLevel.L0_READ_ONLY)
    async def only_registered(value: str) -> dict:
        return {"value": value}

    assert not (Path.home() / ".seata-agent").exists()
    print(json.dumps({"import_and_decorator_no_io": True}))
elif case == "sync":
    print(json.dumps(sync_then_async()))
else:

    async def run():
        try:
            result = await globals()[case]()
            result["pid"] = json.loads((Path.home() / ".seata-agent/run/daemon.json").read_text())[
                "pid"
            ]
            print(json.dumps(result))
        finally:
            await agent_tx.close(force=True)

    asyncio.run(run())
