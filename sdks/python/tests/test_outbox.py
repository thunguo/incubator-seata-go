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

import os
import sqlite3
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from seata_agent.outbox import CallbackOutbox, OutboxConflict, OutboxError
from seata_agent.pb import agent_tx_pb2 as pb


def command(command_id: str = "stable-command") -> pb.SidecarCallbackCommand:
    return pb.SidecarCallbackCommand(
        command_id=command_id,
        session_id="stable-session",
        xid="test:1",
        branch_id=9,
        command_type=pb.SidecarCallbackCommand.COMMAND_TYPE_EXECUTE_COMPENSATION,
        target_function_name="delete_resource",
        args_json='{"id":"created-resource"}',
        timeout_ms=1000,
    )


def receipt(value: pb.SidecarCallbackCommand) -> pb.WorkerCallbackResponse:
    return pb.WorkerCallbackResponse(
        command_id=value.command_id,
        worker_session_id=value.session_id,
        xid=value.xid,
        branch_id=value.branch_id,
        success=True,
        result_json='{"content":[{"type":"image","data":"AA==","mimeType":"image/png"}]}',
    )


def ack(value: pb.SidecarCallbackCommand) -> pb.SidecarCallbackCommand:
    return pb.SidecarCallbackCommand(
        command_id=value.command_id,
        session_id=value.session_id,
        xid=value.xid,
        branch_id=value.branch_id,
    )


def test_callback_receipt_is_exact_immutable_and_retained_after_ack(tmp_path: Path) -> None:
    path = tmp_path / "private" / "outbox.sqlite3"
    value = command()
    response = receipt(value)
    # Preserve unknown protobuf fields as well as complete JSON/media payloads.
    response.ParseFromString(response.SerializeToString(deterministic=True) + b"\xa2\x06\x03xyz")
    encoded = response.SerializeToString(deterministic=True)
    with CallbackOutbox(path) as outbox:
        assert outbox.claim(value) == ("new", None)
        assert outbox.claim(value) == ("executing", None)
        outbox.complete(value, response)
        assert outbox.pending_receipts(value.session_id)[0].SerializeToString(
            deterministic=True
        ) == encoded
        outbox.acknowledge(ack(value))
        outbox.acknowledge(ack(value))
        assert outbox.pending_receipts(value.session_id) == []
        state, cached = outbox.claim(value)
        assert state == "completed"
        assert cached is not None
        assert cached.SerializeToString(deterministic=True) == encoded
        cached.result_json = "mutated caller copy"
        assert outbox.claim(value)[1].SerializeToString(deterministic=True) == encoded
    with CallbackOutbox(path) as reopened:
        state, cached = reopened.claim(value)
        assert state == "completed"
        assert cached is not None
        assert cached.SerializeToString(deterministic=True) == encoded
        assert reopened.pending_receipts(value.session_id) == []


def test_crash_after_intent_never_reclaims_unknown_execution(tmp_path: Path) -> None:
    path = tmp_path / "worker" / "outbox.sqlite3"
    script = """
import os, sys
from seata_agent.outbox import CallbackOutbox
from seata_agent.pb import agent_tx_pb2 as pb
value = pb.SidecarCallbackCommand.FromString(bytes.fromhex(sys.argv[2]))
outbox = CallbackOutbox(sys.argv[1])
assert outbox.claim(value) == ('new', None)
os._exit(0)
"""
    value = command()
    result = subprocess.run(
        [sys.executable, "-c", script, str(path), value.SerializeToString().hex()],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    with CallbackOutbox(path) as reopened:
        assert reopened.claim(value) == ("executing", None)
        assert reopened.pending_receipts(value.session_id) == []
        with pytest.raises(OutboxConflict, match="executing"):
            reopened.acknowledge(ack(value))


def test_same_command_claim_is_atomic_across_threads_and_connections(tmp_path: Path) -> None:
    path = tmp_path / "worker" / "outbox.sqlite3"
    first, second = CallbackOutbox(path), CallbackOutbox(path)
    try:
        value = command()
        with ThreadPoolExecutor(max_workers=12) as pool:
            states = list(pool.map(lambda i: (first if i % 2 else second).claim(value)[0], range(40)))
        assert states.count("new") == 1
        assert states.count("executing") == 39
        first.complete(value, receipt(value))
        assert second.claim(value)[0] == "completed"
    finally:
        first.close()
        second.close()


@pytest.mark.parametrize("field", ["args_json", "target_function_name", "xid", "branch_id"])
def test_callback_identity_cannot_be_reused_for_changed_payload(
    tmp_path: Path, field: str
) -> None:
    with CallbackOutbox(tmp_path / "outbox.sqlite3") as outbox:
        value = command()
        outbox.claim(value)
        altered = pb.SidecarCallbackCommand()
        altered.CopyFrom(value)
        setattr(altered, field, 10 if field == "branch_id" else "different")
        with pytest.raises(OutboxConflict, match="different payload"):
            outbox.claim(altered)
        outbox.complete(value, receipt(value))
        changed_receipt = receipt(value)
        changed_receipt.result_json = '{"different":true}'
        with pytest.raises(OutboxConflict, match="immutable"):
            outbox.complete(value, changed_receipt)


def test_receipt_and_ack_validate_all_identifiers(tmp_path: Path) -> None:
    with CallbackOutbox(tmp_path / "outbox.sqlite3") as outbox:
        value = command()
        outbox.claim(value)
        wrong = receipt(value)
        wrong.worker_session_id = "someone-else"
        with pytest.raises(OutboxConflict, match="identity"):
            outbox.complete(value, wrong)
        outbox.complete(value, receipt(value))
        for name in ("session_id", "xid", "branch_id"):
            wrong_ack = ack(value)
            setattr(wrong_ack, name, 10 if name == "branch_id" else "someone-else")
            with pytest.raises(OutboxConflict, match="match"):
                outbox.acknowledge(wrong_ack)
        with pytest.raises(OutboxConflict, match="UNSPECIFIED"):
            outbox.acknowledge(value)
        outbox.acknowledge(pb.SidecarCallbackCommand(session_id=value.session_id))
        assert len(outbox.pending_receipts(value.session_id)) == 1


def test_unacknowledged_receipts_survive_reopen_and_are_scoped(tmp_path: Path) -> None:
    path = tmp_path / "outbox.sqlite3"
    with CallbackOutbox(path) as outbox:
        value = command()
        outbox.claim(value)
        outbox.complete(value, receipt(value))
    with CallbackOutbox(path) as reopened:
        assert len(reopened.pending_receipts("stable-session")) == 1
        assert reopened.pending_receipts("other-session") == []


def test_forward_reports_are_replayed_until_ack_but_never_changed(tmp_path: Path) -> None:
    path = tmp_path / "outbox.sqlite3"
    request = pb.ToolPostExecuteRequest(
        xid="test:1",
        branch_id=9,
        idempotency_key="step:1",
        execution_succeeded=True,
        forward_result_json='{"full":"MCP result"}',
        output_taint_tags=["CONFIDENTIAL_DATA"],
    )
    encoded = request.SerializeToString(deterministic=True)
    with CallbackOutbox(path) as outbox:
        outbox.save_post(request)
        outbox.save_post(request)
        assert len(outbox.pending_posts()) == 1
    with CallbackOutbox(path) as reopened:
        assert reopened.pending_posts()[0].SerializeToString(deterministic=True) == encoded
        reopened.acknowledge_post(request.xid, request.idempotency_key)
        reopened.save_post(request)
        assert reopened.pending_posts() == []
        changed = pb.ToolPostExecuteRequest()
        changed.CopyFrom(request)
        changed.execution_succeeded = False
        with pytest.raises(OutboxConflict, match="immutable"):
            reopened.save_post(changed)
    with sqlite3.connect(path) as connection:
        retained, acknowledged = connection.execute(
            "SELECT request, acknowledged FROM forward_posts"
        ).fetchone()
    assert retained == encoded
    assert acknowledged == 1


def test_private_permissions_and_full_sync(tmp_path: Path) -> None:
    path = tmp_path / "new" / "nested" / "outbox.sqlite3"
    with CallbackOutbox(path) as outbox:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.parent.parent.stat().st_mode) == 0o700
        assert outbox._connection.execute("PRAGMA synchronous").fetchone()[0] == 2
        assert outbox._connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete"


def test_outbox_rejects_symlinks_shared_parent_and_use_after_close(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_text("do not touch")
    link = tmp_path / "linked.sqlite3"
    link.symlink_to(target)
    with pytest.raises(OutboxError, match="private outbox"):
        CallbackOutbox(link)
    assert target.read_text() == "do not touch"
    public = tmp_path / "public"
    public.mkdir()
    os.chmod(public, 0o755)
    with pytest.raises(OutboxError, match="private parent"):
        CallbackOutbox(public / "outbox.sqlite3")
    assert stat.S_IMODE(public.stat().st_mode) == 0o755
    outbox = CallbackOutbox(tmp_path / "closed.sqlite3")
    outbox.close()
    outbox.close()
    with pytest.raises(OutboxError, match="closed"):
        outbox.claim(command())


def test_received_callback_survives_death_before_runtime_binding_and_claims_once(
    tmp_path: Path,
) -> None:
    path = tmp_path / "worker" / "outbox.sqlite3"
    value = command()
    script = """
import os, sys
from seata_agent.outbox import CallbackOutbox
from seata_agent.pb import agent_tx_pb2 as pb
value = pb.SidecarCallbackCommand.FromString(bytes.fromhex(sys.argv[2]))
outbox = CallbackOutbox(sys.argv[1])
assert outbox.receive(value) == ('received', None)
os._exit(0)
"""
    completed = subprocess.run(
        [sys.executable, "-c", script, str(path), value.SerializeToString().hex()],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    with CallbackOutbox(path) as reopened:
        assert reopened.pending_commands("other-session") == []
        pending = reopened.pending_commands(value.session_id)
        assert len(pending) == 1
        assert pending[0].SerializeToString(deterministic=True) == value.SerializeToString(
            deterministic=True
        )
        assert reopened.receive(value) == ("received", None)
        assert reopened.claim(value) == ("new", None)
        assert reopened.pending_commands(value.session_id) == []
        assert reopened.receive(value) == ("executing", None)
    with CallbackOutbox(path) as reopened:
        assert reopened.pending_commands(value.session_id) == []
        assert reopened.claim(value) == ("executing", None)
        assert reopened.receive(value) == ("executing", None)
        reopened.complete(value, receipt(value))
        state, cached = reopened.receive(value)
        assert state == "completed"
        assert cached == receipt(value)
        assert reopened.pending_commands(value.session_id) == []


def test_received_command_payload_is_immutable_for_receive_and_claim(tmp_path: Path) -> None:
    with CallbackOutbox(tmp_path / "outbox.sqlite3") as outbox:
        value = command()
        assert outbox.receive(value) == ("received", None)
        changed = command()
        changed.args_json = '{"changed":true}'
        with pytest.raises(OutboxConflict, match="different payload"):
            outbox.receive(changed)
        with pytest.raises(OutboxConflict, match="different payload"):
            outbox.claim(changed)
        assert outbox.pending_commands(value.session_id) == [value]
        assert outbox.claim(value) == ("new", None)
        assert outbox.pending_commands(value.session_id) == []


def test_received_to_executing_transition_is_atomic_across_connections(tmp_path: Path) -> None:
    path = tmp_path / "outbox.sqlite3"
    first, second = CallbackOutbox(path), CallbackOutbox(path)
    try:
        value = command()
        with ThreadPoolExecutor(max_workers=12) as pool:
            states = list(
                pool.map(lambda i: (first if i % 2 else second).receive(value)[0], range(30))
            )
        assert states == ["received"] * 30
        assert len(first.pending_commands(value.session_id)) == 1
        with ThreadPoolExecutor(max_workers=12) as pool:
            claims = list(pool.map(lambda i: (first if i % 2 else second).claim(value)[0], range(30)))
        assert claims.count("new") == 1
        assert claims.count("executing") == 29
        assert first.pending_commands(value.session_id) == []
        assert second.receive(value) == ("executing", None)
    finally:
        first.close()
        second.close()
