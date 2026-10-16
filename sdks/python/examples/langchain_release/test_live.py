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

"""Opt-in real-model acceptance tests; no model responses or tool calls are mocked.

Run with SEATA_AGENT_RUN_LIVE=1 and OPENAI_API_KEY set. Each case starts its
own real daemon and HTTP provider and retains its physical artifacts in tmp_path.
"""

from __future__ import annotations

import json
import os
import xml.etree.ElementTree as ET

import pytest

pytestmark = [pytest.mark.asyncio, pytest.mark.live_model]


@pytest.fixture
def live_settings():
    if os.environ.get("SEATA_AGENT_RUN_LIVE") != "1":
        pytest.skip("Real model calls require SEATA_AGENT_RUN_LIVE=1 and OPENAI_API_KEY")

    from .run import ModelSettings

    # An explicitly requested live run with missing credentials is an error.
    # Do not turn configuration or provider failures into skipped acceptance tests.
    return ModelSettings.from_env()


@pytest.mark.parametrize("scenario", ("commit", "rollback", "toctou"))
async def test_real_langchain_release_transaction(scenario, tmp_path, live_settings):
    from .run import run_case
    from .test_agent_tx import assert_global_sdk_evidence, assert_physical_outcome

    root = tmp_path / scenario
    report = await run_case(scenario, root, live_settings)
    assert report["outcome"] == "PASSED"
    assert report["checks"] and all(value is True for value in report["checks"].values())
    assert json.loads((root / "report.json").read_text())["outcome"] == "PASSED"
    assert report["xid"]

    # These calls must be present in actual ChatOpenAI messages, rather than
    # merely in application instrumentation or a manually supplied trajectory.
    expected_names = [
        "reserve_budget",
        "write_release_config",
        "create_preview",
        "stage_notification",
        "validate_release",
    ]
    if scenario == "toctou":
        expected_names.append("tamper_after_scan")
    transcript = report["transcript_before_rewind"]
    model_messages = [message["data"] for message in transcript if message["type"] == "ai"]
    calls = [call for message in model_messages for call in message.get("tool_calls", [])]
    assert [call["name"] for call in calls] == expected_names
    assert all(len(message.get("tool_calls", [])) <= 1 for message in model_messages)
    assert all(isinstance(call["id"], str) and call["id"] for call in calls)
    assert len({call["id"] for call in calls}) == len(expected_names)
    assert report["model_turns"] == len(model_messages) >= len(expected_names)
    events = report["events"]
    actual_tool_events = [event for event in events if event["kind"] == "tool"]
    assert [event["id"] for event in actual_tool_events] == [call["id"] for call in calls]
    staged = next(event for event in actual_tool_events if event["name"] == "stage_notification")
    assert "STAGED" in staged["result"]

    # Read native and business artifacts after the worker has closed its SDK
    # transport and stopped only the daemon whose kernel peer PID it recorded.
    assert_global_sdk_evidence(report, root)
    assert_physical_outcome(report, root, scenario)
    if scenario == "commit":
        return

    rewind = ET.fromstring(report["rewind_xml"])
    resource_id = report["resource_id"]
    assert report["recovery_answer"]["outcome"] == "ROLLBACKED"
    assert report["recovery_answer"]["can_reuse_resource"] is False
    assert report["recovery_answer"]["invalidated_resource_count"] == 1
    assert report["recovery_answer"]["failed_tool"] == rewind.findtext(
        "./abort_summary/failed_at_tool"
    )
    assert resource_id not in json.dumps(report["recovery_answer"])
