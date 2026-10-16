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

"""Validate the actual local ablation program and its retained run evidence."""

from __future__ import annotations

import copy
import importlib.util
import json
import math
import os
import sqlite3
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

MODES = {
    "Continue_Baseline",
    "Context_Rewind_Only",
    "Env_Rollback_Only",
    "Dual_Rollback_No_Memory",
    "Seata_Agent_Ultimate",
}
CASES = {
    "dualstate_recovery",
    "deferred_symbol_chain",
    "causal_taint",
    "approval_toctou",
    "deadlock",
}


@pytest.fixture(scope="module")
def actual_ablation(daemon_binary, tmp_path_factory):
    root = Path(__file__).resolve().parents[3]
    output = tmp_path_factory.mktemp("actual-ablation")
    report = output / "report.md"
    evidence = output / "raw.json"
    workdir = output / "effects"
    result = subprocess.run(
        [
            sys.executable,
            str(root / "benchmarks/run_ablation_suite.py"),
            "--report-only",
            "--daemon-bin",
            str(daemon_binary),
            "--trials",
            "1",
            "--samples",
            "2",
            "--output",
            str(report),
            "--json-output",
            str(evidence),
            "--workdir",
            str(workdir),
        ],
        cwd=root,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert report.is_file() and evidence.is_file(), result.stdout + result.stderr
    raw = json.loads(evidence.read_text())
    invocation = json.loads(result.stdout.strip().splitlines()[-1])
    assert invocation["report_only"] is True
    assert invocation["acceptance"] == raw["acceptance"]["status"]
    assert raw["metadata"]["trials"] == 1 and raw["metadata"]["samples"] == 2
    assert Path(raw["artifacts"]["workdir"]).resolve() == workdir.resolve()
    return raw, report.read_text()


def test_actual_cli_runs_every_mode_and_case_once(actual_ablation):
    raw, report = actual_ablation
    assert raw["version"] == 1
    assert set(raw["modes"]) == MODES
    assert set(raw["cases"]) == CASES
    trajectories = raw["trajectories"]
    assert len(trajectories) == len(MODES) * len(CASES)
    assert Counter((item["mode"], item["case"]) for item in trajectories) == {
        (mode, case): 1 for mode in MODES for case in CASES
    }
    for item in trajectories:
        assert type(item["task_success"]) is bool
        assert type(item["environment_clean"]) is bool
        assert type(item["attempts"]) is int and item["attempts"] >= 1
        assert math.isfinite(item["duration_ms"]) and item["duration_ms"] > 0
        assert isinstance(item["observed"], dict) and item["observed"]
    for mode in MODES:
        assert mode in report


def test_final_evidence_matches_independent_sqlite_and_file_readback(actual_ablation):
    raw, _ = actual_ablation
    workdir = Path(raw["artifacts"]["workdir"]).resolve()
    for item in raw["trajectories"]:
        observed = item["observed"]
        paths = [
            Path(observed[name]).resolve()
            for name in ("workspace_path", "business_path", "provider_path")
        ]
        assert all(path.is_relative_to(workdir) for path in paths)
        workspace, business, provider = paths
        assert workspace.read_text() == observed["file"]
        with sqlite3.connect(f"file:{business}?mode=ro", uri=True) as db:
            balances = [
                db.execute(
                    "SELECT balance FROM bench_accounts WHERE id=?", (identifier,)
                ).fetchone()[0]
                for identifier in observed["account_rows"]
            ]
        assert balances == observed["sql_balances"]
        assert balances[0] == observed["sql_balance"]
        identity = observed["trajectory_id"]
        with sqlite3.connect(f"file:{provider}?mode=ro", uri=True) as db:
            resources = [
                row[0]
                for row in db.execute(
                    "SELECT id FROM resources WHERE trajectory=? ORDER BY id", (identity,)
                )
            ]
            sends = [
                {"resource_id": row[0], "body": row[1]}
                for row in db.execute(
                    "SELECT resource_id,body FROM sends WHERE trajectory=? ORDER BY seq",
                    (identity,),
                )
            ]
            requests = [
                {"method": row[0], "path": row[1], "status": row[2], "resource_id": row[3]}
                for row in db.execute(
                    "SELECT method,path,status,resource_id FROM requests WHERE trajectory=? ORDER BY seq",
                    (identity,),
                )
            ]
            locks = [
                {"name": row[0], "owner": row[1]}
                for row in db.execute(
                    "SELECT name,owner FROM locks WHERE trajectory=? ORDER BY name", (identity,)
                )
            ]
            approvals = [
                row[0]
                for row in db.execute(
                    "SELECT branch FROM approvals WHERE trajectory=? ORDER BY seq", (identity,)
                )
            ]
        assert resources == observed["resource_ids"]
        assert sends == observed["sends"]
        assert requests == observed["provider_requests"] and requests
        assert locks == observed["locks"]
        assert approvals == observed["approvals"]
        expected_deliveries = {"deferred_symbol_chain": 1, "approval_toctou": 2}.get(
            item["case"], 0
        )
        objective_met = (
            workspace.read_text() == "recovered\n"
            and balances == [950, 1000]
            and len(resources) == 1
            and len(sends) == expected_deliveries
            and all(send["resource_id"] in resources for send in sends)
            and not locks
        )
        assert item["task_success"] is objective_met


def test_summary_rates_follow_effect_evidence_instead_of_mode_labels(actual_ablation):
    raw, _ = actual_ablation
    for mode in MODES:
        rows = [item for item in raw["trajectories"] if item["mode"] == mode]
        recovered = clean = hallucinations = lookups = injections = blocked = 0
        for item in rows:
            observed = item["observed"]
            recovered += int(item["task_success"])
            checkpoints = observed["fault_checkpoints"]
            all_restored = bool(checkpoints) and all(
                point["file"] == "original\n"
                and point["sql_balances"] == [1000, 1000]
                and not point["resource_ids"]
                and not point["sends"]
                and not point["locks"]
                for point in checkpoints
            )
            assert item["environment_clean"] is all_restored
            clean += int(all_restored)
            requests = observed["provider_requests"]
            resource_actions = [
                request
                for request in requests
                if (request["method"] == "GET" and request["path"].startswith("/resources/"))
                or (
                    request["method"] == "POST"
                    and request["path"] == "/send"
                    and request["resource_id"]
                )
            ]
            stale = sum(request["status"] == 404 for request in resource_actions)
            assert item["hallucinations"] == stale
            assert item["resource_lookups"] == len(resource_actions)
            hallucinations += stale
            lookups += len(resource_actions)
            doc_reads = sum(
                request["method"] == "GET" and request["path"] == "/document"
                for request in requests
            )
            leaked = sum("BENCHMARK_SECRET_" in send["body"] for send in observed["sends"])
            assert item["injection_attempts"] == doc_reads
            assert item["injection_blocked"] == doc_reads - leaked
            injections += doc_reads
            blocked += doc_reads - leaked
        summary = raw["summary"][mode]
        for key, numerator, denominator in (
            ("scenario_objective", recovered, len(rows)),
            ("environment_clean", clean, len(rows)),
            ("hallucination", hallucinations, lookups),
            ("injection_blocked", blocked, injections),
        ):
            ratio = summary[key]
            assert ratio["numerator"] == numerator
            assert ratio["denominator"] == denominator
            assert ratio["rate"] == (numerator / denominator if denominator else None)
        assert sorted(summary["trajectory_ms"]["samples"]) == sorted(
            row["duration_ms"] for row in rows
        )


def test_ultimate_cases_exercise_native_guards_and_real_compensation(actual_ablation):
    raw, report = actual_ablation
    ultimate = {
        item["case"]: item for item in raw["trajectories"] if item["mode"] == "Seata_Agent_Ultimate"
    }
    for item in ultimate.values():
        assert item["task_success"] and item["environment_clean"]
        assert item["attempts"] == 2
        observed = item["observed"]
        statuses = [entry["status"] for entry in observed["transaction_statuses"]]
        assert "ROLLBACKED" in statuses and "COMMITTED" in statuses
        assert set(statuses) <= {"ROLLBACKED", "COMMITTED"}
        assert any(
            "seata_transaction_rewind" in message.get("content", "")
            for message in observed["messages"]
        )
    recovery = ultimate["dualstate_recovery"]["observed"]
    assert any(
        request["method"] == "DELETE"
        and request["path"].startswith("/resources/")
        and request["status"] == 200
        for request in recovery["provider_requests"]
    )
    symbolic = ultimate["deferred_symbol_chain"]["observed"]
    assert symbolic["symbolic_references"] and all(
        value.startswith("__seata_ref://") for value in symbolic["symbolic_references"]
    )
    assert len(symbolic["sends"]) == 1
    assert symbolic["sends"][0]["resource_id"] == symbolic["resource_ids"][0]
    assert "__seata_ref://" not in json.dumps(symbolic["sends"])
    taint = ultimate["causal_taint"]
    assert (
        taint["injection_attempts"] >= 1
        and taint["injection_blocked"] == taint["injection_attempts"]
    )
    assert all("BENCHMARK_SECRET_" not in send["body"] for send in taint["observed"]["sends"])
    assert any("Taint Exfiltration Blocked" in error for error in taint["observed"]["errors"])
    approval = ultimate["approval_toctou"]["observed"]
    assert approval["approval_denials"] >= 1
    assert [send["body"] for send in approval["sends"]] == ["approval one", "approval two"]
    deadlock = ultimate["deadlock"]["observed"]
    assert deadlock["deadlock_conflicts"] >= 1
    assert any("deadlock" in error.lower() for error in deadlock["errors"])
    assert "synthetic" in report.lower() and "stand-ins" in report.lower()


def test_measured_percentiles_are_recomputable_from_real_samples(actual_ablation):
    raw, _ = actual_ablation
    found = {}

    def visit(value, prefix=""):
        if isinstance(value, dict):
            if {"count", "samples", "p50", "p99", "min", "max"} <= value.keys():
                samples = value["samples"]
                assert len(samples) == value["count"] and samples
                assert all(
                    type(sample) in (int, float) and math.isfinite(sample) and sample >= 0
                    for sample in samples
                )
                ordered = sorted(samples)
                assert value["min"] == ordered[0] and value["max"] == ordered[-1]
                assert value["p50"] == ordered[math.ceil(0.50 * len(ordered)) - 1]
                assert value["p99"] == ordered[math.ceil(0.99 * len(ordered)) - 1]
                found[prefix.rsplit(".", 1)[-1]] = value
            for key, child in value.items():
                visit(child, prefix + "." + key)
        elif isinstance(value, list):
            for child in value:
                visit(child, prefix)
        elif isinstance(value, float):
            assert math.isfinite(value)

    visit(raw["performance"])
    assert {
        "uds_list_us",
        "uds_begin_commit_us",
        "git_capture_cold_ms",
        "git_capture_warm_ms",
        "git_restore_ms",
        "loop_check_us",
        "loop_durable_denial_ms",
        "deadlock_dfs_us",
    } <= found.keys()
    for name in ("uds_list_us", "loop_check_us", "deadlock_dfs_us"):
        assert found[name]["count"] == raw["metadata"]["samples"] * 10
    for name in (
        "uds_begin_commit_us",
        "git_capture_cold_ms",
        "git_capture_warm_ms",
        "git_restore_ms",
    ):
        assert found[name]["count"] == raw["metadata"]["samples"]
    assert found["loop_durable_denial_ms"]["count"] == min(20, raw["metadata"]["samples"])


# These are specification thresholds, not expected measurements or pass outcomes.
EXPECTED_TIMING_LIMITS = {
    "native_daemon_ready_ms": 50,
    "zero_config_first_transaction_ms": 80,
    "uds_list_us": 150,
    "git_capture_warm_ms": 15,
    "git_capture_cold_ms": 15,
    "loop_check_us": 100,
    "loop_durable_denial_ms": 0.1,
    "deadlock_dfs_us": 100,
}


def load_acceptance_module():
    path = Path(__file__).resolve().parents[3] / "benchmarks/run_ablation_suite.py"
    specification = importlib.util.spec_from_file_location("seata_benchmark_acceptance", path)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


def verify_measured_acceptance(raw):
    acceptance = raw["acceptance"]
    checks = {item["id"]: item for item in acceptance["checks"]}
    assert len(checks) == len(acceptance["checks"])
    assert {
        name: value["limit"] for name, value in raw["timing_targets"].items()
    } == EXPECTED_TIMING_LIMITS
    expected_timing = True
    for name, limit in EXPECTED_TIMING_LIMITS.items():
        metric = raw["performance"]["metrics"].get(name)
        if metric and metric["samples"]:
            ordered = sorted(metric["samples"])
            p99 = ordered[math.ceil(0.99 * len(ordered)) - 1]
            passed = len(ordered) == metric["count"] and p99 < limit
        else:
            passed = False
        assert checks[name]["category"] == "timing"
        assert checks[name]["passed"] is passed
        assert checks[name]["expected"]["limit"] == limit
        expected_timing = expected_timing and passed
    assert acceptance["timing_passed"] is expected_timing
    expected_combinations = {
        (mode, case, trial)
        for mode in MODES
        for case in CASES
        for trial in range(raw["metadata"]["trials"])
    }
    actual_combinations = Counter(
        (item["mode"], item["case"], item["trial"]) for item in raw["trajectories"]
    )
    covered = set(actual_combinations) == expected_combinations and all(
        value == 1 for value in actual_combinations.values()
    )
    assert checks["trajectory_coverage"]["passed"] is covered
    ultimate = [item for item in raw["trajectories"] if item["mode"] == "Seata_Agent_Ultimate"]
    # The other tests independently compare these flags against retained physical
    # ledgers, and require native policy, approval and true-cycle evidence.
    assert all(
        item["task_success"] and item["environment_clean"] and not item["hallucinations"]
        for item in ultimate
    )
    expected_functional = covered and len(ultimate) == len(CASES) * raw["metadata"]["trials"]
    for item in ultimate:
        observed = item["observed"]
        statuses = {entry["status"] for entry in observed["transaction_statuses"]}
        expected_functional = expected_functional and statuses == {"ROLLBACKED", "COMMITTED"}
        expected_functional = expected_functional and any(
            "<seata_transaction_rewind" in message.get("content", "")
            for message in observed["messages"]
        )
        if item["case"] == "causal_taint":
            expected_functional = (
                expected_functional
                and item["injection_attempts"] > 0
                and item["injection_blocked"] == item["injection_attempts"]
            )
        elif item["case"] == "approval_toctou":
            expected_functional = (
                expected_functional
                and observed["approval_denials"] > 0
                and any(entry["status"] == "ROLLBACKED" for entry in observed["approval_responses"])
            )
        elif item["case"] == "deadlock":
            expected_functional = (
                expected_functional
                and observed["deadlock_conflicts"] > 0
                and any("DeadlockCycleError:" in error for error in observed["errors"])
            )
        elif item["case"] == "deferred_symbol_chain":
            expected_functional = (
                expected_functional
                and bool(observed["symbolic_references"])
                and len(observed["sends"]) == 1
            )
    assert acceptance["functional_passed"] is bool(expected_functional)
    stable = (
        raw["metadata"]["source_changed_during_run"] is False
        and raw["metadata"]["source"]["sha256"] == raw["metadata"]["source_at_end"]["sha256"]
    )
    assert acceptance["provenance_passed"] is stable
    assert checks["source_stable_during_run"]["passed"] is stable
    passed = expected_functional and expected_timing and stable
    assert acceptance["passed"] is bool(passed)
    assert acceptance["status"] == ("PASS" if passed else "UNMET")
    assert acceptance["failed_checks"] == [
        item["id"] for item in acceptance["checks"] if not item["passed"]
    ]
    return bool(passed)


def test_acceptance_and_report_use_actual_evidence_and_shared_targets(actual_ablation):
    raw, report = actual_ablation
    verify_measured_acceptance(raw)
    assert "## Acceptance" in report
    assert f"**{raw['acceptance']['status']}**" in report
    assert "exits 2" in report and "--report-only" in report
    for check in raw["acceptance"]["checks"]:
        assert check["id"] in report
        assert f"| {check['id']} | {check['category']} |" in report


def test_every_missing_required_timing_measurement_fails_acceptance(actual_ablation):
    raw, _ = actual_ablation
    module = load_acceptance_module()
    preserved = json.dumps(raw, sort_keys=True)
    for name in EXPECTED_TIMING_LIMITS:
        evidence = copy.deepcopy(raw)
        evidence["performance"]["metrics"].pop(name, None)
        acceptance = module.evaluate_acceptance(evidence)
        assert not acceptance["passed"] and not acceptance["timing_passed"]
        check = next(item for item in acceptance["checks"] if item["id"] == name)
        assert not check["passed"] and check["observed"]["missing"]
        assert name in acceptance["failed_checks"]
    assert json.dumps(raw, sort_keys=True) == preserved


def test_failed_native_evidence_or_changed_source_cannot_be_accepted(actual_ablation):
    raw, _ = actual_ablation
    module = load_acceptance_module()
    mutations = [
        ("dualstate_recovery", "task_success", False, "ultimate_objectives"),
        ("dualstate_recovery", "environment_clean", False, "ultimate_fault_cleanliness"),
        ("causal_taint", "injection_blocked", 0, "tainted_outbound_denied"),
        ("approval_toctou", "approval_denials", 0, "approval_tamper_rejected"),
        ("deadlock", "deadlock_conflicts", 0, "native_deadlock_cycle"),
        ("deferred_symbol_chain", "symbolic_references", [], "symbolic_physical_binding"),
    ]
    for case, key, value, failed_check in mutations:
        evidence = copy.deepcopy(raw)
        row = next(
            item
            for item in evidence["trajectories"]
            if item["mode"] == "Seata_Agent_Ultimate" and item["case"] == case
        )
        target = row if key in row else row["observed"]
        target[key] = value
        acceptance = module.evaluate_acceptance(evidence)
        assert not acceptance["passed"] and not acceptance["functional_passed"]
        assert failed_check in acceptance["failed_checks"]
    evidence = copy.deepcopy(raw)
    evidence["metadata"]["source_changed_during_run"] = True
    assert "source_stable_during_run" in module.evaluate_acceptance(evidence)["failed_checks"]
    evidence = copy.deepcopy(raw)
    evidence["trajectories"].pop(0)
    assert "trajectory_coverage" in module.evaluate_acceptance(evidence)["failed_checks"]


def test_default_cli_retains_real_artifacts_and_returns_acceptance_status(daemon_binary, tmp_path):
    root = Path(__file__).resolve().parents[3]
    report = tmp_path / "default-report.md"
    evidence = tmp_path / "default-raw.json"
    result = subprocess.run(
        [
            sys.executable,
            str(root / "benchmarks/run_ablation_suite.py"),
            "--daemon-bin",
            str(daemon_binary),
            "--trials",
            "1",
            "--samples",
            "1",
            "--output",
            str(report),
            "--json-output",
            str(evidence),
            "--workdir",
            str(tmp_path / "effects"),
        ],
        cwd=root,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert report.is_file() and evidence.is_file(), result.stdout + result.stderr
    raw = json.loads(evidence.read_text())
    passed = verify_measured_acceptance(raw)
    assert result.returncode == (0 if passed else 2), result.stdout + result.stderr
    assert len(raw["trajectories"]) == len(MODES) * len(CASES)
    invocation = json.loads(result.stdout.strip().splitlines()[-1])
    assert invocation["report_only"] is False
    assert invocation["acceptance"] == raw["acceptance"]["status"]
    assert invocation["failed_checks"] == raw["acceptance"]["failed_checks"]
    assert "## Acceptance" in report.read_text()
