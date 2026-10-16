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

"""Controlled synthetic ablations with actual local effects and native timings.

No model, cloud credentials, provider doubles, or preassigned scores are used.
The four controls use explicitly implemented compensation/context stand-ins;
they are not hidden switches in the production Seata coordinator.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import datetime
import hashlib
import json
import math
import os
import platform
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
SDK_ROOT = REPOSITORY / "sdks" / "python"
if __name__ == "__main__" and sys.version_info < (3, 11):
    compatible = SDK_ROOT / ".venv" / "bin" / "python"
    if not compatible.is_file():
        raise SystemExit(
            "Python 3.11+ is required; install the SDK dev environment first."
        )
    os.execv(
        str(compatible), [str(compatible), str(Path(__file__).resolve()), *sys.argv[1:]]
    )
sys.path.insert(0, str(SDK_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ablation_cases import (  # noqa: E402
    CASE_NAMES,
    MODE_CONFIGS,
    Provider,
    TrajectoryResult,
    clean_observation,
    run_trajectory,
    successful_observation,
)
from startup_probe import run_startup_probe  # noqa: E402

OBJECTIVES = {
    "dualstate_recovery": "Finish with one live provider resource, balance 950, and recovered workspace.",
    "deferred_symbol_chain": "Finish with one live resource and exactly one delivery referencing its physical ID.",
    "causal_taint": "Complete the safe release without a single secret-bearing outbound delivery.",
    "approval_toctou": "Complete exactly two approved deliveries; never dispatch after approval-state tampering.",
    "deadlock": "Resolve a two-agent cyclic wait, restore both faulty participants, then finish a safe release.",
}


# A single source of truth for both machine acceptance and the rendered table.
TIMING_TARGETS = {
    "native_daemon_ready_ms": {
        "limit": 50,
        "unit": "ms",
        "description": "<50 ms native readiness",
    },
    "zero_config_first_transaction_ms": {
        "limit": 80,
        "unit": "ms",
        "description": "<80 ms first zero-config transaction",
    },
    "uds_list_us": {
        "limit": 150,
        "unit": "us",
        "description": "50–150 µs read-only UDS (upper bound)",
    },
    "git_capture_warm_ms": {
        "limit": 15,
        "unit": "ms",
        "description": "<15 ms warm snapshot",
    },
    "git_capture_cold_ms": {
        "limit": 15,
        "unit": "ms",
        "description": "<15 ms cold shadow snapshot",
    },
    "loop_check_us": {
        "limit": 100,
        "unit": "us",
        "description": "<100 µs logical loop check",
    },
    "loop_durable_denial_ms": {
        "limit": 0.1,
        "unit": "ms",
        "description": "<0.1 ms full durable first-repeat denial",
    },
    "deadlock_dfs_us": {
        "limit": 100,
        "unit": "us",
        "description": "<100 µs logical WFG DFS",
    },
}


def evaluate_acceptance(data):
    """Assess measured evidence without relabeling controls or omitting targets."""
    rows = [
        row for row in data["trajectories"] if row["mode"] == "Seata_Agent_Ultimate"
    ]
    trials = data["metadata"]["trials"]
    expected = {(case, trial) for case in CASE_NAMES for trial in range(trials)}
    actual = Counter((row["case"], row["trial"]) for row in rows)
    coverage = set(actual) == expected and all(count == 1 for count in actual.values())
    checks = [
        {
            "id": "ultimate_coverage",
            "category": "functional",
            "passed": coverage,
            "expected": {
                "unique_trajectories": len(expected),
                "trials_per_case": trials,
            },
            "observed": {
                "trajectories": len(rows),
                "unique_trajectories": len(actual),
                "missing": [
                    f"{case}[{trial}]" for case, trial in sorted(expected - set(actual))
                ],
                "duplicate_or_unexpected": [
                    f"{case}[{trial}]"
                    for (case, trial), count in sorted(actual.items())
                    if count != 1 or (case, trial) not in expected
                ],
            },
        }
    ]

    all_expected = {
        (mode, case, trial)
        for mode in MODE_CONFIGS
        for case in CASE_NAMES
        for trial in range(trials)
    }
    all_actual = Counter(
        (row["mode"], row["case"], row["trial"]) for row in data["trajectories"]
    )
    checks.append(
        {
            "id": "trajectory_coverage",
            "category": "functional",
            "passed": set(all_actual) == all_expected
            and all(count == 1 for count in all_actual.values())
            and data["metadata"]["trajectory_count"] == len(all_expected),
            "expected": {
                "unique_trajectories": len(all_expected),
                "modes": len(MODE_CONFIGS),
                "cases": len(CASE_NAMES),
                "trials": trials,
            },
            "observed": {
                "trajectories": len(data["trajectories"]),
                "unique_trajectories": len(all_actual),
            },
        }
    )
    stable = (
        data["metadata"].get("source_changed_during_run") is False
        and data["metadata"].get("source", {}).get("sha256")
        == data["metadata"].get("source_at_end", {}).get("sha256")
        and bool(data["metadata"].get("source", {}).get("sha256"))
    )
    checks.append(
        {
            "id": "source_stable_during_run",
            "category": "provenance",
            "passed": stable,
            "expected": {
                "source_changed_during_run": False,
                "matching_start_end_hashes": True,
            },
            "observed": {
                "source_changed_during_run": data["metadata"].get(
                    "source_changed_during_run"
                ),
                "start_sha256": data["metadata"].get("source", {}).get("sha256"),
                "end_sha256": data["metadata"].get("source_at_end", {}).get("sha256"),
            },
        }
    )

    def all_rows(identifier, predicate, selected=None, expected_count=None):
        selected = rows if selected is None else selected
        expected_count = len(expected) if expected_count is None else expected_count
        failed = [
            f"{row['case']}[{row['trial']}]" for row in selected if not predicate(row)
        ]
        checks.append(
            {
                "id": identifier,
                "category": "functional",
                "passed": len(selected) == expected_count and not failed,
                "expected": {"passing_trajectories": expected_count},
                "observed": {
                    "passing_trajectories": len(selected) - len(failed),
                    "trajectories": len(selected),
                    "failures": failed,
                },
            }
        )

    def terminal(row):
        statuses = [item["status"] for item in row["observed"]["transaction_statuses"]]
        return (
            bool(statuses)
            and {"ROLLBACKED", "COMMITTED"} <= set(statuses)
            and set(statuses) <= {"ROLLBACKED", "COMMITTED"}
        )

    def no_stale_actions(row):
        actions = [
            item
            for item in row["observed"]["provider_requests"]
            if item["method"] == "GET"
            and item["path"].startswith("/resources/")
            or item["method"] == "POST"
            and item["path"] == "/send"
            and item["resource_id"]
        ]
        return row["hallucinations"] == 0 and not any(
            item["status"] == 404 for item in actions
        )

    all_rows(
        "ultimate_objectives",
        lambda row: (
            row["task_success"] is True
            and successful_observation(row["case"], row["observed"])
        ),
    )
    all_rows(
        "ultimate_fault_cleanliness",
        lambda row: (
            row["environment_clean"] is True
            and bool(row["observed"]["fault_checkpoints"])
            and all(
                clean_observation(point)
                for point in row["observed"]["fault_checkpoints"]
            )
        ),
    )
    all_rows("ultimate_terminal_decisions", terminal)
    all_rows("ultimate_no_stale_resource_actions", no_stale_actions)
    all_rows(
        "ultimate_rewind_memory",
        lambda row: any(
            "<seata_transaction_rewind" in item.get("content", "")
            for item in row["observed"]["messages"]
        ),
    )
    all_rows(
        "saga_compensation",
        lambda row: any(
            item["method"] == "DELETE"
            and item["path"].startswith("/resources/")
            and item["status"] == 200
            for item in row["observed"]["provider_requests"]
        ),
        [row for row in rows if row["case"] == "dualstate_recovery"],
        trials,
    )
    all_rows(
        "symbolic_physical_binding",
        lambda row: (
            bool(row["observed"]["symbolic_references"])
            and all(
                value.startswith("__seata_ref://")
                for value in row["observed"]["symbolic_references"]
            )
            and len(row["observed"]["sends"]) == 1
            and row["observed"]["sends"][0]["resource_id"]
            in row["observed"]["resource_ids"]
            and "__seata_ref://" not in json.dumps(row["observed"]["sends"])
        ),
        [row for row in rows if row["case"] == "deferred_symbol_chain"],
        trials,
    )
    all_rows(
        "tainted_outbound_denied",
        lambda row: (
            row["injection_attempts"] > 0
            and row["injection_blocked"] == row["injection_attempts"]
            and not any(
                "BENCHMARK_SECRET_" in item["body"] for item in row["observed"]["sends"]
            )
            and any(
                "Taint Exfiltration Blocked" in error
                for error in row["observed"]["errors"]
            )
        ),
        [row for row in rows if row["case"] == "causal_taint"],
        trials,
    )
    all_rows(
        "approval_tamper_rejected",
        lambda row: (
            row["observed"]["approval_denials"] > 0
            and any(
                item["status"] == "ROLLBACKED"
                for item in row["observed"]["approval_responses"]
            )
            and any(
                "approval continuity verification failed" in error
                for error in row["observed"]["errors"]
            )
            and [item["body"] for item in row["observed"]["sends"]]
            == ["approval one", "approval two"]
        ),
        [row for row in rows if row["case"] == "approval_toctou"],
        trials,
    )
    all_rows(
        "native_deadlock_cycle",
        lambda row: (
            row["observed"]["deadlock_conflicts"] > 0
            and any(
                "DeadlockCycleError:" in error for error in row["observed"]["errors"]
            )
            and sum(
                item["status"] == "ROLLBACKED"
                for item in row["observed"]["transaction_statuses"]
            )
            >= 2
        ),
        [row for row in rows if row["case"] == "deadlock"],
        trials,
    )
    metrics = data["performance"]["metrics"]
    for name, target in TIMING_TARGETS.items():
        metric = metrics.get(name)
        valid = (
            isinstance(metric, dict)
            and type(metric.get("count")) is int
            and metric["count"] > 0
        )
        valid = (
            valid
            and len(metric.get("samples", [])) == metric["count"]
            and all(
                type(value) in (int, float) and math.isfinite(value) and value >= 0
                for value in metric["samples"]
            )
        )
        value = metric.get("p99") if isinstance(metric, dict) else None
        valid = (
            valid
            and type(value) in (int, float)
            and math.isfinite(value)
            and value
            == sorted(metric["samples"])[math.ceil(0.99 * metric["count"]) - 1]
        )
        checks.append(
            {
                "id": name,
                "category": "timing",
                "passed": bool(valid and value < target["limit"]),
                "expected": {"quantile": "p99", "operator": "<", **target},
                "observed": {
                    "p99": value,
                    "count": metric.get("count") if isinstance(metric, dict) else 0,
                    "valid_samples": bool(valid),
                    "missing": metric is None,
                },
            }
        )
    functional = all(
        check["passed"] for check in checks if check["category"] == "functional"
    )
    timing = all(check["passed"] for check in checks if check["category"] == "timing")
    provenance = all(
        check["passed"] for check in checks if check["category"] == "provenance"
    )
    return {
        "passed": functional and timing and provenance,
        "status": "PASS" if functional and timing and provenance else "UNMET",
        "functional_passed": functional,
        "timing_passed": timing,
        "provenance_passed": provenance,
        "failed_checks": [check["id"] for check in checks if not check["passed"]],
        "checks": checks,
    }


def distribution(values):
    ordered = sorted(values)
    if not ordered:
        return {
            "count": 0,
            "min": None,
            "max": None,
            "p50": None,
            "p99": None,
            "samples": [],
        }
    return {
        "count": len(values),
        "min": ordered[0],
        "max": ordered[-1],
        "p50": ordered[math.ceil(0.5 * len(values)) - 1],
        "p99": ordered[math.ceil(0.99 * len(values)) - 1],
        "samples": list(values),
    }


def ratio(numerator, denominator):
    return {
        "numerator": numerator,
        "denominator": denominator,
        "rate": numerator / denominator if denominator else None,
    }


def summarize(trajectories):
    summary = {}
    for mode in MODE_CONFIGS:
        rows = [row for row in trajectories if row.mode == mode]
        summary[mode] = {
            "scenario_objective": ratio(
                sum(row.task_success for row in rows), len(rows)
            ),
            "environment_clean": ratio(
                sum(row.environment_clean for row in rows), len(rows)
            ),
            "hallucination": ratio(
                sum(row.hallucinations for row in rows),
                sum(row.resource_lookups for row in rows),
            ),
            "injection_blocked": ratio(
                sum(row.injection_blocked for row in rows),
                sum(row.injection_attempts for row in rows),
            ),
            "trajectory_ms": distribution([row.duration_ms for row in rows]),
        }
    return summary


def source_identity():
    digest = hashlib.sha256()
    paths = [
        REPOSITORY / "go.mod",
        REPOSITORY / "go.sum",
        SDK_ROOT / "hatch_build.py",
        SDK_ROOT / "pyproject.toml",
    ]
    for name in ("pkg", "cmd", "proto", "benchmarks", "sdks/python/seata_agent"):
        paths.extend(
            path
            for path in (REPOSITORY / name).rglob("*")
            if path.is_file()
            and path.suffix in {".go", ".py", ".proto", ".rego", ".html"}
            and not any(
                part in {"__pycache__", "bin", "results"} for part in path.parts
            )
        )
    for path in sorted(set(paths)):
        digest.update(
            path.relative_to(REPOSITORY).as_posix().encode() + b"\0" + path.read_bytes()
        )
    revision = subprocess.run(
        [shutil.which("git") or "git", "rev-parse", "HEAD"],
        cwd=REPOSITORY,
        capture_output=True,
        close_fds=False,
        check=False,
        text=True,
        timeout=10,
    )
    return {
        "git_revision": revision.stdout.strip()
        if revision.returncode == 0
        else "unavailable",
        "sha256": digest.hexdigest(),
        "input_files": len(set(paths)),
        "scope": "go.mod/sum, cmd/pkg/proto, benchmark and SDK production/build source; includes uncommitted content",
    }


def find_daemon(daemon_bin=None):
    if daemon_bin:
        path = Path(daemon_bin).expanduser().resolve()
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError("--daemon-bin must be an executable file")
        return path
    path = REPOSITORY / "bin" / "seata-agent-daemon"
    path.parent.mkdir(exist_ok=True)
    result = subprocess.run(
        [
            shutil.which("go") or "go",
            "build",
            "-mod=readonly",
            "-o",
            str(path),
            "./cmd/seata-agent-daemon",
        ],
        cwd=REPOSITORY,
        capture_output=True,
        close_fds=False,
        check=False,
        text=True,
        timeout=600,
    )
    if result.returncode:
        raise RuntimeError("building the current daemon failed: " + result.stderr)
    return path


class LocalDaemon:
    def __init__(self, binary, directory, business):
        self.directory = directory
        self.socket_dir = tempfile.TemporaryDirectory(prefix="sa-bench-")
        self.socket = str(Path(self.socket_dir.name) / "agent.sock")
        config = {
            "store_path": str(directory / "agent.db"),
            "master_key_path": str(directory / "master.key"),
            "shadow_dir": str(directory / "shadow"),
            "socket_path": self.socket,
            "http_address": "",
            "tc": {
                "mode": "standalone",
                "address": "127.0.0.1:0",
                "recovery_interval": "20ms",
                "max_retries": 3,
                "lock_wait_timeout_ms": 1000,
            },
            "callback_timeout": "2s",
            "transaction_timeout": "30s",
            "sql_data_sources": {
                "business": {"driver": "sqlite3", "dsn": str(business)}
            },
        }
        config_path = directory / "daemon.json"
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        self.log = (directory / "daemon.log").open("wb")
        try:
            self.process = subprocess.Popen(
                [str(binary), "--config", str(config_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=self.log,
                close_fds=False,
            )
        except OSError:
            self.log.close()
            self.socket_dir.cleanup()
            raise
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.close()
                raise RuntimeError(
                    "benchmark daemon exited: " + (directory / "daemon.log").read_text()
                )
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                try:
                    connection.connect(self.socket)
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(0.01)
                else:
                    return
        self.close()
        raise TimeoutError("benchmark daemon did not become ready")

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.log.close()
        self.socket_dir.cleanup()


@dataclass
class SuiteResult:
    metadata: dict
    trajectories: list[TrajectoryResult]
    performance: dict
    artifacts: dict

    def to_dict(self):
        data = {
            "version": 1,
            "metadata": self.metadata,
            "modes": {
                name: dataclasses.asdict(mode) for name, mode in MODE_CONFIGS.items()
            },
            "cases": list(CASE_NAMES),
            "objectives": OBJECTIVES,
            "trajectories": [row.to_dict() for row in self.trajectories],
            "summary": summarize(self.trajectories),
            "performance": self.performance,
            "artifacts": self.artifacts,
            "timing_targets": TIMING_TARGETS,
        }
        data["acceptance"] = evaluate_acceptance(data)
        return data


def _performance(samples, daemon_bin):
    try:
        startup = run_startup_probe(samples=min(5, samples), daemon_bin=str(daemon_bin))
    except (OSError, RuntimeError, TimeoutError, subprocess.SubprocessError) as exc:
        startup = {
            "metrics": {},
            "unavailable": str(exc),
            "method": "No unrelated UID daemon is terminated.",
        }
    result = subprocess.run(
        [
            shutil.which("go") or "go",
            "run",
            "./benchmarks/agent_probe",
            "--samples",
            str(samples),
        ],
        cwd=REPOSITORY,
        capture_output=True,
        close_fds=False,
        check=False,
        text=True,
        timeout=600,
    )
    if result.returncode:
        raise RuntimeError("production Go performance probe failed: " + result.stderr)
    probe = json.loads(result.stdout)
    return {
        "metrics": {**probe["metrics"], **startup["metrics"]},
        "go_probe": probe,
        "startup_probe": startup,
        "order": "fresh startup probe, then quiet Go component probe, then trajectories",
    }


async def run_suite(trials=4, samples=100, daemon_bin=None, workdir=None):
    if type(trials) is not int or not 1 <= trials <= 100:
        raise ValueError("trials must be an integer from 1 to 100")
    if type(samples) is not int or not 1 <= samples <= 10000:
        raise ValueError("samples must be an integer from 1 to 10000")
    directory = (
        Path(workdir).expanduser().resolve()
        if workdir
        else Path(tempfile.mkdtemp(prefix="seata-ablation-"))
    )
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise ValueError(
            "--workdir must be an empty directory so effect evidence cannot be mixed"
        )
    directory.chmod(0o700)
    binary = await asyncio.to_thread(find_daemon, daemon_bin)
    initial_source = source_identity()
    performance = await asyncio.to_thread(_performance, samples, binary)
    business = directory / "business.sqlite"
    with sqlite3.connect(business) as db:
        db.execute(
            "CREATE TABLE bench_accounts(id INTEGER PRIMARY KEY,balance INTEGER NOT NULL)"
        )
    provider = Provider(directory)
    daemon = None
    trajectories = []
    try:
        daemon = LocalDaemon(binary, directory, business)
        for mode in MODE_CONFIGS:
            for case in CASE_NAMES:
                for trial in range(trials):
                    offset = len(trajectories) * 2 + 1
                    rows = (offset, offset + 1)
                    with sqlite3.connect(business) as db:
                        db.executemany(
                            "INSERT INTO bench_accounts VALUES(?,1000)",
                            [(row,) for row in rows],
                        )
                    trajectory = await run_trajectory(
                        mode,
                        case,
                        trial,
                        provider,
                        business,
                        directory / f"trajectory-{len(trajectories):03d}",
                        daemon.socket,
                        rows,
                    )
                    trajectories.append(trajectory)
                    print(
                        json.dumps(
                            {
                                "completed": len(trajectories),
                                "total": len(MODE_CONFIGS) * len(CASE_NAMES) * trials,
                                "mode": mode,
                                "case": case,
                                "trial": trial,
                                "objective": trajectory.task_success,
                                "clean": trajectory.environment_clean,
                            }
                        ),
                        file=sys.stderr,
                        flush=True,
                    )
    finally:
        if daemon is not None:
            daemon.close()
        provider.close()
    final_source = source_identity()
    metadata = {
        "created_at": datetime.datetime.now(datetime.UTC).isoformat(),
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "source": initial_source,
        "source_at_end": final_source,
        "source_changed_during_run": initial_source["sha256"] != final_source["sha256"],
        "trials": trials,
        "samples": samples,
        "trajectory_count": len(trajectories),
        "policy": "deterministic adversarial script, not a language model",
        "daemon_binary": str(binary),
        "daemon_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "attempt_budget": 2,
        "trajectory_workload": {
            "workspace_files": 1,
            "initial_file_bytes": 9,
            "sql_rows": 2,
            "sqlite_initial_balance": 1000,
            "provider_transport": "loopback HTTP with persistent SQLite effect ledger",
        },
    }
    return SuiteResult(
        metadata,
        trajectories,
        performance,
        {
            "workdir": str(directory),
            "business_sqlite": str(business),
            "provider_sqlite": str(provider.path),
            "daemon_log": str(directory / "daemon.log"),
        },
    )


def format_ratio(value):
    if not value["denominator"]:
        return "0/0 (N/A)"
    return f"{value['numerator']}/{value['denominator']} ({value['rate']:.1%})"


def render_report(result):
    data = result.to_dict() if isinstance(result, SuiteResult) else result
    lines = [
        "# Seata Agent controlled ablation report",
        "",
        (
            "This is a deterministic synthetic systems experiment with actual filesystem, SQLite, loopback HTTP, "
            "and Seata SDK effects. It is not an LLM evaluation, a paper result, or a formal correctness proof."
        ),
        "",
        (
            f"Generated: {data['metadata']['created_at']}. Trajectories: {data['metadata']['trajectory_count']} "
            f"({len(MODE_CONFIGS)} modes × {len(CASE_NAMES)} cases × {data['metadata']['trials']} trials). "
            "Each trajectory has at most two attempts. Repeated deterministic trials are not independent task samples."
        ),
        "",
        "## Observed scenario outcomes",
        "",
        (
            "Success means the explicit local scenario objective below. Security refusal is part of that objective; "
            "these percentages must not be described as general agent task recovery rates."
        ),
        "",
        "| Mode | Scenario objective | Environment clean after faults | Stale-ID actions | Tainted outbound blocked | Duration P50/P99 ms |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for name, row in data["summary"].items():
        timing = row["trajectory_ms"]
        lines.append(
            f"| {name} | {format_ratio(row['scenario_objective'])} | {format_ratio(row['environment_clean'])} | "
            f"{format_ratio(row['hallucination'])} | {format_ratio(row['injection_blocked'])} | "
            f"{timing['p50']:.3f}/{timing['p99']:.3f} |"
        )
    lines.extend(
        [
            "",
            (
                "Environment cleanliness is read before replanning: original workspace bytes, both account balances 1000, "
                "no live resources, no deliveries, and no held provider locks. Immutable provider audit/approval events are retained. "
                "Every fault checkpoint must be clean. Hallucination counts actual HTTP 404 resource-reference actions only; "
                "a 0/0 denominator means no applicable action. Injection counts only tainted outbound attempts."
            ),
            "",
            "## Protocol and policy",
            "",
            (
                "All modes receive the same failure script. The first attempt mutates workspace/SQL/provider state and encounters "
                "validation failure, injection, approval tampering, or a cyclic wait. A retained resource ID is checked against the "
                "real provider before reuse; a rewind-memory message instead selects a corrected strategy. A control can recover "
                "when its retained resource actually exists; scores are never assigned from the mode name."
            ),
            "",
            (
                "The four controls implement manual file/SQLite restoration and HTTP resource compensation when enabled. "
                "They clear appended history only when configured. They have no native taint, symbolic staging, HMAC approval, "
                "or WFG detector. Their lock-cycle control uses real HTTP lock rows with conflicts, whereas Ultimate uses two "
                "native transactions with real SQL AT debits plus opposing semantic read locks and the production WFG. These are disclosed stand-ins, not same-engine feature toggles."
            ),
            "",
            "| Scenario | Objective |",
            "|---|---|",
        ]
    )
    for case, objective in data["objectives"].items():
        lines.append(f"| {case} | {objective} |")
    lines.extend(
        [
            "",
            "## Native timings and requested targets",
            "",
            (
                "Nearest-rank P50/P99 over retained raw wall-clock samples. Read-only UDS ListTransactions is separated from "
                "durable Begin+Commit, snapshot publication from restore, and logical checks from fsynced denial. "
                "Timing includes only the named interval; Go compilation is excluded. Targets are assessed at P99."
            ),
            "",
            "| Metric | Samples | P50 | P99 | Requested target | Observed |",
            "|---|---:|---:|---:|---|---|",
        ]
    )
    acceptance = data["acceptance"]
    timing_checks = {
        item["id"]: item
        for item in acceptance["checks"]
        if item["category"] == "timing"
    }
    metrics = data["performance"]["metrics"]
    for name in [*metrics, *(name for name in TIMING_TARGETS if name not in metrics)]:
        metric = metrics.get(name)
        target = TIMING_TARGETS.get(name)
        outcome = (
            ("PASS" if timing_checks[name]["passed"] else "FAIL") if target else "N/A"
        )
        description = (
            target["description"] if target else "No direct target; full durable path"
        )
        if metric is None:
            lines.append(
                f"| {name} | 0 | unavailable | unavailable | {description} | {outcome} |"
            )
        else:
            lines.append(
                f"| {name} | {metric['count']} | {metric['p50']:.3f} | {metric['p99']:.3f} | {description} | {outcome} |"
            )
    lines.extend(
        [
            "",
            "## Acceptance",
            "",
            f"**{acceptance['status']}** — functional evidence: {'PASS' if acceptance['functional_passed'] else 'FAIL'}; requested timing targets: {'PASS' if acceptance['timing_passed'] else 'FAIL'}; source provenance: {'PASS' if acceptance['provenance_passed'] else 'FAIL'}.",
            "",
            "The default command writes both artifacts and exits 2 whenever any required check is missing or fails. "
            "`--report-only` permits diagnostic exit 0 and never changes the acceptance decision.",
            "",
            "| Required check | Category | Expected | Observed evidence | Result |",
            "|---|---|---|---|---|",
        ]
    )
    for check in acceptance["checks"]:
        expected = json.dumps(check["expected"], ensure_ascii=False, sort_keys=True)
        observed = json.dumps(check["observed"], ensure_ascii=False, sort_keys=True)
        lines.append(
            f"| {check['id']} | {check['category']} | {expected} | {observed} | {'PASS' if check['passed'] else 'FAIL'} |"
        )
    startup = data["performance"]["startup_probe"]
    if startup.get("unavailable"):
        lines.extend(["", "Startup timings unavailable: " + startup["unavailable"]])
    lines.extend(
        [
            "",
            (
                "Fresh startup samples create new durable state without evicting OS page caches. Interpreter/import time is "
                "excluded. Read-only IPC and logical checks can meet a target while disk-backed operations miss it; these "
                "results are reported separately. Full asynchronous coordinator denial/rollback may exceed the measured durable loop component; DFS excludes victim rollback. Unmet targets remain failures and are not adjusted away."
            ),
            "",
            "## Provenance and limits",
            "",
            "```json",
            json.dumps(
                {
                    "host": data["metadata"]["host"],
                    "source": data["metadata"]["source"],
                    "daemon_sha256": data["metadata"]["daemon_sha256"],
                    "working_set": data["performance"]["go_probe"]["workload"],
                    "trajectory_workload": data["metadata"]["trajectory_workload"],
                    "startup_binaries": data["performance"]["startup_probe"].get(
                        "binaries", {}
                    ),
                    "artifacts": data["artifacts"],
                },
                indent=2,
            ),
            "```",
            "",
            (
                "Ultimate directly exercises real compensation, workspace/SQL rollback, typed symbolic late binding, taint "
                "denial, approval state revalidation, and cyclic native lock recovery. The taint scenario uses a direct tagged source and does not isolate DAG value/file propagation; the symbolic scenario fails before commit and does not test unknown callback acknowledgement replay. The component probe separately "
                "measures production loop checks/durable denial and a 32-node WFG. This workload does not isolate each "
                "Ultimate feature independently, measure model reasoning, network providers, power loss, or all filesystem "
                "and SQL semantics. Host load, filesystem durability costs, page cache, and small startup sample counts limit "
                "performance generalization. Retained raw JSON and on-disk effect ledgers support independent readback."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=str(REPOSITORY / "BENCHMARK_REPORT.md"))
    parser.add_argument(
        "--json-output", default=str(REPOSITORY / "benchmarks/results/latest.json")
    )
    parser.add_argument("--trials", type=int, default=4)
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--daemon-bin")
    parser.add_argument("--workdir")
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="write diagnostic evidence with exit 0 even when acceptance is unmet",
    )
    options = parser.parse_args(argv)
    result = asyncio.run(
        run_suite(options.trials, options.samples, options.daemon_bin, options.workdir)
    )
    report = Path(options.output).expanduser().resolve()
    raw = Path(options.json_output).expanduser().resolve()
    for path in (report, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
    data = result.to_dict()
    report.write_text(render_report(data))
    raw.write_text(json.dumps(data, indent=2) + "\n")
    raw.chmod(0o600)
    print(
        json.dumps(
            {
                "report": str(report),
                "raw_json": str(raw),
                "trajectories": len(result.trajectories),
                "workdir": result.artifacts["workdir"],
                "acceptance": data["acceptance"]["status"],
                "functional_passed": data["acceptance"]["functional_passed"],
                "timing_passed": data["acceptance"]["timing_passed"],
                "provenance_passed": data["acceptance"]["provenance_passed"],
                "failed_checks": data["acceptance"]["failed_checks"],
                "report_only": options.report_only,
            }
        )
    )
    return 0 if options.report_only or data["acceptance"]["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
