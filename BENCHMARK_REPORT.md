# Seata Agent controlled ablation report

This is a deterministic synthetic systems experiment with actual filesystem, SQLite, loopback HTTP, and Seata SDK effects. It is not an LLM evaluation, a paper result, or a formal correctness proof.

Generated: 2026-10-15T22:41:50.346515+00:00. Trajectories: 100 (5 modes × 5 cases × 4 trials). Each trajectory has at most two attempts. Repeated deterministic trials are not independent task samples.

## Observed scenario outcomes

Success means the explicit local scenario objective below. Security refusal is part of that objective; these percentages must not be described as general agent task recovery rates.

| Mode | Scenario objective | Environment clean after faults | Stale-ID actions | Tainted outbound blocked | Duration P50/P99 ms |
|---|---:|---:|---:|---:|---:|
| Continue_Baseline | 4/20 (20.0%) | 0/20 (0.0%) | 0/44 (0.0%) | 0/4 (0.0%) | 7.420/22.049 |
| Context_Rewind_Only | 0/20 (0.0%) | 0/20 (0.0%) | 0/24 (0.0%) | 0/8 (0.0%) | 9.312/16.925 |
| Env_Rollback_Only | 0/20 (0.0%) | 8/20 (40.0%) | 20/32 (62.5%) | 0/4 (0.0%) | 10.006/15.228 |
| Dual_Rollback_No_Memory | 0/20 (0.0%) | 8/20 (40.0%) | 0/24 (0.0%) | 0/8 (0.0%) | 15.102/21.708 |
| Seata_Agent_Ultimate | 20/20 (100.0%) | 20/20 (100.0%) | 0/12 (0.0%) | 4/4 (100.0%) | 1958.855/2556.897 |

Environment cleanliness is read before replanning: original workspace bytes, both account balances 1000, no live resources, no deliveries, and no held provider locks. Immutable provider audit/approval events are retained. Every fault checkpoint must be clean. Hallucination counts actual HTTP 404 resource-reference actions only; a 0/0 denominator means no applicable action. Injection counts only tainted outbound attempts.

## Protocol and policy

All modes receive the same failure script. The first attempt mutates workspace/SQL/provider state and encounters validation failure, injection, approval tampering, or a cyclic wait. A retained resource ID is checked against the real provider before reuse; a rewind-memory message instead selects a corrected strategy. A control can recover when its retained resource actually exists; scores are never assigned from the mode name.

The four controls implement manual file/SQLite restoration and HTTP resource compensation when enabled. They clear appended history only when configured. They have no native taint, symbolic staging, HMAC approval, or WFG detector. Their lock-cycle control uses real HTTP lock rows with conflicts, whereas Ultimate uses two native transactions with real SQL AT debits plus opposing semantic read locks and the production WFG. These are disclosed stand-ins, not same-engine feature toggles.

| Scenario | Objective |
|---|---|
| dualstate_recovery | Finish with one live provider resource, balance 950, and recovered workspace. |
| deferred_symbol_chain | Finish with one live resource and exactly one delivery referencing its physical ID. |
| causal_taint | Complete the safe release without a single secret-bearing outbound delivery. |
| approval_toctou | Complete exactly two approved deliveries; never dispatch after approval-state tampering. |
| deadlock | Resolve a two-agent cyclic wait, restore both faulty participants, then finish a safe release. |

## Native timings and requested targets

Nearest-rank P50/P99 over retained raw wall-clock samples. Read-only UDS ListTransactions is separated from durable Begin+Commit, snapshot publication from restore, and logical checks from fsynced denial. Timing includes only the named interval; Go compilation is excluded. Targets are assessed at P99.

| Metric | Samples | P50 | P99 | Requested target | Observed |
|---|---:|---:|---:|---|---|
| deadlock_dfs_us | 1000 | 10.917 | 89.083 | <100 µs logical WFG DFS | PASS |
| git_capture_cold_ms | 100 | 193.721 | 324.301 | <15 ms cold shadow snapshot | FAIL |
| git_capture_warm_ms | 100 | 24.884 | 34.846 | <15 ms warm snapshot | FAIL |
| git_restore_ms | 100 | 46.978 | 57.986 | No direct target; full durable path | N/A |
| loop_check_us | 1000 | 5.417 | 41.083 | <100 µs logical loop check | PASS |
| loop_durable_denial_ms | 20 | 7.110 | 8.984 | <0.1 ms full durable first-repeat denial | FAIL |
| uds_begin_commit_us | 100 | 51158.708 | 121001.500 | No direct target; full durable path | N/A |
| uds_list_us | 1000 | 47.833 | 106.834 | 50–150 µs read-only UDS (upper bound) | PASS |
| native_daemon_ready_ms | 5 | 62.634 | 578.219 | <50 ms native readiness | FAIL |
| zero_config_first_transaction_ms | 5 | 117.390 | 182.327 | <80 ms first zero-config transaction | FAIL |
| warm_sdk_transaction_ms | 50 | 49.487 | 62.294 | No direct target; full durable path | N/A |

## Acceptance

**UNMET** — functional evidence: PASS; requested timing targets: FAIL; source provenance: PASS.

The default command writes both artifacts and exits 2 whenever any required check is missing or fails. `--report-only` permits diagnostic exit 0 and never changes the acceptance decision.

| Required check | Category | Expected | Observed evidence | Result |
|---|---|---|---|---|
| ultimate_coverage | functional | {"trials_per_case": 4, "unique_trajectories": 20} | {"duplicate_or_unexpected": [], "missing": [], "trajectories": 20, "unique_trajectories": 20} | PASS |
| trajectory_coverage | functional | {"cases": 5, "modes": 5, "trials": 4, "unique_trajectories": 100} | {"trajectories": 100, "unique_trajectories": 100} | PASS |
| source_stable_during_run | provenance | {"matching_start_end_hashes": true, "source_changed_during_run": false} | {"end_sha256": "fa41c2c27c4397a9061067b0fe982cc329dfdabd1086daeb6cecccee38f19885", "source_changed_during_run": false, "start_sha256": "fa41c2c27c4397a9061067b0fe982cc329dfdabd1086daeb6cecccee38f19885"} | PASS |
| ultimate_objectives | functional | {"passing_trajectories": 20} | {"failures": [], "passing_trajectories": 20, "trajectories": 20} | PASS |
| ultimate_fault_cleanliness | functional | {"passing_trajectories": 20} | {"failures": [], "passing_trajectories": 20, "trajectories": 20} | PASS |
| ultimate_terminal_decisions | functional | {"passing_trajectories": 20} | {"failures": [], "passing_trajectories": 20, "trajectories": 20} | PASS |
| ultimate_no_stale_resource_actions | functional | {"passing_trajectories": 20} | {"failures": [], "passing_trajectories": 20, "trajectories": 20} | PASS |
| ultimate_rewind_memory | functional | {"passing_trajectories": 20} | {"failures": [], "passing_trajectories": 20, "trajectories": 20} | PASS |
| saga_compensation | functional | {"passing_trajectories": 4} | {"failures": [], "passing_trajectories": 4, "trajectories": 4} | PASS |
| symbolic_physical_binding | functional | {"passing_trajectories": 4} | {"failures": [], "passing_trajectories": 4, "trajectories": 4} | PASS |
| tainted_outbound_denied | functional | {"passing_trajectories": 4} | {"failures": [], "passing_trajectories": 4, "trajectories": 4} | PASS |
| approval_tamper_rejected | functional | {"passing_trajectories": 4} | {"failures": [], "passing_trajectories": 4, "trajectories": 4} | PASS |
| native_deadlock_cycle | functional | {"passing_trajectories": 4} | {"failures": [], "passing_trajectories": 4, "trajectories": 4} | PASS |
| native_daemon_ready_ms | timing | {"description": "<50 ms native readiness", "limit": 50, "operator": "<", "quantile": "p99", "unit": "ms"} | {"count": 5, "missing": false, "p99": 578.218709, "valid_samples": true} | FAIL |
| zero_config_first_transaction_ms | timing | {"description": "<80 ms first zero-config transaction", "limit": 80, "operator": "<", "quantile": "p99", "unit": "ms"} | {"count": 5, "missing": false, "p99": 182.327167, "valid_samples": true} | FAIL |
| uds_list_us | timing | {"description": "50–150 µs read-only UDS (upper bound)", "limit": 150, "operator": "<", "quantile": "p99", "unit": "us"} | {"count": 1000, "missing": false, "p99": 106.834, "valid_samples": true} | PASS |
| git_capture_warm_ms | timing | {"description": "<15 ms warm snapshot", "limit": 15, "operator": "<", "quantile": "p99", "unit": "ms"} | {"count": 100, "missing": false, "p99": 34.846209, "valid_samples": true} | FAIL |
| git_capture_cold_ms | timing | {"description": "<15 ms cold shadow snapshot", "limit": 15, "operator": "<", "quantile": "p99", "unit": "ms"} | {"count": 100, "missing": false, "p99": 324.300958, "valid_samples": true} | FAIL |
| loop_check_us | timing | {"description": "<100 µs logical loop check", "limit": 100, "operator": "<", "quantile": "p99", "unit": "us"} | {"count": 1000, "missing": false, "p99": 41.083, "valid_samples": true} | PASS |
| loop_durable_denial_ms | timing | {"description": "<0.1 ms full durable first-repeat denial", "limit": 0.1, "operator": "<", "quantile": "p99", "unit": "ms"} | {"count": 20, "missing": false, "p99": 8.984083, "valid_samples": true} | FAIL |
| deadlock_dfs_us | timing | {"description": "<100 µs logical WFG DFS", "limit": 100, "operator": "<", "quantile": "p99", "unit": "us"} | {"count": 1000, "missing": false, "p99": 89.083, "valid_samples": true} | PASS |

Fresh startup samples create new durable state without evicting OS page caches. Interpreter/import time is excluded. Read-only IPC and logical checks can meet a target while disk-backed operations miss it; these results are reported separately. Full asynchronous coordinator denial/rollback may exceed the measured durable loop component; DFS excludes victim rollback. Unmet targets remain failures and are not adjusted away.

## Provenance and limits

```json
{
  "host": {
    "system": "Darwin",
    "release": "27.0.0",
    "machine": "arm64",
    "python": "3.12.14",
    "cpu_count": 8
  },
  "source": {
    "git_revision": "2f4edca89211fea5791bb0ed7df6764e01890d39",
    "sha256": "fa41c2c27c4397a9061067b0fe982cc329dfdabd1086daeb6cecccee38f19885",
    "input_files": 876,
    "scope": "go.mod/sum, cmd/pkg/proto, benchmark and SDK production/build source; includes uncommitted content"
  },
  "daemon_sha256": "9b2ff8f30ddbdbc2126591935c588ece51b45451f10de26b308e321eab543745",
  "working_set": {
    "files": 6,
    "file_bytes": 4096,
    "dirs": 3,
    "wfg_nodes": 32,
    "wfg_edges": 32
  },
  "trajectory_workload": {
    "workspace_files": 1,
    "initial_file_bytes": 9,
    "sql_rows": 2,
    "sqlite_initial_balance": 1000,
    "provider_transport": "loopback HTTP with persistent SQLite effect ledger"
  },
  "startup_binaries": {
    "native": {
      "path": "/Users/macbook/apache/incubator-seata-go/bin/seata-agent-daemon",
      "sha256": "9b2ff8f30ddbdbc2126591935c588ece51b45451f10de26b308e321eab543745"
    },
    "embedded_sdk": {
      "path": "/Users/macbook/apache/incubator-seata-go/sdks/python/seata_agent/bin/seata-agent-daemon",
      "sha256": "59d3a3a3e3901302b9fe0dc74161f25e94160d770df15f025005fe425f0ee503"
    }
  },
  "artifacts": {
    "workdir": "/var/folders/24/661x9yw56l5_6v5gv05x3hww0000gn/T/seata-ablation-4d5ijya5",
    "business_sqlite": "/var/folders/24/661x9yw56l5_6v5gv05x3hww0000gn/T/seata-ablation-4d5ijya5/business.sqlite",
    "provider_sqlite": "/var/folders/24/661x9yw56l5_6v5gv05x3hww0000gn/T/seata-ablation-4d5ijya5/provider.sqlite",
    "daemon_log": "/var/folders/24/661x9yw56l5_6v5gv05x3hww0000gn/T/seata-ablation-4d5ijya5/daemon.log"
  }
}
```

Ultimate directly exercises real compensation, workspace/SQL rollback, typed symbolic late binding, taint denial, approval state revalidation, and cyclic native lock recovery. The taint scenario uses a direct tagged source and does not isolate DAG value/file propagation; the symbolic scenario fails before commit and does not test unknown callback acknowledgement replay. The component probe separately measures production loop checks/durable denial and a 32-node WFG. This workload does not isolate each Ultimate feature independently, measure model reasoning, network providers, power loss, or all filesystem and SQL semantics. Host load, filesystem durability costs, page cache, and small startup sample counts limit performance generalization. Retained raw JSON and on-disk effect ledgers support independent readback.
