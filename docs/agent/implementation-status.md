# Seata-Agent implementation and verification

Source requirements: `gemini-code-1792075198443.md`, supplied by the user.
Development branch: `feature/agent-tx`.
The repository's canonical module is `seata.apache.org/seata-go/v2`; new imports and generated bindings preserve it.

| Phase | Status | Evidence |
| --- | --- | --- |
| 0 | Passed | Exact branch check and `go mod tidy`, exit 0. bbolt 1.3.8 / CEL 0.18.0 / OPA 0.63.0 selected for the Go 1.20 baseline. |
| 1 | Passed | 10 race tests; staticcheck (Go 1.20.14), exit 0. Protobuf generated using protoc 4.25.1, protoc-gen-go 1.33.0, protoc-gen-go-grpc 1.3.0. |
| 2 | Passed | 22 race tests; staticcheck and go vet, exit 0. Native TCP callbacks and remote TC mapping covered. |
| 3 | Passed | 96 race tests with related datasource packages; all real generic/native MySQL 8 and PostgreSQL 16 DML tests passed separately. Agent staticcheck and vet clean. |
| 4 | Passed | 41 race tests across policy, rewind and coordinator; agent staticcheck and vet clean. Real SQL backend regression passed after failure classification hardening. |
| 5 | Passed | Both binaries built with Go 1.20.14; 130 top-level race tests (231 including nested cases), staticcheck and vet clean. Real UDS/TCP, subprocess MCP/SSE/Streamable HTTP, restart, UI and CLI checks. |
| 6 | Passed | Editable dev install and all 65 Python tests passed (108.70 s), including actual daemon, durable callback outbox/reconnect, supervisor, current LangGraph/PydanticAI/MCP adapters, cancellation and unknown-result fences. Ruff, pip check and compileall clean. |
| 7 | Verification gates passed; latency requirement unmet | Final Go race gate: 139 top-level tests (250 including subtests), 17 tested packages plus generated bindings. Full repository: 98 tested packages, 23 without tests. Final Python: all 78 tests passed in 177.54 s, no skips. Staticcheck, vet, Ruff, pip check, compileall, wheel-content and ASF-header checks passed. Snapshot latency remains above 15 ms. |
| 8 | Passed | Config, TC and daemon race tests; actual silent subprocess UDS Begin/Commit, singleton and restart/key reuse verified. Cold ready 823 ms, restart 60 ms; startup target not yet met. |
| 9 | Passed | RM/rewind/coordinator race gate, real FIFO late binding, restart/receipt recovery and loop-breaker end-to-end cases. Read-only check 4.389 µs; durable first denial 8.345 ms, exceeding 0.1 ms target. |
| 10 | Passed | Policy/RM/coordinator/store race gate, encrypted causal provenance, real file propagation, HMAC tamper/late-taint revocation and background rollback tests. |
| 11 | Passed | TC/RM/SQL/coordinator/config/daemon race gate with actual generic and native MySQL/PostgreSQL, zero SQL skips. Native nullable RawBytes recovery fixed. Git-apply/GC, real deadlock victim/wakeup, failed-tool diffs and immutable partial POST tested. Logical three-node DFS 0.64–0.66 µs. |
| 12 | Passed | Both binaries built; MCP/HTTP race gate, real three-transport discovery/aggregate routing, CLI inspection, signed approvals and SSE lifetime tests. Official MCP client process QA verified actual VM/workspace rollback, one physical approved delivery and clean stdio. |
| 13 | Passed | Hatch editable install and six zero-argument end-to-end cases, actual L1/L2/L3 rollback, typed three-step binding, autoreplan, persistent loop breaker and synchronous SQL. Native platform wheel/no-Go installation/source rebuild tests; cancellation and pending-outcome regressions. |
| 14 | Functional scenarios passed; performance acceptance failed | Five modes × five cases × four trials; actual 100 trajectories and independently verified raw SQLite/HTTP/file evidence. Ultimate objectives/clean checkpoints 20/20, taint denials 4/4. UDS, logical loop check and WFG DFS P99 passed; five startup/snapshot/durable-denial targets failed. The exact default command retained all evidence and exited 2. |
| 15 | Functional verification passed; numerical performance acceptance remains open | Core race: 251 top-level tests, zero skips. Full repository race: 99 tested packages / 23 without tests, 1,796 top-level tests, seven existing legacy skips. Final test-only SQL hardening separately passed real-driver race tests. Python: 136 passed; real-model LangChain: three passed. New-scope staticcheck, full-repository vet, Ruff and all 171 ASF headers passed. Full staticcheck retains exactly 218 existing HEAD diagnostics, with zero new diagnostics. |

Verification uses an explicit fallback GOPROXY because the default proxy timed out in this environment. No global Go settings were changed.

Phase 8–15 requirements are supplied in `gemini-code-1792097414910.md`, superseding the earlier Phase 8–14 proposal. The phase gates run sequentially; work on the next phase begins only after the previous gate passes.

## Phase 8–15 final verification

The current regression used Go 1.20.14 and Python 3.12.14. Both the generic and native SQL paths ran against actual MySQL 8 and PostgreSQL 16, with no skipped agent database cases. The full repository race run needed `-gcflags=all=-l` for the existing gomonkey-based tests; no test assertions were disabled or relaxed.

```sh
go test -v -race ./pkg/agent/... ./cmd/seata-agent-daemon/... ./cmd/seata-agent-ctl/... ./benchmarks/agent_probe/...
go test -v -race -gcflags=all=-l -timeout=8m ./...
go vet ./...
staticcheck ./pkg/agent/... ./cmd/seata-agent-daemon/... ./cmd/seata-agent-ctl/... ./benchmarks/agent_probe/...
cd sdks/python
python -m pytest -v
python -m ruff check seata_agent tests examples
python -m pip check
python -m compileall -q seata_agent
```

The live LangChain release example additionally passed its actual-model commit, rollback and approval-TOCTOU scenarios using the user-provided loopback API. Its explicit optional `as_langchain_tool` adapter preserves the function schema and directs asynchronous LangChain dispatch to the SDK's asynchronous execution path. Five actual-daemon regression tests cover the adapter, including synchronous scope dispatch and rejection of mismatched invocation modes without an unawaited coroutine.

The final 136-test Python run passed in 257.09 seconds and includes all five packaging tests: executable native wheel contents, clean installation without Go, CLI argument forwarding, cached editable builds and recompilation from a source archive after a real embedded-asset change. All nine benchmark-harness tests passed, including actual default-CLI failure semantics and independent native effect readback. All four optional framework integrations are included in the wheel. The standalone quickstart/rollback/typed-L3 examples in the root guide ran unchanged, and the SDK guide's standalone examples and labelled fragments were checked against an actual daemon.

Whole-repository staticcheck exits nonzero on 218 legacy diagnostics. An isolated archive of HEAD, using the same current `go.mod` and `go.sum`, reproduced all 218 diagnostics with identical path/message/rule multiplicities; there were no new or removed diagnostics. This comparison does not imply that the legacy warnings are fixed. All newly introduced agent, daemon, CLI and probe packages pass staticcheck.

The final test-only hardening removed SQL mock drivers from both new scan and rollback-classification regressions. Real file-backed SQLite text/NULL images were restored and verified after reopening the database; three actual column schemas passed under `-race`. The rollback test observes a real business UPDATE, then closes the physical SQLite connection before invoking the real driver's rollback. An independent connection proves the physical row was restored, while the actual closed-driver error correctly keeps the coordinator's result uncertain. The seven top-level SQL failure tests (16 including subtests), seven related SQLite/row-diff tests, scoped vet and staticcheck all passed. No production behavior was changed for these tests.

`BENCHMARK_REPORT.md` and `benchmarks/results/latest.json` record the final 100-trajectory experiment and raw timing samples. Functional scenario success is distinct from timing acceptance: generating the report successfully does not make a `FAIL` timing row pass. The default runner writes both artifacts but exits 2 when any required functional outcome or latency target is unmet; `--report-only` explicitly permits report generation without accepting those failures. The deterministic experiment is not a model evaluation or a paper result. The observed snapshot, cold-start and durable first-denial latencies remain above requested bounds, so the request for every numerical benchmark target to pass is not signed off.

The final benchmark used source SHA-256 `fa41c2c27c4397a9061067b0fe982cc329dfdabd1086daeb6cecccee38f19885` (876 inputs), identical at the start and end. Its 21 acceptance checks passed all functional/provenance checks and failed exactly five timing checks:

| Required timing | Observed P99 | Target | Result |
| --- | ---: | ---: | --- |
| Native daemon readiness | 578.219 ms | <50 ms | FAIL |
| First zero-config SDK transaction, including durable Begin/Commit | 182.327 ms | <80 ms | FAIL |
| Cold shadow snapshot | 324.301 ms | <15 ms | FAIL |
| Warm shadow snapshot | 34.846 ms | <15 ms | FAIL |
| First durable loop-breaker denial | 8.984 ms | <0.1 ms | FAIL |
| Read-only UDS RPC | 106.834 µs | <150 µs | PASS |
| Logical loop check | 41.083 µs | <100 µs | PASS |
| 32-node WFG DFS | 89.083 µs | <100 µs | PASS |

The SDK-first interval explicitly includes more than supervisor startup; native readiness and full transaction costs are retained separately. The full durable denial interval already exceeds its target before coordinator RPC/rollback costs. Review found no small safe change that removes the measured synchronous-persistence gap on this host; durability and benchmark workloads were retained. These observations do not establish universal hardware limits.

An independent final audit verified all 100 retained workspace/SQL/provider readbacks, every report ratio and quantile, all 21 acceptance checks, the current source fingerprint and both daemon binaries. `benchmarks/results/final-audit.json` records that evidence consistency passed while benchmark timing acceptance remained `UNMET`. All test-owned database containers, daemons and probes were stopped; retained experiment files remain available for review.

## Durability and external execution boundaries

bbolt provides synchronous transactional copy-on-write persistence, not a write-ahead log. Recovery replays durable decisions. External callback handlers must implement idempotency using the stable command ID: a crash between a physical side effect and its acknowledgement cannot be made exactly-once by the daemon alone. Once physical commit starts, errors retain the commit decision for retry; they must not imply successful rollback.

Git snapshot latency depends on workspace size and storage. Any latency claim must come from measured workloads, not the proposal's universal 15 ms target.

## Phase 0–7 chaos and lifecycle evidence

The five Python chaos scenarios cover full SQL/workspace/Saga/deferred-action LIFO rollback and XML context rewind, empty rollback with delayed requests denied, claim TOCTOU rejection, concurrent semantic-lock isolation, and a real daemon SIGKILL midway through rollback. The crash case leaves SQL and the workspace dirty, lets an already-running compensation durably cache its exact receipt while the daemon is absent, and stops the SDK's rollback polling before restarting the same bbolt store/key. Only transaction-list polling runs until background recovery reaches `ROLLBACKED`; explicit recovery then retrieves the rewind. Both compensations run once and the deferred notification never executes.

Four Go end-to-end cases exercise real UDS gRPC, bbolt, SQLite, native Git snapshots, BeforeProbe and compensation callbacks across the same policy/rollback/lock boundaries. Lifecycle tests cover callbacks arriving during shutdown, a cancelled close waiter, journal writes still running in filesystem threads, and closing during supervisor startup. Official MCP transport timeouts, connection closure and post-effect schema-validation failures remain unresolved outcomes rather than false failure reports.

The Phase 0–7 commands used Go 1.20.14 and Python 3.12.14 with all then-supported framework extras installed:

```sh
go build -o bin/seata-agent-daemon ./cmd/seata-agent-daemon
go build -o bin/seata-agent-ctl ./cmd/seata-agent-ctl
go test -v -race ./pkg/agent/... ./cmd/seata-agent-daemon/... ./cmd/seata-agent-ctl/...
go test -gcflags=all=-l -timeout=5m ./...
cd sdks/python
python -m pytest -v
python -m ruff check seata_agent tests
python -m pip check
python -m compileall -q seata_agent
```

At the Phase 0–7 checkpoint, the SDK wheel contained the client, three optional integrations and package-relative protobuf bindings, and all 102 then-new Go/Python/proto/YAML/shell files had ASF headers. The current expanded counts are recorded above. Generated unimplemented base-service methods are standard protobuf scaffolding; the registered production Go service implements the full contract.

## Existing regression baseline

The unmodified HEAD and original dependency versions reproduce an instruction-cache failure in `TestGettyGlobalTransactionBegin` on Darwin ARM64. gomonkey 2.14.0 contains the [upstream cache invalidation fix](https://github.com/agiledragon/gomonkey/releases/tag/v2.14.0), so the test dependency is upgraded from 2.12.0 without changing legacy tests or exported APIs. The original failing test passed 10 consecutive runs with the fix. The complete Getty transaction, Getty remoting, and gRPC remoting packages subsequently passed with `-gcflags=all=-l -timeout=3m`; the no-session suites each take about 141 seconds and exceeded earlier 60/90-second diagnostic bounds. Final full-repository regression with `-gcflags=all=-l -timeout=5m` passed: 98 packages with tests and 23 without tests, including the new agent end-to-end package.

The default-environment Go run retains six unconditional skips already present in legacy tests, one existing MySQL decimal test requiring its datasource environment, and four optional agent generic/native MySQL/PostgreSQL backend cases. All four agent backend cases were separately exercised against real MySQL 8/PostgreSQL 16 during Phases 3 and 4. No legacy test was disabled or weakened to obtain the passing regression.

## Phase 0–7 snapshot measurement

After the final gates finished, three normal (non-race) benchmark runs each measured ten operations on this Darwin ARM64 host using six 4 KiB files across three directories:

| Operation | Final range |
| --- | --- |
| Cold capture, fresh private object database | 204.7–215.4 ms |
| Warm capture, new step index/ref/manifest | 26.1–27.9 ms |
| Restore, all six files changed beforehand | 48.4–55.1 ms |

These measurements include durable file and directory metadata syncs. Native initialization avoids a Git subprocess, and pooled compression avoids repeated compressor allocation; both retain native Git object/index compatibility verified by Git plumbing and `git fsck`. The final implementation additionally syncs newly created directory entries and restored workspace metadata. The requested 15 ms target has not been met; these measurements do not establish a universal latency bound.

Reproduce with `go test ./pkg/agent/rm -run '^$' -bench '^BenchmarkSandboxSnapshot$' -benchtime=10x -count=3`.
