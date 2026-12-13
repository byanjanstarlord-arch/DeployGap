# DeployGap Phase 2 completion report

**Decision: FUNCTIONALLY COMPLETE WITH LIMITATIONS.** DeployGap can explore alternative orders locally, identify modeled violations on admissible complete orders, and export ordered plans that the Phase 1 analyzer can replay. A truncated search reports its stop condition and preserves any already confirmed witness.

## Architecture and implementation

| Milestone | Implementation and evidence |
| --- | --- |
| 0. Baseline | Inspected the parser, immutable resource models, simulator, coverage-aware security engine, CLI, and report serializers. Windows Python 3.12.10 passed 102 tests. Captured the installed `analyze` command's original schema v1 JSON. |
| 1. Dependencies | `dependency_graph.py` validates original one-based operation references and precedence. Standard-library `graphlib` detects cycles. A deterministic prerequisite iterator handles branching and disconnected operations. `parser.py` uses the existing safe YAML loader and field validation for dependency files. |
| 2. Bounded search | `explorer.py` walks prefixes with an explicit DFS stack. `simulator.py` provides shared operation precondition checks and final-state validation. `exploration_models.py` defines limits, counters, coverage warnings, and result status. |
| 3. Security | `security_engine.py` evaluates each visited snapshot through the Phase 1 logic. The parent frame carries continuous finding attribution and path history. Identical end states can therefore have different security results. |
| 4. Witnesses | `witness.py` retains complete admissible traces and exports the existing steps schema with a version comment. Both an unsafe and a fully covered violation-free witness were replayed by `analyze` in regression tests. |
| 5. CLI and reports | `cli.py` adds `explore` and protects inputs from report and witness output paths. `exploration_reporter.py` exposes limits, exit codes, coverage, counts, and witness evidence under its own schema. `reporter.py` shares the Phase 1 snapshot and finding JSON serializers. |
| 6. Correctness and performance | Tests compare DFS with small exhaustive permutation enumeration and verify valid and invalid branches, repeated-resource operations, coverage gaps, initial violations, exact-limit exhaustion, truncation, and a 1,100-operation dependency chain. |
| 7. Release validation | The README documents the inputs, usage, schema, and limits. Offline wheel packaging and both CLI commands passed under a separate install. |

The graph uses a predecessor mapping for cycle validation. Each DFS choice has all prerequisites in its active path. The shared transition rejects impossible choices before a child state is visited. Every executable complete order is compared with the expected final state. Only then can its trace become a witness or contribute to admissible counts. [Python 3.12 graphlib documentation](https://docs.python.org/3.12/library/graphlib.html)

## Verified behavior

| Scenario | Evidence |
| --- | --- |
| Unconstrained bundled rollout | 16 state visits, 6 admissible orders, 3 unsafe orders, 3 violation-free orders, and 1 fully covered violation-free order. The first unsafe witness is `1 → 2 → 3`. The fully covered recommendation is `2 → 1 → 3`. |
| Policy-first edge | 3 admissible orders, zero findings, 2 orders with a temporary coverage gap. Default exit `0`, strict exit `3`. |
| Policy-first and keep a target present | 1 admissible order with full modeled coverage, strict exit `0`. |
| Unsafe-first edge | All 3 admissible orders contain a modeled violation, exit `1`. |
| Cyclic graph | Validation error on stderr, exit `2`. |
| Two-state budget | Incomplete search, no confirmed unsafe complete order, exit `4`. A separate limit case retains an already confirmed unsafe witness and exit `1`. |
| Invalid branches | A delete before creation is rejected. A distinct final-state check rejects executable orders with the wrong end state. A violating prefix cannot become a witness when every continuation is invalid. |
| Initial fault and empty plan | Initial faults are attributed to position `0`. An empty order counts once when the initial and final modeled states agree. |
| Namespace-wide default-deny | All six orders are violation-free. The retained witness records the temporary denial of approved frontend ingress before the allow rule arrives. |

The baseline and Phase 2 verification both used Windows PowerShell and Python 3.12.10. The final suite reported **165 passed, 0 failed, 0 skipped**. Compilation succeeded. There were no pytest warnings in the final run.

```powershell
.\.venv\Scripts\python.exe -m pytest -q -r a
.\.venv\Scripts\python.exe -m compileall -q deploygap tests benchmarks
.\.venv\Scripts\python.exe benchmarks/phase2.py
```

The offline package check built a wheel with local setuptools and installed it in a separate virtual environment with existing dependencies. From outside the project root, the installed `explore` returned `1` and exported the first unsafe plan. The installed `analyze` replayed it, returned `1`, and produced a byte-for-byte match of the captured Phase 1 schema v1 JSON. The automated suite also re-ran all 102 Phase 1 tests.

```powershell
$env:TEMP = (New-Item -ItemType Directory -Force .venv\tmp).FullName
$env:TMP = $env:TEMP
.\.venv\Scripts\python.exe -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir .venv\phase2-dist .
.\.venv\Scripts\python.exe -m venv --system-site-packages .venv\phase2-wheel
.\.venv\phase2-wheel\Scripts\python.exe -m pip install --no-index --no-deps .venv\phase2-dist\deploygap-0.1.0-py3-none-any.whl
```

## Measured performance

Each fixture added independent background Pods to the bundled protected state and evaluated its ingress rule. The search used budgets of 20,000 state visits and 6,000 complete candidates. All six runs were exhaustive. Wall time includes `tracemalloc` overhead. Peak memory is traced Python allocations during the search, excluding process memory and YAML parsing. These are single-run local measurements.

| Operations | Dependencies | State visits | Complete admissible orders | Seconds | Peak traced KiB |
| ---: | --- | ---: | ---: | ---: | ---: |
| 3 | None | 16 | 6 | 0.003644 | 21.0 |
| 3 | Chain | 4 | 1 | 0.000823 | 12.4 |
| 5 | None | 326 | 120 | 0.072027 | 116.1 |
| 5 | Chain | 6 | 1 | 0.001387 | 17.0 |
| 7 | None | 13,700 | 5,040 | 4.344513 | 121.3 |
| 7 | Chain | 8 | 1 | 0.002449 | 22.4 |

## Scope and open work

Search visits count prefixes, including different paths to the same modeled configuration. Strict coverage covers all snapshots in admissible complete orders. Diagnostic coverage counts also include visited prefixes that did not produce an admissible order. A witness represents one modeled order, with a validated end state and evidence for the applicable ingress decisions.

No blocking defect was identified in the verified scenarios. Large unconstrained plans remain factorial. The current search makes no memoization or partial-order reduction claims. Explicit dependencies express user-supplied assumptions. Cluster scheduling, NetworkPolicy enforcement timing, live connectivity, and full workload behavior require a different validation model. A completed search can still have coverage gaps where no represented unapproved pair exists.
