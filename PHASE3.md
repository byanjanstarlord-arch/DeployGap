# DeployGap Phase 3 completion report

**FUNCTIONALLY COMPLETE WITH DOCUMENTED LIMITATIONS.** DeployGap now checks modeled unauthorized access and required TCP NetworkPolicy permission in both `analyze` and `explore`. The legacy ingress assertion retains its original security meaning.

## Architecture

| Area | Implementation |
| --- | --- |
| Models and parsing | `models.py` adds effective policy directions, egress rules, static namespace peer selectors, label expressions, and assertion-specific inputs. `parser.py` validates these through the existing safe YAML loader. Namespace metadata is loaded separately from deployable resources. |
| Directional policy evaluation | `policy_evaluator.py` indexes one state's policies by namespace and direction. A direction permits traffic when it is non-isolated or at least one selected policy rule matches the peer and port. It retains each selected policy identity and matching rule index. |
| Connectivity | `connectivity.py` combines source egress with destination ingress and preserves both directional decisions. |
| Assertions | `security_engine.py` uses the shared evaluator. It tracks absent endpoints, verified pairs, coverage gaps, and first violation positions. `only_allowed_sources` uses the ingress decision. The two connection assertions use both directions. |
| Replay and exploration | The simulator's operation and final-state semantics are unchanged. `explorer.py` passes the static inventory and rules through to each visited state without changing traversal, bounds, or witness eligibility. |
| Reports and CLI | Both commands accept `--namespaces` and `--advanced-network-policy`. New rules activate advanced parsing automatically. The existing schemas gain an additive versioned NetworkPolicy payload for extended reports. The output-path checks also protect the namespace input. |

Explicit directions, omitted and empty `policyTypes`, namespace-name labels, and missing-key expression semantics were checked against Kubernetes sources. The implementation supports the advertised subset and rejects constructs such as IP blocks, port ranges, and named ports. [NetworkPolicy API](https://kubernetes.io/docs/reference/kubernetes-api/networking/network-policy-v1/) · [NetworkPolicy defaulting](https://raw.githubusercontent.com/kubernetes/kubernetes/master/pkg/apis/networking/v1/defaults.go) · [Selector matching](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#set-based-requirement)

## Verification

- Before changes, **165 tests passed** on Windows with Python 3.12.10. The installed CLI generated baseline JSON for the bundled `analyze` and `explore` invocations.
- After changes, **218 tests passed, 0 failed, 0 skipped**. This includes all 165 prior tests and 53 new Phase 3 tests. Compilation completed successfully.
- The final bundled legacy reports were compared byte for byte with their baseline captures. The prior result counts, witnesses, finding IDs, and exit codes were preserved.
- An independent generated test oracle evaluated 49 two-direction policy combinations over two ports and checked that reversing manifest order preserved every decision and its evidence. Further tests covered combined versus alternative peers, namespace label changes and missing metadata, all four expression operators, all direction outcomes, strict coverage, and unsupported input.
- The local wheel was built and installed offline using the already available dependencies. Installed `explore` ran outside the source directory, exported a witness, and returned `1`. Installed `analyze` returned `1` and reproduced the witness's exact findings.

```powershell
.\.venv\Scripts\python.exe -m pytest -q -r a
.\.venv\Scripts\python.exe -m compileall -q deploygap tests benchmarks
.\.venv\Scripts\python.exe benchmarks/phase3.py
$env:TEMP = (New-Item -ItemType Directory -Force .venv\tmp).FullName
$env:TMP = $env:TEMP
.\.venv\Scripts\python.exe -m pip install --no-index --no-build-isolation -r requirements.txt
.\.venv\Scripts\python.exe -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir .venv\phase3-dist .
```

### Witness accuracy

The bundled Phase 3 case replaces the ingress policy that grants frontend access to payments across two namespaces. In the supplied order, removing the old policy creates one temporary `REQUIRED_CONNECTION_BLOCKED_BY_INGRESS` finding. The applicable destination policy isolates payment ingress with zero matching allow rules. Source egress still matches its allow rule. The unauthorized-connection assertion passes throughout.

Exploration exhausts both admissible orders. It reports the supplied order `1 → 2` as unsafe and `2 → 1` as fully covered and violation-free. The latter applies the replacement policy before removal. Constraining step 1 before step 2 eliminates the fully covered witness. With a two-state budget the search sees the violating prefix and returns `INCONCLUSIVE` because it has not confirmed an admissible unsafe complete order. The missing-endpoint coverage opt-in retains exit `3` in both commands.

## Performance

The benchmark cloned represented endpoints across two labeled namespaces and added two independent operations to the fixture's two policy operations. Each case examined 65 prefixes and all 24 orders, with 12 unsafe orders. The time includes memory tracing. Peak memory reflects traced Python allocations in the explorer and excludes process overhead, parsing, and report serialization.

| Initial Pods | Initial policies | Assertions | Wall seconds | Peak traced KiB |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 3 | 2 | 0.025231 | 56.6 |
| 12 | 3 | 2 | 0.184028 | 392.2 |
| 36 | 3 | 2 | 1.443736 | 3,227.9 |

## Limits and open work

Coverage is bounded by represented distinct TCP Pod pairs. An explicit namespace definition is needed when matching other namespace labels in a represented non-default namespace. Namespace lifecycle and unsupported traffic classes remain outside the model. Search is bounded by prefix and order limits. Retaining per-pair evidence in witness traces can grow with the Cartesian product of their endpoint selectors. There is no cross-snapshot decision cache. Policy permission leaves workload readiness, routing, live rollout behavior, and CNI enforcement timing unverified. Runtime validation is future work.
