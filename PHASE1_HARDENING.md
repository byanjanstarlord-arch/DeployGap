# DeployGap Phase 1 hardening audit

The existing architecture has distinct boundaries for YAML parsing, immutable models, ordered replay, ingress evaluation, and reporting. The CLI coordinates those stages. The simulator verifies the expected final state before handing snapshots to the evaluator. The audit used the files in the workspace and the official [Kubernetes NetworkPolicy guide](https://kubernetes.io/docs/concepts/services-networking/network-policies/) and [NetworkPolicy API reference](https://kubernetes.io/docs/reference/kubernetes-api/networking/network-policy-v1/).

## Baseline

Windows, PowerShell, Python 3.12.10. `.\.venv\Scripts\python.exe -m pytest -q` returned **71 passed, 0 failed**. The existing CLI tests verified exit `0` for the policy-first and default-deny fixtures. The installed command returned `1` for the bundled rollout in both text and JSON and `2` for an invalid format. The schema v1 baseline reported one finding, `PAYMENT_INGRESS_001:default/payment-v2:1`, with statuses `PASS → VIOLATION → PASS → PASS`.

## Findings before changes

| Severity | Classification and area | Evidence | Action |
| --- | --- | --- | --- |
| Medium | Security-model limitation in coverage and reporting | Empty Pod sets, absent targets, and missing unapproved pairs shared one generic explanation. A snapshot with a violation could also have a coverage gap in another rule. | Preserve the verdicts, report a rule-specific reason and evaluated pair totals, and count warnings independently of snapshot status. |
| Medium | Optional enhancement for the CLI, required by this hardening brief | A CI caller could get exit `0` even with incomplete coverage. | Add opt-in `--fail-on-no-candidates` with exit `3` and explicit precedence. |
| Medium | Confirmed correctness bug in YAML error handling | Invalid tagged booleans, timestamps, and integers let `KeyError`, `AttributeError`, and `IndexError` escape validation. | Translate malformed scalar construction errors into `InputError` and test all three cases. |
| Medium | Confirmed correctness bug in the Python analysis API | A programmatic rule with UDP or port 0 returned `PASS` against the baseline snapshot. An unsupported assertion also reached the evaluator. | Validate assertion and traffic parameters at the analysis entry point and share traffic checks with the single-pair API. |
| Low | Documentation inconsistency in the README and examples | The input contract permitted simplified Pods. It lacked a dedicated explanation of cluster deployment validity and of why blocked approved pairs leave the assertion verdict unchanged. | Document fixture scope, admission and runtime boundaries, and the interpretation of blocked approved pairs. |
| Low | Testing gap in integration coverage | Existing tests exercised the parsed inputs and policies, but lacked end-to-end checks for target disappearance, mixed coverage and violation, and preserving an existing output on replay failure. | Add focused regression tests using the existing CLI and replay entry points. |
| Low | Confirmed diagnostic bug in CLI report writes | The missing-directory regression showed a randomized temporary filename in place of the requested report path. | Report the requested destination and the operating system error. |

## NetworkPolicy and replay review

- Confirmed exact label matches, including empty values and missing labels, and namespace-scoped applicability. Confirmed that a non-isolated Pod permits model ingress and that permissions from applicable policies combine additively.
- Confirmed that `ingress: []` isolates selected Pods and grants no ingress, while `ingress: [{}]` grants model ingress. Tests exercise the source and port conditions within one rule, several ports in one rule, the valid TCP port endpoints, and omitted port numbers.
- Confirmed explicit rejection of unsupported selectors, named ports, egress policies, cross-namespace pairs, and unsupported protocols. Added direct API validation for security assertions. The supported ingress decision logic needed no correction.
- Confirmed immutable snapshots, operation ordering, create and replace behavior, invalid deletion errors, and final-state comparisons. The invalid-replay integration test leaves a prior report byte-for-byte intact. Reordering manifest documents produces identical JSON. Finding indexes and resource identities agree with the original JSON report.

## Changes by file

| File | Change |
| --- | --- |
| `deploygap/security_engine.py` | Derives three coverage reasons and total evaluated pairs. Validates programmatic assertions and traffic before analysis. |
| `deploygap/reporter.py` | Adds the text coverage summary and warnings, additive JSON fields, and an explicit blocked-approved-ingress section. |
| `deploygap/cli.py` | Adds opt-in strict mode and exit precedence. Identifies the requested report destination in write errors. |
| `deploygap/parser.py` | Handles malformed tagged scalar construction errors and adds resource identity to metadata and ingress validation diagnostics where available. |
| `tests/test_security.py` | Adds coverage reasons, pair counts, selector presence, port boundaries, parsed ingress cases, and direct API regressions. |
| `tests/test_parser.py` | Adds regressions for malformed tags, merge keys, unreadable input, and diagnostic context. |
| `tests/test_cli.py` | Adds strict-mode precedence and coverage tests, report consistency, availability messaging, deterministic ordering, and invalid replay output protection. |
| `examples/before.yaml` and `examples/after.yaml` | Identify the inputs as simulation fixtures. |
| `README.md` | Documents coverage, strict mode, additive schema v1 fields, fixture validity, availability, and Phase 2 scope. |
| `PHASE1_HARDENING.md` | Records audit evidence, changes, verification, and the readiness decision. |
| `report.json` | Regenerated the ignored example report with additive coverage fields. |

## Final verification and compatibility

The following commands completed on Windows with Python 3.12.10. Packaging used already-installed dependencies and a short writable pip temporary directory, as described in the README.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q deploygap tests
.\.venv\Scripts\python.exe -m pip install --no-index --no-build-isolation -r requirements.txt
.\.venv\Scripts\python.exe -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir .venv\hardening-dist .
```

- **102 passed, 0 failed**, up from 71 baseline tests. The targeted verification reproduced the tagged scalar and direct API failures before the fixes.
- Packaging built successfully. A separate local environment installed the wheel and ran its registered `deploygap.exe` outside the project root. The bundled rollout returned `1` with one finding in schema v1 JSON.
- All preexisting fields and values in the bundled JSON matched the captured baseline exactly after excluding the new coverage fields. The new fields are additive within schema v1.

| Verified scenario | Exit | Result |
| --- | --- | --- |
| Bundled unsafe rollout | `1` | One finding at step 1. Initial and final states pass. |
| Policy-first rollout in normal and strict modes | `0` | Every snapshot passes with coverage. |
| Namespace-wide default-deny | `0` | Every snapshot passes. Approved frontend ingress is blocked until the allow rule applies. |
| Empty represented state in normal mode | `0` | A warning and zero findings. |
| Coverage gap in strict mode | `3` | A complete report with a warning and zero findings. Tests cover gaps before, during, and after operations. |
| Strict mode with a violation and coverage warnings | `1` | One finding and coverage warnings. |
| Invalid arguments, failed replay, or report write error | `2` | An error. A replay failure preserves a previously saved report. |

## Phase 1 decision

**READY WITH DOCUMENTED LIMITATIONS.** No blocking correctness issue was identified in the verified Phase 1 scope. Results describe destination ingress for represented, distinct same-namespace TCP Pod pairs in the supplied order. Cluster manifest deployment validity, CNI timing, complete connectivity, availability assertions, and exploration of alternative orders remain outside this scope. The verification covers Windows and Python 3.12.10 using local dependencies.
