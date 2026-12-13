# DeployGap

DeployGap evaluates Kubernetes NetworkPolicy permissions across simulated deployments. It reads local YAML files and checks the initial, intermediate, and final states. The original ingress-only assertion remains available. The [Phase 3 model](#phase-3-networkpolicy-verification) also checks source egress and required permissions for represented TCP Pod pairs.

Use `analyze` to replay one supplied order. Use [`explore`](#phase-2-deployment-order-exploration) to compare orders permitted by declared dependencies and the same transition model.

## Windows setup

You need Python 3.12 or newer with `venv` and `pip`, and a PowerShell terminal. VS Code and its Python extension are optional. PyYAML is the only runtime dependency. The developer install also includes pytest. Setuptools builds the package and registers the `deploygap` command.

In VS Code, use **File > Open Folder** to open DeployGap. Choose **Terminal > New Terminal** and select PowerShell. After setup, use **Python: Select Interpreter** from the Command Palette and select `.venv\Scripts\python.exe`.

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\deploygap.exe --help
.\.venv\Scripts\python.exe -m pytest -q
```

The direct executable paths work without activating the environment. For a runtime-only install, run `.\.venv\Scripts\python.exe -m pip install .`.

## Run the example

```powershell
$inputs = @(
    '--before', 'examples/before.yaml',
    '--after', 'examples/after.yaml',
    '--steps', 'examples/deployment_steps.yaml',
    '--rules', 'examples/security_rules.yaml'
)
.\.venv\Scripts\deploygap.exe analyze @inputs
$LASTEXITCODE
```

```text
Initial state: PASS
Final state:   PASS

Deployment operations analyzed: 3
[VIOLATION] Step 1: Create payment-v2
[PASS] Step 2: Update payment policy
[PASS] Step 3: Remove payment-v1

Security findings: 1
```

Step 1 creates `default/payment-v2` while the old policy selects only `payment-v1`. No ingress-isolating policy selects the new Pod, so the simulated destination permits TCP/8080 from both `untrusted-client` and `payment-v1`. Neither source has the required frontend label. Step 2 applies a policy that selects both versions and permits the modeled frontend source. Step 3 removes the old Pod.

Move the policy update ahead of Pod creation to make all four snapshots pass with coverage. The policy-first plan returns `0` in both normal and strict mode. A second option is to include this additional document in both manifest files so default-deny is already in effect before step 1.

```yaml
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: default
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress: []
```

### Security and availability

With default-deny, `only_allowed_sources` passes at each step because the evaluated unapproved pairs are denied. The report lists `frontend` under blocked approved ingress for `payment-v2` until step 2 adds the applicable frontend allow rule. Approved source denials are informational for this assertion. Application availability and end-to-end connectivity require separate checks.

### Report options and exit codes

`--format text` is the default. Use `--format json` for machine-readable output. With `--output`, the command saves the selected format instead of printing it. The parent directory must already exist, and the report path must differ from all input files.

```powershell
.\.venv\Scripts\deploygap.exe analyze @inputs --format json --output report.json
$LASTEXITCODE
Get-Content report.json -Raw
```

| Code | Meaning |
| --- | --- |
| `0` | No violations in any evaluated snapshot. Inspect coverage if a status is `NO_CANDIDATES`. |
| `1` | At least one modeled ingress violation. The bundled example returns this code. |
| `2` | Invalid arguments, input, unsupported configuration, or a report I/O error. |
| `3` | With `--fail-on-no-candidates`, the analysis completed with at least one coverage gap and zero violations. |

Exit code precedence is `2` for an error, then `1` for a modeled violation, then `3` for an unmet strict coverage requirement, then `0`. An analysis that completes with exit `1` or `3` still emits the selected report.

## Security coverage and strict mode

| Verdict | Meaning |
| --- | --- |
| `PASS` | At least one distinct, represented unapproved source-target pair was evaluated for the rule, and all such pairs were denied. |
| `VIOLATION` | At least one evaluated unapproved pair was permitted destination ingress. |
| `NO_CANDIDATES` | The rule had zero unapproved pairs to evaluate in the snapshot. |

Each rule assessment records its matching targets, tested approved and unapproved pairs, and total evaluated pairs. Pairs are directional and exclude a Pod paired with itself. Identical physical pairs can count again under another rule or in another snapshot. Coverage warnings identify the rule and snapshot and explain the gap.

| Coverage reason | Meaning |
| --- | --- |
| `EMPTY_REPRESENTED_STATE` | The snapshot contains no Pods. A snapshot with only policies also qualifies. |
| `NO_MATCHING_TARGETS` | Pods are represented, but none match the target selector in the rule's namespace. |
| `NO_UNAPPROVED_SOURCE_PAIRS` | A target exists, but there are no distinct represented unapproved pairs. |

Use `--fail-on-no-candidates` in CI when every rule needs at least one unapproved pair in every snapshot. This includes the initial and final states. A temporary gap while a deployment removes or replaces its last target can trigger exit `3`. Treat it as an incomplete evaluation. A modeled violation still returns `1` even if other rules report coverage warnings.

```powershell
.\.venv\Scripts\deploygap.exe analyze @inputs --fail-on-no-candidates
$LASTEXITCODE
```

To reproduce incomplete coverage without any findings, use an explicitly empty state and a plan with zero operations.

```powershell
'[]' | Set-Content -Encoding utf8 .venv\empty-state.yaml
'steps: []' | Set-Content -Encoding utf8 .venv\empty-steps.yaml
$coverageInputs = @(
    '--before', '.venv/empty-state.yaml',
    '--after', '.venv/empty-state.yaml',
    '--steps', '.venv/empty-steps.yaml',
    '--rules', 'examples/security_rules.yaml'
)
.\.venv\Scripts\deploygap.exe analyze @coverageInputs
$LASTEXITCODE  # 0, with an EMPTY_REPRESENTED_STATE warning
.\.venv\Scripts\deploygap.exe analyze @coverageInputs --fail-on-no-candidates
$LASTEXITCODE  # 3, with the same coverage warning and zero findings
```

## Project structure and architecture

```text
DeployGap/
├── deploygap/
│   ├── __init__.py
│   ├── cli.py
│   ├── parser.py
│   ├── models.py
│   ├── simulator.py
│   ├── security_engine.py
│   └── reporter.py
├── examples/
│   ├── before.yaml
│   ├── after.yaml
│   ├── deployment_steps.yaml
│   └── security_rules.yaml
├── tests/
│   ├── test_parser.py
│   ├── test_simulator.py
│   ├── test_security.py
│   └── test_cli.py
├── pyproject.toml
├── requirements.txt
├── README.md
└── .gitignore
```

| Stage | Responsibility |
| --- | --- |
| `cli.py` | Collect paths and options, run the pipeline, and return an exit code. |
| `parser.py` | Use PyYAML's safe loader and validate document shapes, identities, and policy features. |
| `models.py` | Describe immutable resources, selectors, operations, and assertions using frozen dataclasses. |
| `simulator.py` | Replay operations in order, capture read-only snapshots, and compare the result with the declared final state. |
| `security_engine.py` | Evaluate destination ingress for each modeled pair and record findings and blocked approved pairs. |
| `reporter.py` | Render the same snapshot results as a terminal report or versioned JSON. |

The simulator copies the resource map for each snapshot. The resource objects inside it are immutable, so replacing a policy in a later step leaves earlier snapshots intact. The evaluator first finds the policies that select the destination. With none, the Pod is non-isolated for ingress. With one or more, any matching allow rule grants permission. The source and destination port must match within the same rule. See the [Kubernetes NetworkPolicy guide](https://kubernetes.io/docs/concepts/services-networking/network-policies/) and [NetworkPolicy API reference](https://kubernetes.io/docs/reference/kubernetes-api/networking/network-policy-v1/).

## Input contracts

### `before.yaml` and `after.yaml`

Each file is a UTF-8, multi-document YAML stream. Use one Kubernetes object per document or a single `[]` document for an explicitly empty state. Blank separator documents are skipped. An empty stream or an explicit `null` resource is an error. The supported identities are `v1/Pod` and `networking.k8s.io/v1/NetworkPolicy`. The identity also includes `metadata.namespace` (defaults to `default`) and `metadata.name`. IDs must be unique within each state.

- **Pod** requires `apiVersion`, `kind`, and `metadata.name`. The model includes `metadata.labels`, which defaults to an empty map. Pod `spec` is optional for simulation. If supplied, it must be a mapping. `hostNetwork: true` is unsupported. Fields such as containers, scheduling properties, and status are outside the model.
- **NetworkPolicy** also requires a `spec` mapping. Omitted `podSelector` or `podSelector: {}` selects every Pod in the policy's namespace. Each selector accepts only `matchLabels` with string keys and values. `policyTypes` may be omitted, empty, or exactly `[Ingress]`. Missing or empty `ingress` adds no permissions, while `ingress: [{}]` adds an unrestricted ingress rule for the modeled traffic. Missing or empty `from` matches all modeled sources. Each listed peer must use `podSelector`, scoped to the policy's namespace. Missing or empty `ports` leaves ports unrestricted. Each listed port defaults to `TCP` and accepts an integer from 1 to 65535. Omitting the port number leaves all TCP ports eligible.
- Object names use DNS subdomain syntax. Namespaces use DNS label syntax. Quote label values that YAML would read as booleans, numbers, or dates, such as `"on"` or `"8080"`. See the [Kubernetes names guide](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/) and [labels guide](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/).
- The parser rejects duplicate mapping keys, YAML aliases and merge keys, and unsupported policy fields such as `matchExpressions`, `namespaceSelector`, `ipBlock`, `egress`, `endPort`, named ports, and non-TCP protocols.

### `deployment_steps.yaml`

Use a single mapping with a `steps` list. Each step requires a printable, nonblank `name` on one line, an `action` of `apply` or `delete`, a supported `kind`, and `resource_name`. Optional `namespace` defaults to `default`. The kind determines the API version. An `apply` requires `source: after` and copies the full modeled resource from `after.yaml`, creating it if absent and replacing it if present. A `delete` omits `source` and requires the resource to exist at that step. A plan with no operations uses `steps: []`.

The final snapshot must match `after.yaml` in the fields DeployGap models. Resource order and label map order are irrelevant. The order of ingress, peer, and port lists is retained for comparison and reporting. A mismatch lists missing resources, unexpected resources, and resources whose modeled values differ.

### `security_rules.yaml`

Use a single mapping with a nonempty `rules` list. Every rule requires the following fields.

| Field | Value |
| --- | --- |
| `id` | A unique identifier containing ASCII letters, digits, dots, underscores, or hyphens, starting with a letter or digit |
| `description` | Nonblank explanatory text |
| `namespace` | Namespace containing targets and modeled peers |
| `target_selector` | A selector with optional `matchLabels` |
| `allowed_source_selector` | A selector with optional `matchLabels` |
| `protocol` | `TCP` |
| `port` | An integer from 1 to 65535 |
| `assertion` | `only_allowed_sources` |

The assertion forbids ingress from any represented source Pod that fails the allowed-source selector. An allowed-source selector of `{}` approves every modeled source. A source may itself match the target selector, as `payment-v1` does when evaluated against `payment-v2`. See [Security and availability](#security-and-availability) for how to interpret blocked approved pairs.

## Simulation Fixtures and Kubernetes Deployment Validity

The example YAML describes inputs for deterministic simulation. DeployGap validates the fields used by its local model. Use Kubernetes schema and admission validation before deploying a manifest to a cluster. A deployable Pod needs appropriate container configuration, while the simulator can exercise selectors with only the Pod's identity and labels. Cluster schema validation and runtime checks are outside the Phase 1 simulator.

## JSON schema version 1

| Key | Value |
| --- | --- |
| `schema_version` | Integer `1` |
| `analysis_mode` | String `deterministic_simulation` |
| `initial_state`, `final_state` | Objects with `snapshot_index` and `status` |
| `operation_count`, `finding_count` | Integer totals |
| `snapshots` | Ordered snapshot objects, beginning at index 0 |
| `findings` | Finding objects referenced by ID from the snapshots |
| `limitations` | Array of strings |
| `coverage_summary` | Additive object with rule-assessment totals, evaluated pairs, and coverage warnings |

Each snapshot includes its `snapshot_index`, `status`, `operation`, and `rules`. At index 0, `operation` is `null`. For subsequent snapshots, it has `name`, `action`, and `resource`. Resource identities are objects with `api_version`, `kind`, `namespace`, and `name`. The final-state reference points to the last snapshot, which is index 0 for an empty plan.

Each `rules` entry has `rule_id`, `description`, `status`, `target_count`, `approved_pairs_tested`, `unapproved_pairs_tested`, `blocked_approved_pairs` (objects with `source` and `target` identities), and `finding_ids`. A rule is `VIOLATION` when it has a finding, `NO_CANDIDATES` when it has no unapproved Pod pairs to test, and `PASS` when evaluated unapproved pairs are all denied. A snapshot inherits `VIOLATION` from any violated rule. Otherwise, it inherits `NO_CANDIDATES` from any rule with that status, or reports `PASS` when all rules pass.

Schema v1 consumers should tolerate additive fields and treat them as optional when reading older reports. The new per-rule fields are `evaluated_pairs`, the sum of approved and unapproved pairs tested, and `coverage_reason`, a reason identifier or `null` when the rule had unapproved pairs. `coverage_summary` contains `rule_assessments`, `rule_assessments_with_violations`, `rules_with_no_candidates`, `snapshots_with_no_candidates`, `evaluated_pairs`, and `warnings`. An assessment is one rule in one snapshot. Rules and snapshots with gaps are counted once by rule ID and snapshot index respectively, including gaps in a violating snapshot. Each warning has `rule_id`, `snapshot_index`, and `reason`, ordered by snapshot and then the configured rule list. Strict mode controls the CLI exit code and uses the same JSON coverage evidence.

Each finding groups permitted unapproved sources for one rule, destination, and snapshot. The `finding_id` string has the form `<rule_id>:<namespace>/<target_name>:<snapshot_index>`. A finding includes `rule_id`, `target`, `protocol`, `port`, `snapshot_index`, `first_seen_at_step`, `applicable_policies`, `unapproved_sources`, `reason`, `explanation`, and `mitigation`. Source evidence includes a `source` identity and `matching_rules`, each with a `policy` identity and a one-based `ingress_rule` index. The `reason` is `no_ingress_isolation` or `allowed_by_ingress_rule`. A continuous violation for the same rule and destination keeps its original `first_seen_at_step`, with 0 indicating the initial state. Each affected snapshot has its own finding ID.

## Tests and troubleshooting

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pytest tests/test_cli.py -q
```

- If PowerShell resolves a different Python, run `Get-Command python` and use the full path to your Python 3.12+ executable to create the environment. If `deploygap` is missing from PATH, use `.\.venv\Scripts\deploygap.exe` after installation.
- If pip cannot reach the package index and compatible setuptools, PyYAML, and pytest are already installed under your base Python, use the offline setup below. For an isolated offline install, use a local wheel directory containing the dependencies and specify `--no-index --find-links <wheel-directory>`.
- For input errors, check the file, document, and field identified in the error. Use `Get-Location` to confirm the directory from which relative paths resolve.
- For a final-state mismatch, read the named resources and verify that the plan applies each changed or missing resource and deletes each unintended resource. For a `NO_CANDIDATES` result, check the namespace, target labels, and presence of unapproved source Pods.

```powershell
python -m venv --system-site-packages .venv
$env:TEMP = (New-Item -ItemType Directory -Force .venv\tmp).FullName
$env:TMP = $env:TEMP
.\.venv\Scripts\python.exe -m pip install --no-index --no-build-isolation -r requirements.txt
```

The temporary directory override is scoped to the current PowerShell session and gives pip a short writable path on Windows.

## Limitations

Phase 1 evaluates the supplied order and represented, distinct same-namespace Pod pairs on TCP. It models destination NetworkPolicy ingress permission. The simulation excludes egress, cross-namespace traffic, node traffic, host-network Pods, Service routing, named ports, rollout scheduling, admission, and CNI enforcement and timing. Pod specifications are only checked for modeled fields. DeployGap requires no cluster, cloud credentials, or external connectivity to run. The results describe modeled configurations and cannot verify end-to-end connectivity or runtime traffic.

Later phases reserve runtime validation. Phase 3 adds `required_connections_allowed` for modeled policy permission.

## Phase 2 deployment order exploration

Changing operation order can change ingress between deployments that start and end in the same modeled configurations. `explore` visits operation prefixes allowed by the declared dependencies, checks each operation's preconditions, and evaluates the same ingress assertions as `analyze`. A completed candidate qualifies only if its final modeled resources match `after.yaml`. Reports describe possible orders within this declared model.

### Dependency model

Each operation is referenced by its **one-based index in the input steps file**. The index identifies an input operation even when multiple steps name or affect the same resource. Search tries enabled operations in ascending index order. The input list order is still the execution order for `analyze`.

```yaml
dependencies:
  - before_step: 2
    after_step: 3
    reason: Update the payment policy before removing the old Pod.
```

This optional YAML file has a single `dependencies` list. Each edge requires positive integer `before_step` and `after_step` fields. An optional `reason` is printable text on one line. An operation becomes enabled when all its prerequisite operations have executed. Unknown references, duplicate edges, self-edges, cycles, and extra fields are validation errors. Omit `--dependencies` or use `dependencies: []` to impose zero explicit ordering constraints. Applies still require a matching resource in `after.yaml`, and deletes require the resource to exist in that branch.

### Explore from PowerShell

```powershell
$inputs = @(
    '--before', 'examples/before.yaml',
    '--after', 'examples/after.yaml',
    '--steps', 'examples/deployment_steps.yaml',
    '--rules', 'examples/security_rules.yaml'
)
.\.venv\Scripts\deploygap.exe explore @inputs
.\.venv\Scripts\deploygap.exe explore @inputs --dependencies examples/phase2/policy_first.yaml
.\.venv\Scripts\deploygap.exe explore @inputs --dependencies examples/phase2/policy_first_covered.yaml --fail-on-no-candidates
.\.venv\Scripts\deploygap.exe explore @inputs --max-states 2
```

| Dependency fixture | Admissible orders | Orders with a violation | Orders with coverage gaps |
| --- | ---: | ---: | ---: |
| None or `unconstrained.yaml` | 6 | 3 | 3 |
| `dependencies.yaml` (update before removal) | 3 | 1 | 1 |
| `policy_first.yaml` (update before creation) | 3 | 0 | 2 |
| `policy_first_covered.yaml` (update, create, remove) | 1 | 0 | 0 |
| `unsafe_first.yaml` (create before update) | 3 | 3 | 1 |

The unconstrained rollout retains `1 → 2 → 3` as the first unsafe order and `2 → 1 → 3` as the first violation-free order with full modeled coverage. The policy-first edge excludes the ingress finding. It still permits removing the old target before the new target exists. The second edge in `policy_first_covered.yaml` closes that coverage gap. `cycle.yaml` demonstrates a validation error. With `--max-states 2`, the original plan visits the initial state and the first operation's state and returns `INCONCLUSIVE`.

### Exploration results and exit codes

| Status | Meaning | Exit |
| --- | --- | --- |
| `UNSAFE_ORDER_FOUND` | An admissible complete order has a modeled violation. It remains a valid witness if exploration later hits a limit. | `1` |
| `NO_UNSAFE_ORDER_FOUND_COMPLETE` | The search exhausted the declared space, confirmed at least one admissible order, and found zero modeled violations. Check coverage separately. | `0` or `3` |
| `INCONCLUSIVE` | A search limit was reached before an unsafe complete order could be confirmed. | `4` |
| `NO_VALID_ORDER` | The search exhausted the declared space with zero admissible complete orders. | `2` |
| Error | A validation or execution error is written to stderr. | `2` |

Errors take precedence over completed analysis exit codes. A confirmed violation takes precedence over search truncation and coverage warnings. Incomplete search without a confirmed unsafe order takes precedence over strict coverage. Strict mode returns `3` after exhaustive, violation-free exploration if **any admissible complete order** had a coverage gap in an initial, intermediate, or final snapshot. Coverage warnings can also describe visited prefixes outside those orders, and the report counts those visits separately. A witness with incomplete coverage is labeled violation-free with coverage gaps.

An initial-state finding is labeled pre-existing and uses position `0`. An invalid prefix or a complete candidate that misses the intended final state cannot produce a witness. Explore witnesses are based on destination ingress on represented, same-namespace TCP Pod pairs. Live controller order, enforcement timing, connectivity, and application availability remain outside this model.

### Search limits and statistics

| Option | Default | Definition |
| --- | ---: | --- |
| `--max-states` | 10,000 | Caps evaluated prefix visits. The initial state counts once. The same resource configuration reached by different prefixes can count more than once. |
| `--max-orderings` | 1,000 | Caps executable complete candidates, including candidates with a final-state mismatch. Failed preconditions count as invalid branches. |
| `--max-witnesses` | 3 | Caps retained unsafe traces. One violation-free recommendation can also be retained. This cap has no effect on search completion or counts. |

All limits accept positive integers. Reaching a counter exactly at exhaustion yields a complete report. If another evaluable state or completed candidate would exceed a limit, the report is incomplete and uses `MAX_STATES` or `MAX_ORDERINGS`. `EXHAUSTED` records full traversal. Search builds prefixes incrementally and retains relevant path history. The work grows rapidly for unconstrained plans because different branches may reach the same state with different earlier findings.

### Export and replay a witness

```powershell
.\.venv\Scripts\deploygap.exe explore @inputs --format json --output .venv\exploration-report.json --export-witness .venv\witness-steps.yaml
.\.venv\Scripts\deploygap.exe analyze --before examples/before.yaml --after examples/after.yaml --steps .venv\witness-steps.yaml --rules examples/security_rules.yaml
```

With no `--witness-id`, export uses the first retained unsafe order, then the fully covered violation-free order or the coverage-limited recommendation if available. Use `--witness-id SAFE-001` with `--export-witness` to select the fully covered order in the example. A missing requested witness is an error. The exported file contains a format-version comment and a regular Phase 1 `steps` document. Replaying the unsafe witness with the same manifests and rules reproduces its finding. The JSON preserves both original references and execution positions. Report and witness destinations must differ from one another and all input paths.

### Exploration JSON contract

The `explore` report uses `report_type: deployment_order_exploration`, `exploration_schema_version: 1`, and `analysis_mode: bounded_dependency_order_exploration`. The original `analyze` JSON schema continues to apply to `analyze`.

| Keys | Meaning |
| --- | --- |
| `status`, `complete`, `termination_reason`, `exit_code`, `fail_on_no_candidates` | Search result, stop condition, and selected coverage policy. |
| `operations_total`, `dependencies_total`, `operations`, `dependencies`, `limits` | Plan operations in original index order, declared edges sorted by reference, and configured limits. Operations include `original_step`, `name`, `action`, and `resource`. Dependency objects use the YAML edge fields, with `reason` nullable. |
| `statistics` | `states_visited`, `completed_candidates`, `invalid_branches`, `invalid_final_orderings`, `valid_complete_orderings`, `unsafe_orderings`, `violation_free_orderings`, `fully_covered_violation_free_orderings`, and `orderings_with_coverage_gaps`. All are integer counts for the explored subset. |
| `initial_state` | Snapshot index `0` with the Phase 1 rule assessments and findings. |
| `unsafe_witnesses`, `safe_witness`, `coverage_limited_witness` | Retained unsafe traces and the preferred violation-free trace when available. Either violation-free field can be `null`. |
| `coverage_warnings` | Entries keyed by `rule_id` and `reason`, with `state_visits` and `first_operation_prefix` expressed in original operation references. |
| `limitations` | Assumptions about orders, represented Pod pairs, and runtime boundaries. |

A witness contains a stable ID within its run, `kind`, `operation_refs`, `order`, `trace`, `coverage_complete`, and `final_state_matches`. Ordered operations have a one-based `position` and `original_step`. Each trace snapshot uses Phase 1 snapshot and finding fields. `first_violating_position` and `first_violation_resources` are present for unsafe witnesses and `null` for violation-free witnesses. The resource list captures the modeled values at that snapshot, sorted by resource identity.

### Verify Phase 2

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe benchmarks/phase2.py
```

The benchmark measures exhaustive 3-, 5-, and 7-operation fixtures with and without a dependency chain. See [the Phase 2 verification report](PHASE2.md) for results and packaging checks.

## Phase 3 NetworkPolicy verification

Phase 3 evaluates egress at the source and ingress at the destination. A represented TCP flow is policy-permitted only when both directions permit it. Each direction is non-isolated unless a policy in the endpoint's namespace selects that Pod and applies to the direction. Isolated directions grant permission through the union of applicable allow rules. Within a rule, the peer and port must match together. Empty allow lists grant no permissions, and a rule with no peer or port restrictions matches every represented peer or port in that dimension. [Kubernetes NetworkPolicy guide](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

Explicit `policyTypes` selects ingress, egress, or both. Omitted or empty `policyTypes` includes ingress and includes egress when at least one egress rule is present. With `egress: []`, use explicit `policyTypes: [Egress]` for egress-only default-deny. [Kubernetes NetworkPolicy defaults](https://raw.githubusercontent.com/kubernetes/kubernetes/master/pkg/apis/networking/v1/defaults.go)

### Assertions and coverage

| Assertion | Required source selector field | What a violation means |
| --- | --- | --- |
| `only_allowed_sources` | `allowed_source_selector` | An unapproved represented source is permitted by destination ingress. |
| `only_allowed_connections` | `allowed_source_selector` | Both directions permit an unapproved represented source to reach a target. |
| `required_connections_allowed` | `required_source_selector` | At least one required distinct pair is denied by either direction, or a required endpoint set is absent. |

All assertions require a `target_selector`, unique `id`, `description`, `protocol: TCP`, and numeric `port`. Use `namespace` for both ends in one namespace, or use jointly specified `source_namespace_selector` and `target_namespace_selector`. An approved source selector of `{}` approves every source in scope. A required source selector of `{}` selects every represented source in scope, with self-pairs excluded.

```yaml
rules:
  - id: FRONTEND_PAYMENT_REQUIRED
    description: Require frontend access to payments.
    source_namespace_selector: {matchLabels: {kubernetes.io/metadata.name: web}}
    target_namespace_selector: {matchLabels: {kubernetes.io/metadata.name: payments}}
    required_source_selector: {matchLabels: {role: frontend}}
    target_selector: {matchLabels: {app: payment}}
    protocol: TCP
    port: 8080
    assertion: required_connections_allowed
```

An absent required source or target set produces `REQUIRED_ENDPOINT_MISSING`. For intentionally absent endpoints, set `missing_endpoints: coverage_gap` on the required rule to report `NO_CANDIDATES` and the absent sets. When both endpoint sets exist but produce only self-pairs, the rule reports `NO_DISTINCT_REQUIRED_PAIRS`. Strict coverage retains its existing exit precedence. Bounded exploration continues to distinguish violations on admissible orders, gaps on admissible orders, and unfinished searches.

### Namespaces and selectors

Pass `--namespaces` with a multi-document YAML inventory of `apiVersion: v1`, `kind: Namespace`, and `metadata.name` plus optional `metadata.labels`. The inventory stays fixed throughout replay and search. A pod-only policy peer selects Pods in the policy's namespace. A namespace-only peer selects represented Pods in matching namespaces. A combined peer requires both the Pod and Namespace conditions to hold, while separate peer entries are alternatives.

The model supplies `kubernetes.io/metadata.name` for every represented namespace. Without an explicit `default` entry, the modeled default namespace has only that label. Selectors that reference other labels on non-default represented namespaces require an inventory entry for those namespaces. Empty namespace selectors and selectors referring only to the namespace-name label need no other metadata. [Kubernetes namespace labels](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/#automatic-labelling)

Pod and Namespace selectors support `matchLabels` and `matchExpressions`, combined with AND. `In` and `NotIn` require a nonempty values list, while `Exists` and `DoesNotExist` accept no values. A missing key satisfies `NotIn` and `DoesNotExist`. An empty selector matches every object in its scope. [Kubernetes label selectors](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#set-based-requirement)

### Run, explore, and replay

Both commands enable extended policy syntax automatically when a new assertion, an advanced assertion selector, or `--namespaces` is supplied. Use `--advanced-network-policy` with legacy ingress-only rules to opt in to egress and richer peer selectors in the policy manifests. The legacy assertion still checks destination ingress only.

```powershell
$inputs = @(
    '--before', 'examples/phase3/before.yaml',
    '--after', 'examples/phase3/after.yaml',
    '--rules', 'examples/phase3/security_rules.yaml',
    '--namespaces', 'examples/phase3/namespaces.yaml'
)
.\.venv\Scripts\deploygap.exe analyze @inputs --steps examples/phase3/deployment_steps.yaml
.\.venv\Scripts\deploygap.exe explore @inputs --steps examples/phase3/deployment_steps.yaml --format json --output .venv\phase3-report.json --export-witness .venv\phase3-witness.yaml
.\.venv\Scripts\deploygap.exe analyze @inputs --steps .venv\phase3-witness.yaml
```

The supplied order temporarily blocks required frontend access at destination ingress. Source egress remains allowed. Unconstrained exploration finds one unsafe order and one fully covered violation-free order. Applying the replacement policy before removing the old policy preserves both assertions. Use `--dependencies examples/phase3/unsafe_first.yaml` to constrain the search to the violating order. Replaying a witness uses the same manifests, rules, static namespace inventory, and model options.

### Extended JSON reports

Legacy reports retain their existing schema. The bundled legacy inputs produce byte-identical JSON. Extended reports add `network_policy_schema_version: 1` to either schema and `modeled_namespaces` to snapshots. A rule assessment adds a `network_policy` object with `assertion`, `source_count`, `matching_source_count`, `required_pairs_tested`, `permitted_pairs`, `denied_pairs`, `missing_required_endpoints`, and `pairs`. Protection rules count approved and unapproved in-scope pairs. Required rules count only selected required pairs. `pairs` contains bidirectional decisions for the two connection assertions.

Each bidirectional decision records identities, protocol, port, overall `permitted` and directional `ingress`/`egress` evidence. Each direction has `permitted`, `reason`, `applicable_policies`, and `matching_rules` with one-based `rule_index`. New findings identify the assertion, affected pair, and first snapshot where its violation appeared. Endpoint findings carry the missing sets and a null decision. Legacy ingress findings keep the same IDs, reasons, and structure.

### Scope and verification

The model covers represented distinct TCP Pod pairs and static namespace metadata. IP blocks, named ports, port ranges, other protocols, host-network Pods, Namespace lifecycle changes, node traffic, external reachability, Services, DNS, routing, workload readiness, and CNI enforcement timing are outside its scope. A policy decision describes permission under the model. Runtime comparison is future work.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q deploygap tests benchmarks
.\.venv\Scripts\python.exe benchmarks/phase3.py
```

See [the Phase 3 completion report](PHASE3.md) for measured results, offline packaging verification, and compatibility checks.
