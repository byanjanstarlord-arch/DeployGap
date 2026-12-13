"""Render versioned deployment exploration reports."""

import json
from dataclasses import asdict

from .exploration_models import ExplorationResult
from .models import NetworkPolicy, Resource
from .reporter import connectivity_finding_lines, finding_json, snapshot_json
from .security_engine import ADVANCED_LIMITATIONS, LIMITATIONS, ConnectivityFinding, SnapshotResult
from .witness import Witness

_EXPLORATION_LIMITATIONS = (
    "Operation orders are possible within the declared dependency and transition model.",
    "Coverage reflects evaluated modeled Pod pairs. Search limits can leave candidate orders unexplored.",
    *LIMITATIONS[1:],
)

_ADVANCED_EXPLORATION_LIMITATIONS = (*_EXPLORATION_LIMITATIONS[:2], *ADVANCED_LIMITATIONS)


def _state_evidence(result: SnapshotResult) -> dict[str, object]:
    return {
        **snapshot_json(result),
        "findings": [finding_json(finding) for assessment in result.rules for finding in assessment.findings],
    }


def _resource_json(resource: Resource, advanced: bool) -> dict[str, object]:
    if advanced or not isinstance(resource, NetworkPolicy):
        return asdict(resource)
    # Older exploration reports serialize only the legacy policy fields.
    return {
        "identity": asdict(resource.identity),
        "pod_selector": {"match_labels": resource.pod_selector.match_labels},
        "ingress": [
            {
                "peers": [{"match_labels": peer.match_labels} for peer in rule.peers],
                "ports": [asdict(port) for port in rule.ports],
            }
            for rule in resource.ingress
        ],
    }


def _witness_json(witness: Witness | None) -> dict[str, object] | None:
    if witness is None:
        return None
    first = witness.first_violating_position
    resources = None if first is None else [
        _resource_json(resource, witness.trace[first].advanced)
        for _, resource in sorted(witness.trace[first].snapshot.resources.items())
    ]
    return {
        "witness_id": witness.witness_id,
        "kind": witness.kind,
        "operation_refs": witness.operation_refs,
        "order": [
            {
                "position": result.snapshot.index,
                "original_step": reference,
                "operation": asdict(result.snapshot.step),
            }
            for reference, result in zip(witness.operation_refs, witness.trace[1:], strict=True)
        ],
        "first_violating_position": first,
        "first_violation_resources": resources,
        "coverage_complete": witness.coverage_complete,
        "final_state_matches": True,
        "trace": [_state_evidence(result) for result in witness.trace],
    }


def render_exploration_json(result: ExplorationResult, *, strict: bool = False) -> str:
    stats = result.statistics
    report = {
        "report_type": "deployment_order_exploration",
        "exploration_schema_version": 1,
        "analysis_mode": "bounded_dependency_order_exploration",
        "status": result.status,
        "complete": result.complete,
        "termination_reason": result.termination_reason,
        "fail_on_no_candidates": strict,
        "exit_code": result.exit_code(fail_on_no_candidates=strict),
        "operations_total": len(result.operations),
        "dependencies_total": len(result.dependencies),
        "operations": [
            {"original_step": reference, **asdict(step)}
            for reference, step in enumerate(result.operations, start=1)
        ],
        "dependencies": [asdict(dependency) for dependency in result.dependencies],
        "limits": asdict(result.limits),
        "statistics": {**asdict(stats), "valid_complete_orderings": stats.valid_complete_orderings},
        "initial_state": _state_evidence(result.initial),
        "unsafe_witnesses": [_witness_json(witness) for witness in result.unsafe_witnesses],
        "safe_witness": _witness_json(result.safe_witness),
        "coverage_limited_witness": _witness_json(result.coverage_limited_witness),
        "coverage_warnings": [asdict(warning) for warning in result.coverage_warnings],
        "limitations": _ADVANCED_EXPLORATION_LIMITATIONS if result.initial.advanced else _EXPLORATION_LIMITATIONS,
        **({"network_policy_schema_version": 1} if result.initial.advanced else {}),
    }
    return json.dumps(report, indent=2) + "\n"


def _finding_lines(result: SnapshotResult) -> list[str]:
    lines: list[str] = []
    for assessment in result.rules:
        for finding in assessment.findings:
            if isinstance(finding, ConnectivityFinding):
                lines.extend(connectivity_finding_lines(finding))
                continue
            destination = f"{finding.target.namespace}/{finding.target.name}"
            lines.append(f"  {finding.rule_id} | {destination} ({finding.protocol}/{finding.port})")
            lines.append(f"    {finding.explanation}")
            if finding.applicable_policies:
                policies = ", ".join(policy.name for policy in finding.applicable_policies)
                lines.append(f"    Applicable NetworkPolicies: {policies}")
            sources = ", ".join(
                f"{evidence.source.namespace}/{evidence.source.name}" for evidence in finding.unapproved_sources
            )
            lines.append(f"    Unapproved modeled sources: {sources}")
    return lines


def _witness_lines(witness: Witness, result: ExplorationResult) -> list[str]:
    titles = {
        "unsafe": "Unsafe order",
        "safe": "Violation-free order with full modeled coverage",
        "coverage_limited": "Violation-free order with coverage gaps",
    }
    lines = ["", f"{titles[witness.kind]} ({witness.witness_id})"]
    for position, reference in enumerate(witness.operation_refs, start=1):
        lines.append(f"  {position}. {result.operations[reference - 1].name} (plan step {reference})")
    if not witness.operation_refs:
        lines.append("  Empty order")
    if result.initial.advanced:
        for position, state in enumerate(witness.trace):
            verdicts = ", ".join(
                f"{rule.rule.rule_id} ({rule.rule.assertion}) {rule.status}"
                for rule in state.rules
            )
            lines.append(f"  Assertions at position {position}: {verdicts}")
    first = witness.first_violating_position
    if first is not None:
        label = "initial state (position 0)" if first == 0 else f"after operation {first}"
        lines.append(f"First violation: {label}")
        lines.extend(_finding_lines(witness.trace[first]))
    coverage = "complete for modeled pairs" if witness.coverage_complete else "coverage gaps present"
    lines.extend((f"Assertion coverage: {coverage}", "Final modeled state matches after.yaml."))
    return lines


def render_exploration_text(result: ExplorationResult, *, strict: bool = False) -> str:
    stats = result.statistics
    limits = result.limits
    exit_code = result.exit_code(fail_on_no_candidates=strict)
    lines = [
        "DEPLOYGAP DEPLOYMENT ORDER EXPLORATION",
        "",
        "Analysis mode: Dependency-aware bounded exploration",
        f"Operations: {len(result.operations)}",
        f"Declared dependencies: {len(result.dependencies)}",
    ]
    for edge in result.dependencies:
        reason = f" ({edge.reason})" if edge.reason else ""
        lines.append(f"  Plan step {edge.before_step} -> {edge.after_step}{reason}")
    lines.extend((
        f"Limits: {limits.max_states} state visits, {limits.max_orderings} completed candidates, "
        f"{limits.max_witnesses} unsafe witnesses",
        f"Exploration complete: {'YES' if result.complete else 'NO'}",
        f"Termination reason: {result.termination_reason}",
        f"Initial state: {result.initial.status}",
        f"Search-state visits: {stats.states_visited}",
        f"Completed candidate orderings: {stats.completed_candidates}",
        f"Invalid operation branches: {stats.invalid_branches}",
        f"Final-state mismatches: {stats.invalid_final_orderings}",
        f"Valid complete orderings: {stats.valid_complete_orderings}",
        f"Unsafe orderings: {stats.unsafe_orderings}",
        f"Violation-free orderings: {stats.violation_free_orderings}",
        f"Fully covered violation-free orderings: {stats.fully_covered_violation_free_orderings}",
        f"Admissible orderings with coverage gaps: {stats.orderings_with_coverage_gaps}",
    ))
    if result.initial.status == "VIOLATION":
        lines.extend(("", "Pre-existing initial-state findings"))
        lines.extend(_finding_lines(result.initial))
    for witness in result.unsafe_witnesses:
        lines.extend(_witness_lines(witness, result))
    if result.safe_witness is not None:
        lines.extend(_witness_lines(result.safe_witness, result))
    elif result.coverage_limited_witness is not None:
        lines.extend(_witness_lines(result.coverage_limited_witness, result))
    elif stats.valid_complete_orderings:
        scope = "the explored subset" if not result.complete else "the declared search space"
        lines.append(f"No violation-free admissible order found in {scope}.")

    if result.coverage_warnings:
        lines.extend(("", "Coverage warnings"))
        for warning in result.coverage_warnings:
            prefix = ", ".join(map(str, warning.first_operation_prefix)) or "initial state"
            lines.append(
                f"  {warning.rule_id} | {warning.reason} | {warning.state_visits} state visits "
                f"| first plan-step prefix: {prefix}"
            )
    if exit_code == 3:
        lines.append("Strict coverage requirements were not satisfied.")
    if not result.complete:
        lines.append("Counts cover the explored subset.")
    lines.extend(("", f"Result: {result.status}", f"Exit code: {exit_code}", "", "Analysis limitations"))
    limitations = _ADVANCED_EXPLORATION_LIMITATIONS if result.initial.advanced else _EXPLORATION_LIMITATIONS
    lines.extend(f"- {limitation}" for limitation in limitations)
    return "\n".join(lines) + "\n"
