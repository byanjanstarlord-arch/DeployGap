"""Render deterministic simulation results as text or versioned JSON."""

import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass

from .connectivity import ConnectivityDecision
from .policy_evaluator import DirectionDecision
from .security_engine import (
    ADVANCED_LIMITATIONS, LIMITATIONS, ConnectivityFinding, CoverageReason,
    Finding, RuleResult, SecurityFinding, SnapshotResult,
)

ANALYSIS_MODE = "deterministic_simulation"

_COVERAGE_MESSAGES: dict[CoverageReason, str] = {
    "EMPTY_REPRESENTED_STATE": "The snapshot contains no represented Pods.",
    "NO_MATCHING_TARGETS": "No Pods matched the target selector in the rule's namespace.",
    "NO_UNAPPROVED_SOURCE_PAIRS": "No represented unapproved source-target pairs were available.",
    "MISSING_REQUIRED_ENDPOINT": "At least one required endpoint set is absent.",
    "NO_DISTINCT_REQUIRED_PAIRS": "The required selectors produced no distinct Pod pair.",
}


@dataclass(frozen=True, slots=True)
class _CoverageWarning:
    rule_id: str
    snapshot_index: int
    reason: CoverageReason


@dataclass(frozen=True, slots=True)
class _CoverageSummary:
    rule_assessments: int
    rule_assessments_with_violations: int
    rules_with_no_candidates: int
    snapshots_with_no_candidates: int
    evaluated_pairs: int
    warnings: tuple[_CoverageWarning, ...]


def _coverage_summary(results: Sequence[SnapshotResult]) -> _CoverageSummary:
    warnings: list[_CoverageWarning] = []
    assessments = 0
    violations = 0
    evaluated_pairs = 0
    for result in results:
        for assessment in result.rules:
            assessments += 1
            violations += assessment.status == "VIOLATION"
            evaluated_pairs += assessment.evaluated_pairs
            reason = assessment.coverage_reason
            if reason is not None:
                warnings.append(_CoverageWarning(
                    assessment.rule.rule_id, result.snapshot.index, reason
                ))
    return _CoverageSummary(
        rule_assessments=assessments,
        rule_assessments_with_violations=violations,
        rules_with_no_candidates=len({warning.rule_id for warning in warnings}),
        snapshots_with_no_candidates=len({warning.snapshot_index for warning in warnings}),
        evaluated_pairs=evaluated_pairs,
        warnings=tuple(warnings),
    )


def _findings(results: Sequence[SnapshotResult]) -> list[SecurityFinding]:
    return [
        finding
        for result in results
        for rule in result.rules
        for finding in rule.findings
    ]


def _state_reference(result: SnapshotResult) -> dict[str, object]:
    return {"snapshot_index": result.snapshot.index, "status": result.status}


def snapshot_json(result: SnapshotResult) -> dict[str, object]:
    step = result.snapshot.step
    return {
        **_state_reference(result),
        "operation": asdict(step) if step else None,
        "rules": [
            {
                "rule_id": assessment.rule.rule_id,
                "description": assessment.rule.description,
                "status": assessment.status,
                "target_count": assessment.target_count,
                "approved_pairs_tested": assessment.approved_pairs_tested,
                "unapproved_pairs_tested": assessment.unapproved_pairs_tested,
                "evaluated_pairs": assessment.evaluated_pairs,
                "coverage_reason": assessment.coverage_reason,
                "blocked_approved_pairs": [
                    asdict(pair) for pair in assessment.blocked_approved_pairs
                ],
                "finding_ids": [finding.finding_id for finding in assessment.findings],
                **({"network_policy": _network_assessment_json(assessment)} if result.advanced else {}),
            }
            for assessment in result.rules
        ],
        **({"modeled_namespaces": result.modeled_namespaces} if result.advanced else {}),
    }


def _direction_json(direction: DirectionDecision) -> dict[str, object]:
    return {
        **asdict(direction),
        "permitted": direction.permitted,
        "reason": direction.reason,
    }


def _decision_json(flow: ConnectivityDecision) -> dict[str, object]:
    return {
        "source": asdict(flow.source),
        "target": asdict(flow.target),
        "protocol": flow.protocol,
        "port": flow.port,
        "ingress": _direction_json(flow.ingress),
        "egress": _direction_json(flow.egress),
        "permitted": flow.permitted,
    }


def _network_assessment_json(assessment: RuleResult) -> dict[str, object]:
    return {
        "assertion": assessment.rule.assertion,
        "source_count": assessment.source_count,
        "matching_source_count": assessment.matching_source_count,
        "required_pairs_tested": assessment.required_pairs_tested,
        "permitted_pairs": assessment.permitted_pairs,
        "denied_pairs": assessment.evaluated_pairs - assessment.permitted_pairs,
        "missing_required_endpoints": assessment.missing_required_endpoints,
        "pairs": [_decision_json(flow) for flow in assessment.decisions],
    }


def finding_json(finding: SecurityFinding) -> dict[str, object]:
    if isinstance(finding, ConnectivityFinding):
        return {
            **asdict(finding),
            "explanation": finding.explanation,
            "decision": _decision_json(finding.decision) if finding.decision is not None else None,
        }
    return {
        **asdict(finding),
        "reason": finding.reason,
        "explanation": finding.explanation,
        "mitigation": finding.mitigation,
    }


def render_json(results: Sequence[SnapshotResult]) -> str:
    """Serialize the report with stable keys and references to snapshots."""
    findings = _findings(results)
    advanced = any(result.advanced for result in results)
    report = {
        "schema_version": 1,
        "analysis_mode": ANALYSIS_MODE,
        "initial_state": _state_reference(results[0]),
        "final_state": _state_reference(results[-1]),
        "operation_count": len(results) - 1,
        "finding_count": len(findings),
        "snapshots": [snapshot_json(result) for result in results],
        "findings": [finding_json(finding) for finding in findings],
        "limitations": ADVANCED_LIMITATIONS if advanced else LIMITATIONS,
        "coverage_summary": asdict(_coverage_summary(results)),
        **({"network_policy_schema_version": 1} if advanced else {}),
    }
    return json.dumps(report, indent=2) + "\n"


def _state_label(result: SnapshotResult) -> str:
    if result.snapshot.step is None:
        return "Initial state"
    return f"Step {result.snapshot.index}: {result.snapshot.step.name}"


def _finding_text(finding: Finding, results: Sequence[SnapshotResult]) -> list[str]:
    first_seen = _state_label(results[finding.first_seen_at_step])
    lines = [
        "",
        f"Rule: {finding.rule_id}",
        f"State: {_state_label(results[finding.snapshot_index])}",
        f"First detected: {first_seen}",
        f"Destination: {finding.target.namespace}/{finding.target.name} "
        f"({finding.protocol}/{finding.port})",
        "Finding: Unapproved source ingress is permitted.",
        f"Explanation: {finding.explanation}",
    ]
    for evidence in finding.unapproved_sources:
        source = f"{evidence.source.namespace}/{evidence.source.name}"
        if evidence.matching_rules:
            matches = ", ".join(
                f"{match.policy.name} ingress rule {match.ingress_rule}"
                for match in evidence.matching_rules
            )
            lines.append(f"  Simulated source: {source} ({matches})")
        else:
            lines.append(f"  Simulated source: {source}")
    lines.append(f"Suggested mitigation: {finding.mitigation}")
    return lines


def connectivity_finding_lines(finding: ConnectivityFinding) -> list[str]:
    heading = (
        "Required connectivity finding" if finding.assertion == "required_connections_allowed"
        else "Unauthorized connection finding"
    )
    lines = [
        heading,
        f"  Rule: {finding.rule_id} ({finding.assertion})",
        f"  Reason: {finding.reason}",
        f"  {finding.explanation}",
    ]
    flow = finding.decision
    if flow is not None:
        lines.extend((
            f"  Flow: {flow.source.namespace}/{flow.source.name} -> "
            f"{flow.target.namespace}/{flow.target.name} ({flow.protocol}/{flow.port})",
            f"  Overall policy permission: {'ALLOWED' if flow.permitted else 'DENIED'}",
        ))
        for label, direction in (("Source egress", flow.egress), ("Destination ingress", flow.ingress)):
            policies = ", ".join(policy.name for policy in direction.applicable_policies) or "none"
            matches = ", ".join(
                f"{match.policy.name}#{match.rule_index}" for match in direction.matching_rules
            ) or "none"
            lines.append(
                f"  {label}: {'ALLOWED' if direction.permitted else 'DENIED'} ({direction.reason})"
            )
            lines.append(f"    Applicable policies: {policies} | Matching rules: {matches}")
    return lines


def render_text(
    results: Sequence[SnapshotResult], *, strict_coverage_failed: bool = False
) -> str:
    """Render a snapshot timeline, violation evidence, and coverage notes."""
    findings = _findings(results)
    coverage = _coverage_summary(results)
    advanced = any(result.advanced for result in results)
    lines = [
        "DEPLOYGAP SECURITY REPORT",
        "",
        "Analysis mode: Deterministic Simulation",
        f"Initial state: {results[0].status}",
        f"Final state:   {results[-1].status}",
        "",
        f"Deployment operations analyzed: {len(results) - 1}",
    ]
    for result in results[1:]:
        lines.append(f"[{result.status}] {_state_label(result)}")

    lines.extend(("", f"Security findings: {len(findings)}"))
    for finding in findings:
        if isinstance(finding, ConnectivityFinding):
            lines.extend((
                "", f"State: {_state_label(results[finding.snapshot_index])}",
                f"First detected: {_state_label(results[finding.first_seen_at_step])}",
                *connectivity_finding_lines(finding),
            ))
        else:
            lines.extend(_finding_text(finding, results))

    if advanced:
        lines.extend(("", "NetworkPolicy assertions"))
        for result in results:
            for assessment in result.rules:
                lines.append(
                    f"  {_state_label(result)} | {assessment.rule.rule_id} "
                    f"({assessment.rule.assertion}): {assessment.status}"
                    f" | {assessment.evaluated_pairs} modeled pairs"
                )

    blocked_lines: list[str] = []
    for result in results:
        state = _state_label(result)
        for assessment in result.rules:
            rule = assessment.rule
            for pair in assessment.blocked_approved_pairs:
                blocked_lines.append(
                    f"{state} | {rule.rule_id}: Approved source {pair.source.name} is denied "
                    f"ingress to {pair.target.namespace}/{pair.target.name} "
                    f"({rule.protocol}/{rule.port})."
                )
    if blocked_lines:
        lines.extend((
            "",
            "Blocked Approved Ingress",
            "Approved source denials are informational and do not affect the ingress assertion.",
            *blocked_lines,
        ))

    lines.extend((
        "",
        "Security Coverage Summary",
        f"Rule assessments: {coverage.rule_assessments}",
        f"Rule assessments with violations: {coverage.rule_assessments_with_violations}",
        f"Rules with no candidates: {coverage.rules_with_no_candidates}",
        f"Snapshots with no candidates: {coverage.snapshots_with_no_candidates}",
        f"Evaluated pairs across rule assessments: {coverage.evaluated_pairs}",
    ))
    snapshot_labels = {result.snapshot.index: _state_label(result) for result in results}
    for warning in coverage.warnings:
        lines.append(
            f"Warning [{warning.reason}] {snapshot_labels[warning.snapshot_index]} "
            f"| {warning.rule_id}: {_COVERAGE_MESSAGES[warning.reason]}"
        )
    if strict_coverage_failed:
        lines.append("Strict coverage requirements were not satisfied.")

    if findings:
        verdict = "DEPLOYMENT PLAN REQUIRES REVIEW"
    elif coverage.warnings:
        verdict = "NO VIOLATIONS FOUND (LIMITED COVERAGE)"
    else:
        verdict = "NO VIOLATIONS FOUND"
    lines.extend(("", f"Result: {verdict}", "", "Analysis limitations"))
    lines.extend(f"- {limitation}" for limitation in (ADVANCED_LIMITATIONS if advanced else LIMITATIONS))
    return "\n".join(lines) + "\n"
