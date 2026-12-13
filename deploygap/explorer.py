"""Explore dependency-respecting prefixes with bounded, iterative DFS."""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass

from .dependency_graph import Dependency, DependencyGraph
from .exploration_models import (
    ExplorationCoverageWarning,
    ExplorationLimits,
    ExplorationResult,
    ExplorationStatistics,
    TerminationReason,
)
from .models import DeploymentStep, Resource, ResourceId, SecurityRule
from .policy_evaluator import NamespaceInventory
from .security_engine import (
    CoverageReason, SnapshotResult, evaluate_snapshot, uses_advanced_model, validate_rules,
)
from .simulator import (
    FinalStateMismatch,
    OperationPreconditionError,
    Snapshot,
    apply_step,
    verify_final_state,
)
from .witness import Witness


@dataclass(slots=True)
class _Frame:
    result: SnapshotResult
    enabled: Iterator[int]
    has_violation: bool
    has_coverage_gap: bool


def explore(
    before: Mapping[ResourceId, Resource],
    after: Mapping[ResourceId, Resource],
    steps: Sequence[DeploymentStep],
    rules: Sequence[SecurityRule],
    *,
    dependencies: Sequence[Dependency] = (),
    limits: ExplorationLimits = ExplorationLimits(),
    namespaces: NamespaceInventory | None = None,
    advanced: bool = False,
) -> ExplorationResult:
    """Evaluate modeled prefixes and count only admissible complete witnesses."""
    operations = tuple(steps)
    graph = DependencyGraph.build(len(operations), dependencies)
    validate_rules(rules)
    advanced = advanced or namespaces is not None or (
        uses_advanced_model(before.values(), rules) or uses_advanced_model(after.values(), rules)
    )
    path: list[int] = []
    completed: set[int] = set()
    stack: list[_Frame] = []
    warning_counts: dict[tuple[str, CoverageReason], int] = {}
    warning_prefixes: dict[tuple[str, CoverageReason], tuple[int, ...]] = {}

    def visit(result: SnapshotResult) -> None:
        # A frame inherits the security history of its own path only.
        has_gap = False
        for assessment in result.rules:
            reason = assessment.coverage_reason
            if reason is not None:
                has_gap = True
                key = (assessment.rule.rule_id, reason)
                if key not in warning_counts:
                    warning_prefixes[key] = tuple(path)
                warning_counts[key] = warning_counts.get(key, 0) + 1
        parent = stack[-1] if stack else None
        stack.append(_Frame(
            result=result,
            enabled=graph.enabled(completed),
            has_violation=result.status == "VIOLATION" or (parent is not None and parent.has_violation),
            has_coverage_gap=has_gap or (parent is not None and parent.has_coverage_gap),
        ))

    initial = evaluate_snapshot(Snapshot(0, None, before), rules, namespaces=namespaces, advanced=advanced)
    visit(initial)
    states_visited = 1
    completed_candidates = 0
    invalid_branches = 0
    invalid_final_orderings = 0
    unsafe_orderings = 0
    violation_free_orderings = 0
    fully_covered_violation_free_orderings = 0
    orderings_with_coverage_gaps = 0
    unsafe_witnesses: list[Witness] = []
    safe_witness: Witness | None = None
    coverage_limited_witness: Witness | None = None
    termination: TerminationReason = "EXHAUSTED"

    while stack:
        frame = stack[-1]
        if len(path) == graph.operation_count:
            completed_candidates += 1
            try:
                verify_final_state(frame.result.snapshot.resources, after)
            except FinalStateMismatch:
                invalid_final_orderings += 1
            else:
                orderings_with_coverage_gaps += frame.has_coverage_gap
                if frame.has_violation:
                    unsafe_orderings += 1
                    if len(unsafe_witnesses) < limits.max_witnesses:
                        unsafe_witnesses.append(Witness(
                            f"UNSAFE-{len(unsafe_witnesses) + 1:03d}", "unsafe",
                            tuple(path), tuple(item.result for item in stack),
                        ))
                else:
                    violation_free_orderings += 1
                    if not frame.has_coverage_gap:
                        fully_covered_violation_free_orderings += 1
                        if safe_witness is None:
                            safe_witness = Witness(
                                "SAFE-001", "safe", tuple(path), tuple(item.result for item in stack)
                            )
                            coverage_limited_witness = None
                    elif safe_witness is None and coverage_limited_witness is None:
                        coverage_limited_witness = Witness(
                            "LIMITED-001", "coverage_limited", tuple(path),
                            tuple(item.result for item in stack),
                        )

        # Advancing a parent iterator happens after its child's ref was removed.
        reference = next(frame.enabled, None)
        if reference is None:
            stack.pop()
            if path:
                completed.remove(path.pop())
            continue

        step = operations[reference - 1]
        resources = dict(frame.result.snapshot.resources)
        try:
            apply_step(resources, after, step, reference)
        except OperationPreconditionError:
            invalid_branches += 1
            continue

        position = len(path) + 1
        if states_visited == limits.max_states:
            termination = "MAX_STATES"
            break
        if position == graph.operation_count and completed_candidates == limits.max_orderings:
            termination = "MAX_ORDERINGS"
            break

        path.append(reference)
        completed.add(reference)
        states_visited += 1
        visit(evaluate_snapshot(
            Snapshot(position, step, resources), rules, frame.result,
            namespaces=namespaces, advanced=advanced,
        ))

    return ExplorationResult(
        operations=operations,
        dependencies=graph.dependencies,
        limits=limits,
        statistics=ExplorationStatistics(
            states_visited=states_visited,
            completed_candidates=completed_candidates,
            invalid_branches=invalid_branches,
            invalid_final_orderings=invalid_final_orderings,
            unsafe_orderings=unsafe_orderings,
            violation_free_orderings=violation_free_orderings,
            fully_covered_violation_free_orderings=fully_covered_violation_free_orderings,
            orderings_with_coverage_gaps=orderings_with_coverage_gaps,
        ),
        initial=initial,
        termination_reason=termination,
        unsafe_witnesses=tuple(unsafe_witnesses),
        safe_witness=safe_witness,
        coverage_limited_witness=coverage_limited_witness,
        coverage_warnings=tuple(
            ExplorationCoverageWarning(rule_id, reason, count, warning_prefixes[rule_id, reason])
            for (rule_id, reason), count in sorted(warning_counts.items())
        ),
    )
