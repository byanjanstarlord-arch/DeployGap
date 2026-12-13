"""Verify bounded DFS against a small independent permutation enumerator."""

from itertools import permutations
from pathlib import Path

import pytest

from deploygap.dependency_graph import Dependency
from deploygap.exploration_models import ExplorationLimits
from deploygap.explorer import explore
from deploygap.models import DeploymentStep, InputError, NetworkPolicy, Pod, ResourceId, Selector
from deploygap.parser import parse_manifests, parse_rules, parse_steps
from deploygap.security_engine import analyze
from deploygap.simulator import simulate

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _payment_plan():
    return (
        parse_manifests(EXAMPLES / "before.yaml"),
        parse_manifests(EXAMPLES / "after.yaml"),
        parse_steps(EXAMPLES / "deployment_steps.yaml"),
        parse_rules(EXAMPLES / "security_rules.yaml"),
    )


def _reference_orders(before, after, steps, rules, dependencies):
    for order in permutations(range(1, len(steps) + 1)):
        positions = {reference: index for index, reference in enumerate(order)}
        if any(positions[edge.before_step] > positions[edge.after_step] for edge in dependencies):
            continue
        try:
            snapshots = simulate(before, after, tuple(steps[index - 1] for index in order))
        except InputError:
            continue
        trace = analyze(snapshots, rules)
        yield (
            order,
            trace,
            any(state.status == "VIOLATION" for state in trace),
            any(rule.coverage_reason is not None for state in trace for rule in state.rules),
        )


@pytest.mark.parametrize("dependencies", [
    (),
    (Dependency(2, 1),),
    (Dependency(1, 2),),
    (Dependency(2, 1), Dependency(1, 3)),
])
def test_example_matches_reference_and_witnesses(dependencies: tuple[Dependency, ...]) -> None:
    plan = _payment_plan()
    result = explore(*plan, dependencies=dependencies, limits=ExplorationLimits(max_witnesses=10))
    valid = list(_reference_orders(*plan, dependencies))
    unsafe = [order for order, _, violation, _ in valid if violation]
    safe = [order for order, _, violation, gap in valid if not violation and not gap]
    assert result.complete and result.termination_reason == "EXHAUSTED"
    assert result.statistics.valid_complete_orderings == len(valid)
    assert result.statistics.unsafe_orderings == len(unsafe)
    assert result.statistics.violation_free_orderings == len(valid) - len(unsafe)
    assert result.statistics.fully_covered_violation_free_orderings == len(safe)
    assert result.statistics.orderings_with_coverage_gaps == sum(item[3] for item in valid)
    assert [witness.operation_refs for witness in result.unsafe_witnesses] == unsafe
    assert (result.safe_witness is not None) == bool(safe)
    if result.safe_witness is not None:
        assert result.safe_witness.operation_refs == safe[0]
    for witness in result.unsafe_witnesses:
        expected = next(trace for order, trace, _, _ in valid if order == witness.operation_refs)
        assert witness.trace == expected
        assert witness.trace[-1].snapshot.resources == plan[1]


@pytest.mark.parametrize(("count", "visits", "orders"), [(1, 2, 1), (2, 5, 2), (3, 16, 6)])
def test_independent_operations(count: int, visits: int, orders: int) -> None:
    ids = [ResourceId("v1", "Pod", "default", f"pod-{n}") for n in range(count)]
    after = {identity: Pod(identity, ()) for identity in ids}
    steps = tuple(DeploymentStep(f"Apply {identity.name}", "apply", identity) for identity in ids)
    result = explore({}, after, steps, ())
    assert result.status == "NO_UNSAFE_ORDER_FOUND_COMPLETE"
    assert (result.statistics.states_visited, result.statistics.valid_complete_orderings) == (visits, orders)
    assert result.safe_witness is not None
    assert result.safe_witness.operation_refs == tuple(range(1, count + 1))


def test_equivalent_completion_can_have_different_security_history() -> None:
    result = explore(*_payment_plan())
    assert result.status == "UNSAFE_ORDER_FOUND"
    assert result.statistics.valid_complete_orderings == 6
    assert result.statistics.unsafe_orderings == result.statistics.violation_free_orderings == 3
    assert result.safe_witness is not None
    assert result.safe_witness.operation_refs == (2, 1, 3)
    assert result.unsafe_witnesses[0].operation_refs == (1, 2, 3)
    assert result.unsafe_witnesses[0].trace[-1].snapshot.resources == result.safe_witness.trace[-1].snapshot.resources


def test_default_deny_keeps_ingress_findings_separate_from_approved_denials() -> None:
    before, after, steps, rules = _payment_plan()
    identity = ResourceId("networking.k8s.io/v1", "NetworkPolicy", "default", "default-deny")
    policy = NetworkPolicy(identity, Selector(()), ())
    result = explore({**before, identity: policy}, {**after, identity: policy}, steps, rules)
    assert result.complete and result.statistics.violation_free_orderings == 6
    assert result.unsafe_witnesses == ()
    witness = result.safe_witness
    assert witness is not None and witness.operation_refs == (1, 2, 3)
    (blocked,) = witness.trace[1].rules[0].blocked_approved_pairs
    assert (blocked.source.name, blocked.target.name) == ("frontend", "payment-v2")
    assert witness.trace[2].rules[0].blocked_approved_pairs == ()


@pytest.mark.parametrize("limits", [
    ExplorationLimits(max_states=4),
    ExplorationLimits(max_orderings=1),
])
def test_limit_after_unsafe_witness_keeps_confirmed_result(limits: ExplorationLimits) -> None:
    result = explore(*_payment_plan(), limits=limits)
    assert not result.complete
    assert result.status == "UNSAFE_ORDER_FOUND"
    assert result.exit_code(fail_on_no_candidates=True) == 1
    assert result.statistics.valid_complete_orderings == 1
    assert result.termination_reason in {"MAX_STATES", "MAX_ORDERINGS"}


def test_limit_before_confirming_violating_path_is_inconclusive() -> None:
    result = explore(*_payment_plan(), limits=ExplorationLimits(max_states=2))
    assert result.statistics.states_visited == 2
    assert result.termination_reason == "MAX_STATES"
    assert result.status == "INCONCLUSIVE"
    assert result.unsafe_witnesses == ()
    assert result.exit_code(fail_on_no_candidates=True) == 4


def test_exact_budgets_can_finish_and_witness_cap_does_not_stop_search() -> None:
    result = explore(
        *_payment_plan(), limits=ExplorationLimits(max_states=16, max_orderings=6, max_witnesses=1)
    )
    assert result.complete and result.statistics.states_visited == 16
    assert result.statistics.completed_candidates == 6
    assert result.statistics.unsafe_orderings == 3
    assert len(result.unsafe_witnesses) == 1


def test_invalid_preconditions_and_wrong_final_states_are_separate() -> None:
    identity = ResourceId("v1", "Pod", "default", "repeated")
    steps = (
        DeploymentStep("Create", "apply", identity),
        DeploymentStep("Remove", "delete", identity),
        DeploymentStep("Restore", "apply", identity),
    )
    after = {identity: Pod(identity, ())}
    result = explore({}, after, steps, ())
    reference = list(_reference_orders({}, after, steps, (), ()))
    assert result.complete
    assert result.statistics.invalid_branches == 1
    assert result.statistics.completed_candidates == 4
    assert result.statistics.invalid_final_orderings == 2
    assert result.statistics.valid_complete_orderings == len(reference) == 2
    assert result.safe_witness is not None
    assert result.safe_witness.operation_refs == reference[0][0] == (1, 2, 3)


def test_invalid_terminal_candidates_consume_ordering_budget() -> None:
    identity = ResourceId("v1", "Pod", "default", "repeated")
    after = {identity: Pod(identity, ())}
    steps = (
        DeploymentStep("Create", "apply", identity),
        DeploymentStep("Copy", "apply", identity),
        DeploymentStep("Remove", "delete", identity),
    )
    result = explore({}, after, steps, (), limits=ExplorationLimits(max_orderings=1))
    assert result.statistics.completed_candidates == result.statistics.invalid_final_orderings == 1
    assert result.status == "INCONCLUSIVE" and result.termination_reason == "MAX_ORDERINGS"


def test_unsafe_invalid_prefix_has_no_complete_witness() -> None:
    before, after, steps, rules = _payment_plan()
    nonexistent = ResourceId("v1", "Pod", "default", "missing")
    broken = DeploymentStep("Impossible removal", "delete", nonexistent)
    result = explore(before, after, (steps[0], broken), rules, dependencies=(Dependency(1, 2),))
    assert result.complete and result.status == "NO_VALID_ORDER"
    assert result.statistics.states_visited == 2
    assert result.statistics.invalid_branches == 1
    assert not result.unsafe_witnesses and result.safe_witness is None


def test_at_state_budget_invalid_choices_can_still_be_exhausted() -> None:
    identity = ResourceId("v1", "Pod", "default", "missing")
    steps = (DeploymentStep("Delete", "delete", identity),)
    result = explore({}, {}, steps, (), limits=ExplorationLimits(1, 1, 1))
    assert result.complete and result.status == "NO_VALID_ORDER"
    assert result.statistics.states_visited == result.statistics.invalid_branches == 1


def test_empty_order_and_final_state_validation() -> None:
    before, after, _, rules = _payment_plan()
    same = explore(before, before, (), rules, limits=ExplorationLimits(1, 1, 1))
    assert same.complete
    assert same.statistics.states_visited == same.statistics.valid_complete_orderings == 1
    assert same.safe_witness is not None and same.safe_witness.operation_refs == ()
    mismatch = explore(before, after, (), rules)
    assert mismatch.status == "NO_VALID_ORDER"
    assert mismatch.statistics.invalid_final_orderings == 1


def test_initial_violation_is_attributed_to_position_zero() -> None:
    before, _, _, rules = _payment_plan()
    open_state = {identity: resource for identity, resource in before.items() if identity.kind == "Pod"}
    result = explore(open_state, before, (
        DeploymentStep("Restore policy", "apply", next(
            identity for identity in before if identity.kind == "NetworkPolicy"
        )),
    ), rules)
    assert result.initial.status == "VIOLATION"
    assert result.unsafe_witnesses[0].first_violating_position == 0
    assert result.unsafe_witnesses[0].trace[-1].status == "PASS"


def test_coverage_limited_witness_is_explicit_and_strict() -> None:
    _, _, _, rules = _payment_plan()
    result = explore({}, {}, (), rules)
    assert result.status == "NO_UNSAFE_ORDER_FOUND_COMPLETE"
    assert result.safe_witness is None and result.coverage_limited_witness is not None
    assert result.statistics.orderings_with_coverage_gaps == 1
    assert result.exit_code() == 0
    assert result.exit_code(fail_on_no_candidates=True) == 3
    (warning,) = result.coverage_warnings
    assert warning.reason == "EMPTY_REPRESENTED_STATE"
    assert warning.first_operation_prefix == ()


def test_search_is_iterative_for_deep_dependency_chains() -> None:
    identity = ResourceId("v1", "Pod", "default", "deep")
    steps = (DeploymentStep("Apply", "apply", identity),) * 1_100
    state = {identity: Pod(identity, ())}
    dependencies = tuple(Dependency(index, index + 1) for index in range(1, len(steps)))
    result = explore(state, state, steps, (), dependencies=dependencies)
    assert result.complete and result.statistics.states_visited == len(steps) + 1
    assert result.statistics.valid_complete_orderings == 1


def test_repeated_results_are_deterministic() -> None:
    plan = _payment_plan()
    assert explore(*plan) == explore(*plan)
