"""Check assertion-specific outcomes, pair coverage and endpoint requirements."""

from dataclasses import replace

import pytest

from deploygap.models import IngressRule, NetworkPolicy, Pod, ResourceId, SecurityRule, Selector
from deploygap.security_engine import ConnectivityFinding, analyze
from deploygap.simulator import Snapshot


FRONTEND = Pod(ResourceId("v1", "Pod", "default", "frontend"), (("role", "frontend"),))
VISITOR = Pod(ResourceId("v1", "Pod", "default", "visitor"), (("role", "visitor"),))
PAYMENT = Pod(ResourceId("v1", "Pod", "default", "payment"), (("app", "payment"),))
TARGET_SELECTOR = Selector(PAYMENT.labels)
SOURCE_SELECTOR = Selector(FRONTEND.labels)
LEGACY = SecurityRule("INGRESS", "Legacy ingress", "default", TARGET_SELECTOR, SOURCE_SELECTOR, "TCP", 8080, "only_allowed_sources")
PROTECTION = replace(LEGACY, rule_id="PROTECT", assertion="only_allowed_connections")
REQUIRED = replace(
    LEGACY, rule_id="REQUIRED", assertion="required_connections_allowed",
    allowed_source_selector=None, required_source_selector=SOURCE_SELECTOR,
)


def _deny(name: str, selector: Selector, direction: str) -> NetworkPolicy:
    return NetworkPolicy(
        ResourceId("networking.k8s.io/v1", "NetworkPolicy", "default", name),
        selector, (), policy_types=(direction,),
    )


def test_egress_denial_preserves_legacy_ingress_finding() -> None:
    resources = {pod.identity: pod for pod in (FRONTEND, VISITOR, PAYMENT)}
    (open_result,) = analyze((Snapshot(0, None, resources),), (LEGACY, PROTECTION))
    assert [rule.status for rule in open_result.rules] == ["VIOLATION", "VIOLATION"]
    (finding,) = open_result.rules[1].findings
    assert isinstance(finding, ConnectivityFinding)
    assert finding.reason == "UNAPPROVED_CONNECTION_PERMITTED"
    egress = _deny("isolate-visitor", Selector(VISITOR.labels), "Egress")
    (isolated,) = analyze((Snapshot(0, None, {**resources, egress.identity: egress}),), (LEGACY, PROTECTION))
    assert [rule.status for rule in isolated.rules] == ["VIOLATION", "PASS"]
    flow = next(flow for flow in isolated.rules[1].decisions if flow.source == VISITOR.identity)
    assert flow.ingress.permitted and not flow.egress.permitted


@pytest.mark.parametrize(("ingress", "egress", "reason"), [
    (False, False, None),
    (True, False, "REQUIRED_CONNECTION_BLOCKED_BY_INGRESS"),
    (False, True, "REQUIRED_CONNECTION_BLOCKED_BY_EGRESS"),
    (True, True, "REQUIRED_CONNECTION_BLOCKED_BY_BOTH"),
])
def test_required_flow_denial_reasons(ingress: bool, egress: bool, reason: str | None) -> None:
    resources = {pod.identity: pod for pod in (FRONTEND, PAYMENT)}
    if ingress:
        policy = _deny("deny-ingress", TARGET_SELECTOR, "Ingress")
        resources[policy.identity] = policy
    if egress:
        policy = _deny("deny-egress", SOURCE_SELECTOR, "Egress")
        resources[policy.identity] = policy
    (snapshot,) = analyze((Snapshot(0, None, resources),), (REQUIRED,))
    (rule,) = snapshot.rules
    assert rule.required_pairs_tested == rule.evaluated_pairs == 1
    assert rule.coverage_reason is None
    (flow,) = rule.decisions
    assert flow.ingress.permitted is not ingress and flow.egress.permitted is not egress
    if reason is None:
        assert rule.status == "PASS"
    else:
        assert rule.status == "VIOLATION"
        (finding,) = rule.findings
        assert isinstance(finding, ConnectivityFinding)
        assert finding.reason == reason and finding.decision == flow


@pytest.mark.parametrize(("pods", "missing"), [
    ((PAYMENT,), ("source",)), ((FRONTEND,), ("target",)), ((), ("source", "target")),
])
def test_missing_required_sets_are_findings_or_explicit_coverage_gaps(
    pods: tuple[Pod, ...], missing: tuple[str, ...],
) -> None:
    snapshot = Snapshot(0, None, {pod.identity: pod for pod in pods})
    default, optional = analyze((snapshot,), (REQUIRED,))[0], analyze(
        (snapshot,), (replace(REQUIRED, missing_endpoints="coverage_gap"),)
    )[0]
    finding = default.rules[0].findings[0]
    assert isinstance(finding, ConnectivityFinding)
    assert finding.reason == "REQUIRED_ENDPOINT_MISSING" and finding.missing_endpoints == missing
    assert finding.decision is None and default.status == "VIOLATION"
    assert optional.status == "NO_CANDIDATES"
    assert optional.rules[0].coverage_reason == "MISSING_REQUIRED_ENDPOINT"
    assert not optional.rules[0].findings


def test_required_selectors_must_produce_distinct_pairs() -> None:
    rule = replace(REQUIRED, target_selector=SOURCE_SELECTOR)
    (result,) = analyze((Snapshot(0, None, {FRONTEND.identity: FRONTEND}),), (rule,))
    assert result.rules[0].coverage_reason == "NO_DISTINCT_REQUIRED_PAIRS"


def test_all_required_pairs_are_tested_and_conflicting_assertions_are_separate() -> None:
    another_source = replace(FRONTEND, identity=replace(FRONTEND.identity, name="frontend-2"))
    another_target = replace(PAYMENT, identity=replace(PAYMENT.identity, name="payment-2"))
    resources = {pod.identity: pod for pod in (FRONTEND, another_source, PAYMENT, another_target)}
    protection = replace(PROTECTION, allowed_source_selector=Selector((("role", "nobody"),)))
    (result,) = analyze((Snapshot(0, None, resources),), (protection, REQUIRED))
    protected, required = result.rules
    assert protected.status == "VIOLATION"
    assert required.status == "PASS" and required.required_pairs_tested == 4
    assert len(required.decisions) == 4
    assert required.permitted_pairs == 4
