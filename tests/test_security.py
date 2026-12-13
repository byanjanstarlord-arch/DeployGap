"""Exercise supported ingress semantics without a Kubernetes cluster."""

from dataclasses import replace
from pathlib import Path

import pytest

from deploygap.models import (
    IngressPort,
    IngressRule,
    InputError,
    NetworkPolicy,
    Pod,
    ResourceId,
    SecurityRule,
    Selector,
)
from deploygap.parser import parse_manifests
from deploygap.security_engine import analyze, evaluate_ingress
from deploygap.simulator import Snapshot

PAYMENT = Pod(ResourceId("v1", "Pod", "default", "payment"), (("app", "payment"),))
FRONTEND = Pod(ResourceId("v1", "Pod", "default", "frontend"), (("role", "frontend"),))
CLIENT = Pod(ResourceId("v1", "Pod", "default", "client"), (("role", "untrusted"),))
ALL = Selector(())
PAYMENT_ONLY = Selector((("app", "payment"),))
FRONTEND_ONLY = Selector((("role", "frontend"),))
CLIENT_ONLY = Selector((("role", "untrusted"),))
TCP_8080 = IngressPort("TCP", 8080)
APPROVED_ON_8080 = IngressRule((FRONTEND_ONLY,), (TCP_8080,))
RULE = SecurityRule(
    "PAYMENT", "Only frontend may reach payment", "default", PAYMENT_ONLY,
    FRONTEND_ONLY, "TCP", 8080, "only_allowed_sources",
)


def _policy(
    name: str, target: Selector, *rules: IngressRule, namespace: str = "default"
) -> NetworkPolicy:
    return NetworkPolicy(
        ResourceId("networking.k8s.io/v1", "NetworkPolicy", namespace, name),
        target,
        rules,
    )


def test_selector_requires_every_label_and_empty_selector_matches() -> None:
    labels = (("app", "payment"), ("version", "v2"))
    assert ALL.matches(labels)
    assert Selector((("version", "v2"), ("app", "payment"))).matches(labels)
    assert not Selector((("app", "payment"), ("version", "v1"))).matches(labels)


def test_restricts_unauthorized_source_and_allows_frontend() -> None:
    policy = _policy("frontend-only", PAYMENT_ONLY, APPROVED_ON_8080)
    denied = evaluate_ingress(CLIENT, PAYMENT, (policy,), "TCP", 8080)
    allowed = evaluate_ingress(FRONTEND, PAYMENT, (policy,), "TCP", 8080)
    assert not denied.permitted
    assert denied.applicable_policies == (policy.identity,)
    assert allowed.permitted
    assert allowed.matching_rules[0].policy == policy.identity
    assert allowed.matching_rules[0].ingress_rule == 1


def test_destination_without_ingress_isolation_allows_ingress() -> None:
    assert evaluate_ingress(CLIENT, PAYMENT, (), "TCP", 8080).permitted


def test_namespace_wide_default_deny() -> None:
    policy = _policy("default-deny", ALL)
    assert not evaluate_ingress(CLIENT, PAYMENT, (policy,), "TCP", 8080).permitted
    assert not evaluate_ingress(FRONTEND, PAYMENT, (policy,), "TCP", 8080).permitted


def test_multiple_policies_are_additive() -> None:
    deny = _policy("default-deny", ALL)
    frontend_allow = _policy("frontend-only", PAYMENT_ONLY, APPROVED_ON_8080)
    allow_client = _policy("allow-client", PAYMENT_ONLY, IngressRule((CLIENT_ONLY,), (TCP_8080,)))
    policies = (deny, frontend_allow, allow_client)

    assert evaluate_ingress(FRONTEND, PAYMENT, policies, "TCP", 8080).permitted
    result = evaluate_ingress(CLIENT, PAYMENT, policies, "TCP", 8080)
    assert result.permitted
    assert result.matching_rules[0].policy == allow_client.identity


def test_unrelated_policies_leave_destination_unisolated() -> None:
    different_selector = _policy("other-app", FRONTEND_ONLY)
    different_namespace = _policy("other-namespace", ALL, namespace="other")
    decision = evaluate_ingress(CLIENT, PAYMENT, (different_selector, different_namespace), "TCP", 8080)
    assert decision.permitted
    assert decision.applicable_policies == ()


def test_requires_same_namespace_and_distinct_source() -> None:
    remote = Pod(ResourceId("v1", "Pod", "remote", "frontend"), FRONTEND.labels)
    with pytest.raises(InputError, match="cross-namespace"):
        evaluate_ingress(remote, PAYMENT, (), "TCP", 8080)
    with pytest.raises(InputError, match="distinct"):
        evaluate_ingress(PAYMENT, PAYMENT, (), "TCP", 8080)


def test_port_and_protocol() -> None:
    policy = _policy("frontend-only", PAYMENT_ONLY, APPROVED_ON_8080)
    assert not evaluate_ingress(FRONTEND, PAYMENT, (policy,), "TCP", 8081).permitted
    assert not TCP_8080.matches("UDP", 8080)
    with pytest.raises(InputError, match="only TCP"):
        evaluate_ingress(FRONTEND, PAYMENT, (policy,), "UDP", 8080)


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        (replace(RULE, protocol="UDP"), "only TCP"),
        (replace(RULE, port=0), "numeric port"),
        (replace(RULE, assertion="required_sources_allowed"), "only_allowed_sources"),
    ],
)
def test_analysis_api_rejects_unsupported_assertion_parameters(
    rule: SecurityRule, message: str,
) -> None:
    resources = {pod.identity: pod for pod in (PAYMENT, FRONTEND, CLIENT)}
    with pytest.raises(InputError, match=message):
        analyze((Snapshot(0, None, resources),), (rule,))


def test_ports_and_peers_must_match_in_the_same_rule() -> None:
    different_ports = IngressRule((CLIENT_ONLY,), (IngressPort("TCP", 8081),))
    policy = _policy("different-rules", PAYMENT_ONLY, APPROVED_ON_8080, different_ports)

    assert not evaluate_ingress(CLIENT, PAYMENT, (policy,), "TCP", 8080).permitted
    assert evaluate_ingress(CLIENT, PAYMENT, (policy,), "TCP", 8081).permitted


def test_empty_label_value_requires_label_presence() -> None:
    selector = Selector((("role", ""),))
    assert selector.matches((("role", ""),))
    assert not selector.matches(())
    assert not selector.matches(CLIENT.labels)


@pytest.mark.parametrize(
    ("ingress", "permitted_ports"),
    [
        ("[]", set()),
        ("[{}]", {1, 8080, 65535}),
        ("[{ports: [{port: 1}, {protocol: TCP, port: 65535}]}]", {1, 65535}),
        ("[{ports: [{protocol: TCP}]}]", {1, 8080, 65535}),
    ],
)
def test_parse_and_evaluate_ingress_lists_and_port_boundaries(
    tmp_path: Path, ingress: str, permitted_ports: set[int],
) -> None:
    path = tmp_path / "ingress.yaml"
    path.write_text(
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
        "metadata: {name: policy}\n"
        f"spec: {{podSelector: {{}}, ingress: {ingress}}}\n",
        encoding="utf-8",
    )
    (policy,) = parse_manifests(path).values()
    assert isinstance(policy, NetworkPolicy)
    assert {
        port for port in (1, 8080, 65535)
        if evaluate_ingress(CLIENT, PAYMENT, (policy,), "TCP", port).permitted
    } == permitted_ports


@pytest.mark.parametrize("rule", [
    IngressRule((), ()),
    IngressRule((ALL,), ()),
    IngressRule((), (IngressPort("TCP", None),)),
])
def test_unrestricted_dimensions(rule: IngressRule) -> None:
    policy = _policy("allow", PAYMENT_ONLY, rule)
    assert evaluate_ingress(CLIENT, PAYMENT, (policy,), "TCP", 443).permitted


def test_reject_unsupported_network_policy(tmp_path: Path) -> None:
    path = tmp_path / "unsupported.yaml"
    path.write_text(
        """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: unsupported}
spec:
  podSelector: {matchExpressions: []}
""", encoding="utf-8",
    )
    with pytest.raises(InputError, match="matchExpressions"):
        parse_manifests(path)


def test_no_candidates_is_visible() -> None:
    resources = {pod.identity: pod for pod in (PAYMENT, FRONTEND)}
    (result,) = analyze((Snapshot(0, None, resources),), (RULE,))
    assert result.status == "NO_CANDIDATES"
    assert result.rules[0].approved_pairs_tested == 1
    assert result.rules[0].unapproved_pairs_tested == 0


@pytest.mark.parametrize(
    ("pods", "with_default_deny", "status", "reason", "counts"),
    [
        ((), False, "NO_CANDIDATES", "EMPTY_REPRESENTED_STATE", (0, 0, 0)),
        ((), True, "NO_CANDIDATES", "EMPTY_REPRESENTED_STATE", (0, 0, 0)),
        ((FRONTEND,), False, "NO_CANDIDATES", "NO_MATCHING_TARGETS", (0, 0, 0)),
        ((PAYMENT,), False, "NO_CANDIDATES", "NO_UNAPPROVED_SOURCE_PAIRS", (1, 0, 0)),
        ((PAYMENT, FRONTEND), False, "NO_CANDIDATES", "NO_UNAPPROVED_SOURCE_PAIRS", (1, 1, 0)),
        ((PAYMENT, FRONTEND, CLIENT), True, "PASS", None, (1, 1, 1)),
        ((PAYMENT, FRONTEND, CLIENT), False, "VIOLATION", None, (1, 1, 1)),
    ],
)
def test_coverage_reasons_and_pair_counts(
    pods: tuple[Pod, ...],
    with_default_deny: bool,
    status: str,
    reason: str | None,
    counts: tuple[int, int, int],
) -> None:
    policies = (_policy("deny", ALL),) if with_default_deny else ()
    resources = {resource.identity: resource for resource in (*pods, *policies)}
    (snapshot,) = analyze((Snapshot(0, None, resources),), (RULE,))
    (result,) = snapshot.rules

    assert result.status == snapshot.status == status
    assert result.coverage_reason == reason
    assert (result.target_count, result.approved_pairs_tested, result.unapproved_pairs_tested) == counts
    assert result.evaluated_pairs == counts[1] + counts[2]


def test_finding_attribution_persists_and_resets_when_the_condition_clears() -> None:
    resources = {pod.identity: pod for pod in (PAYMENT, FRONTEND, CLIENT)}
    deny = _policy("deny", ALL)
    isolated = {**resources, deny.identity: deny}
    snapshots = tuple(
        Snapshot(index, None, state)
        for index, state in enumerate([resources, resources, isolated, resources])
    )
    reports = analyze(snapshots, (RULE,))
    assert [report.status for report in reports] == ["VIOLATION", "VIOLATION", "PASS", "VIOLATION"]
    assert [
        finding.first_seen_at_step
        for report in reports
        for finding in report.rules[0].findings
    ] == [0, 0, 3]
    assert reports[2].rules[0].blocked_approved_pairs[0].source == FRONTEND.identity
