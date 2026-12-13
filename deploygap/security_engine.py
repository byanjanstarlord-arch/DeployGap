"""Evaluate modeled network assertions and collect evidence for each snapshot."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from .connectivity import ConnectivityDecision, evaluate_flow, validate_traffic
from .models import Assertion, InputError, NetworkPolicy, Pod, Resource, ResourceId, SecurityRule, Selector
from .policy_evaluator import DirectionDecision, NamespaceInventory, PolicyEvaluator, matches_namespace
from .simulator import Snapshot

type Status = Literal["PASS", "VIOLATION", "NO_CANDIDATES"]
type CoverageReason = Literal[
    "EMPTY_REPRESENTED_STATE", "NO_MATCHING_TARGETS", "NO_UNAPPROVED_SOURCE_PAIRS",
    "MISSING_REQUIRED_ENDPOINT", "NO_DISTINCT_REQUIRED_PAIRS",
]

LIMITATIONS = (
    "Deterministic simulation of the supplied order and represented Pods only.",
    "Evaluates destination ingress for distinct same-namespace Pod pairs on TCP.",
    "Egress, cross-namespace sources, node traffic, Services, scheduling, packet "
    "delivery, and policy enforcement timing are outside the model.",
    "The assertion forbids unapproved ingress. Blocked approved pairs are informational.",
)

ADVANCED_LIMITATIONS = (
    "Evaluates NetworkPolicy permission for represented distinct TCP Pod pairs.",
    "Namespace inventory is static. Coverage is limited to represented Pod pairs.",
    "DNS, Services, routing, external addresses, node traffic, workload readiness, "
    "packet delivery, and CNI enforcement timing are outside the model.",
    "The legacy only_allowed_sources assertion evaluates destination ingress only.",
)


@dataclass(frozen=True, slots=True)
class PolicyMatch:
    policy: ResourceId
    ingress_rule: int


@dataclass(frozen=True, slots=True)
class IngressDecision:
    applicable_policies: tuple[ResourceId, ...]
    matching_rules: tuple[PolicyMatch, ...]

    @property
    def permitted(self) -> bool:
        return not self.applicable_policies or bool(self.matching_rules)


@dataclass(frozen=True, slots=True)
class SourceEvidence:
    source: ResourceId
    matching_rules: tuple[PolicyMatch, ...]


@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    rule_id: str
    target: ResourceId
    protocol: str
    port: int
    snapshot_index: int
    first_seen_at_step: int
    applicable_policies: tuple[ResourceId, ...]
    unapproved_sources: tuple[SourceEvidence, ...]

    @property
    def reason(self) -> str:
        if self.applicable_policies:
            return "allowed_by_ingress_rule"
        return "no_ingress_isolation"

    @property
    def explanation(self) -> str:
        if self.applicable_policies:
            return "An applicable NetworkPolicy allows ingress from an unapproved source."
        return "No ingress-isolating NetworkPolicy selects the destination Pod."

    @property
    def mitigation(self) -> str:
        if self.applicable_policies:
            return "Restrict the listed allow rules to approved sources across all applicable policies."
        return "Establish ingress isolation before creating or relabeling the protected Pod."


@dataclass(frozen=True, slots=True)
class ConnectivityFinding:
    finding_id: str
    rule_id: str
    assertion: Assertion
    source: ResourceId | None
    target: ResourceId | None
    protocol: str
    port: int
    snapshot_index: int
    first_seen_at_step: int
    reason: str
    decision: ConnectivityDecision | None
    missing_endpoints: tuple[str, ...] = ()

    @property
    def explanation(self) -> str:
        if self.missing_endpoints:
            return f"Required endpoint set absent ({', '.join(self.missing_endpoints)})."
        if self.reason == "UNAPPROVED_CONNECTION_PERMITTED":
            return "Source egress and destination ingress both permit the unapproved flow."
        direction = self.reason.removeprefix("REQUIRED_CONNECTION_BLOCKED_BY_").lower()
        return f"The required flow is denied by modeled {direction if direction != 'both' else 'ingress and egress'}."


type SecurityFinding = Finding | ConnectivityFinding
type FindingKey = tuple[str, ResourceId | None, ResourceId | None, tuple[str, ...]]


def _finding_key(finding: SecurityFinding) -> FindingKey:
    if isinstance(finding, Finding):
        return finding.rule_id, finding.target, None, ()
    return finding.rule_id, finding.target, finding.source, finding.missing_endpoints


@dataclass(frozen=True, slots=True)
class BlockedApprovedPair:
    source: ResourceId
    target: ResourceId


@dataclass(frozen=True, slots=True)
class RuleResult:
    rule: SecurityRule
    target_count: int
    approved_pairs_tested: int
    unapproved_pairs_tested: int
    blocked_approved_pairs: tuple[BlockedApprovedPair, ...]
    findings: tuple[SecurityFinding, ...]
    represented_pod_count: int
    source_count: int = 0
    matching_source_count: int = 0
    required_pairs_tested: int = 0
    permitted_pairs: int = 0
    missing_required_endpoints: tuple[str, ...] = ()
    decisions: tuple[ConnectivityDecision, ...] = ()

    @property
    def evaluated_pairs(self) -> int:
        return self.approved_pairs_tested + self.unapproved_pairs_tested + self.required_pairs_tested

    @property
    def coverage_reason(self) -> CoverageReason | None:
        if self.rule.assertion == "required_connections_allowed":
            if self.missing_required_endpoints:
                return "MISSING_REQUIRED_ENDPOINT" if self.rule.missing_endpoints == "coverage_gap" else None
            return None if self.required_pairs_tested else "NO_DISTINCT_REQUIRED_PAIRS"
        if self.unapproved_pairs_tested:
            return None
        if self.represented_pod_count == 0:
            return "EMPTY_REPRESENTED_STATE"
        if self.target_count == 0:
            return "NO_MATCHING_TARGETS"
        return "NO_UNAPPROVED_SOURCE_PAIRS"

    @property
    def status(self) -> Status:
        if self.findings:
            return "VIOLATION"
        if self.coverage_reason is not None:
            return "NO_CANDIDATES"
        return "PASS"


@dataclass(frozen=True, slots=True)
class SnapshotResult:
    snapshot: Snapshot
    rules: tuple[RuleResult, ...]
    advanced: bool = False
    modeled_namespaces: tuple[str, ...] = ()

    @property
    def status(self) -> Status:
        if any(result.status == "VIOLATION" for result in self.rules):
            return "VIOLATION"
        if any(result.status == "NO_CANDIDATES" for result in self.rules):
            return "NO_CANDIDATES"
        return "PASS"


def _legacy_matches(decision: DirectionDecision) -> tuple[PolicyMatch, ...]:
    return tuple(
        PolicyMatch(match.policy, match.rule_index) for match in decision.matching_rules
    )


def evaluate_ingress(
    source: Pod, destination: Pod, policies: Sequence[NetworkPolicy], protocol: str, port: int
) -> IngressDecision:
    """Resolve destination ingress for one pair in the supported traffic scope."""
    if source.identity.namespace != destination.identity.namespace:
        raise InputError("cross-namespace traffic is unsupported")
    if source.identity == destination.identity:
        raise InputError("ingress evaluation requires two distinct Pods")
    validate_traffic(protocol, port)
    decision = PolicyEvaluator(policies).decide(destination, source, "Ingress", protocol, port)
    return IngressDecision(decision.applicable_policies, _legacy_matches(decision))


def _scope_matches(
    pod: Pod, namespace: str | None, selector: Selector | None, inventory: NamespaceInventory
) -> bool:
    if namespace is not None:
        return pod.identity.namespace == namespace
    assert selector is not None
    return matches_namespace(selector, pod.identity.namespace, inventory)


def _connection_finding(
    index: int, rule: SecurityRule, previous: dict[FindingKey, int],
    decision: ConnectivityDecision | None = None, missing: tuple[str, ...] = (),
) -> ConnectivityFinding:
    source = decision.source if decision else None
    target = decision.target if decision else None
    if missing:
        identity = "missing-" + "-".join(missing)
        reason = "REQUIRED_ENDPOINT_MISSING"
    else:
        assert decision is not None and source is not None and target is not None
        identity = f"{source.namespace}/{source.name}->{target.namespace}/{target.name}"
        if decision.permitted:
            reason = "UNAPPROVED_CONNECTION_PERMITTED"
        elif decision.egress.permitted:
            reason = "REQUIRED_CONNECTION_BLOCKED_BY_INGRESS"
        elif decision.ingress.permitted:
            reason = "REQUIRED_CONNECTION_BLOCKED_BY_EGRESS"
        else:
            reason = "REQUIRED_CONNECTION_BLOCKED_BY_BOTH"
    return ConnectivityFinding(
        f"{rule.rule_id}:{identity}:{index}", rule.rule_id, rule.assertion,
        source, target, rule.protocol, rule.port, index,
        previous.get((rule.rule_id, target, source, missing), index), reason, decision, missing,
    )


def _evaluate_rule(
    snapshot_index: int,
    pods: Sequence[Pod],
    evaluator: PolicyEvaluator,
    rule: SecurityRule,
    previous_findings: dict[FindingKey, int],
) -> RuleResult:
    targets = [
        pod for pod in pods if rule.target_selector.matches(pod.labels)
        and _scope_matches(pod, rule.namespace, rule.target_namespace_selector, evaluator.namespaces)
    ]
    required = rule.assertion == "required_connections_allowed"
    legacy = rule.assertion == "only_allowed_sources"
    source_selector = rule.required_source_selector if required else rule.allowed_source_selector
    assert source_selector is not None
    sources = [
        (pod, matches) for pod in pods
        if ((matches := source_selector.matches(pod.labels)) or not required)
        and _scope_matches(pod, rule.namespace, rule.source_namespace_selector, evaluator.namespaces)
    ]
    findings: list[SecurityFinding] = []
    blocked_approved: list[BlockedApprovedPair] = []
    decisions: list[ConnectivityDecision] = []
    approved_count = unapproved_count = required_count = permitted_count = 0
    missing = tuple(
        endpoint for endpoint, present in (("source", sources), ("target", targets)) if not present
    ) if required else ()
    if missing and rule.missing_endpoints == "violation":
        findings.append(_connection_finding(snapshot_index, rule, previous_findings, missing=missing))

    for target in targets:
        permitted_unapproved: list[SourceEvidence] = []
        applicable: tuple[ResourceId, ...] = ()
        for source, approved in sources:
            if source.identity == target.identity:
                continue
            if not legacy:
                flow = evaluate_flow(evaluator, source, target, rule.protocol, rule.port)
                decisions.append(flow)
                permitted_count += flow.permitted
                if required:
                    required_count += 1
                    if not flow.permitted:
                        findings.append(_connection_finding(snapshot_index, rule, previous_findings, flow))
                elif approved:
                    approved_count += 1
                else:
                    unapproved_count += 1
                    if flow.permitted:
                        findings.append(_connection_finding(snapshot_index, rule, previous_findings, flow))
                continue

            decision = evaluator.decide(target, source, "Ingress", rule.protocol, rule.port)
            applicable = decision.applicable_policies
            permitted_count += decision.permitted
            if approved:
                approved_count += 1
                if not decision.permitted:
                    blocked_approved.append(
                        BlockedApprovedPair(source.identity, target.identity)
                    )
            else:
                unapproved_count += 1
                if decision.permitted:
                    permitted_unapproved.append(
                        SourceEvidence(source.identity, _legacy_matches(decision))
                    )

        if permitted_unapproved:
            first_seen = previous_findings.get((rule.rule_id, target.identity, None, ()), snapshot_index)
            findings.append(Finding(
                finding_id=f"{rule.rule_id}:{target.identity.namespace}/{target.identity.name}:{snapshot_index}",
                rule_id=rule.rule_id,
                target=target.identity,
                protocol=rule.protocol,
                port=rule.port,
                snapshot_index=snapshot_index,
                first_seen_at_step=first_seen,
                applicable_policies=applicable,
                unapproved_sources=tuple(permitted_unapproved),
            ))

    return RuleResult(
        rule=rule,
        target_count=len(targets),
        approved_pairs_tested=approved_count,
        unapproved_pairs_tested=unapproved_count,
        blocked_approved_pairs=tuple(blocked_approved),
        findings=tuple(findings),
        represented_pod_count=len(pods),
        source_count=len(sources),
        matching_source_count=sum(matches for _, matches in sources),
        required_pairs_tested=required_count,
        permitted_pairs=permitted_count,
        missing_required_endpoints=missing,
        decisions=tuple(decisions),
    )


def validate_rules(rules: Sequence[SecurityRule]) -> None:
    """Reject unsupported assertions and traffic before evaluating a trace."""
    for rule in rules:
        if rule.assertion not in ("only_allowed_sources", "only_allowed_connections", "required_connections_allowed"):
            raise InputError(f"rule {rule.rule_id!r}: expected only_allowed_sources, "
                             "only_allowed_connections, or required_connections_allowed")
        if rule.assertion == "required_connections_allowed":
            if rule.required_source_selector is None or rule.allowed_source_selector is not None:
                raise InputError(f"rule {rule.rule_id!r}: expected required_source_selector only")
            if rule.missing_endpoints not in ("violation", "coverage_gap"):
                raise InputError(f"rule {rule.rule_id!r}: unsupported missing_endpoints behavior")
        elif rule.allowed_source_selector is None or rule.required_source_selector is not None or rule.missing_endpoints != "violation":
            raise InputError(f"rule {rule.rule_id!r}: expected allowed_source_selector only")
        selectors = (rule.source_namespace_selector, rule.target_namespace_selector)
        if (rule.namespace is None and None in selectors) or (rule.namespace is not None and any(s is not None for s in selectors)):
            raise InputError(f"rule {rule.rule_id!r}: use namespace or both namespace selectors")
        validate_traffic(rule.protocol, rule.port)


def uses_advanced_model(resources: Iterable[Resource], rules: Sequence[SecurityRule]) -> bool:
    return any(rule.uses_advanced_policy for rule in rules) or any(
        isinstance(resource, NetworkPolicy) and resource.uses_advanced_policy for resource in resources
    )


def evaluate_snapshot(
    snapshot: Snapshot, rules: Sequence[SecurityRule], previous: SnapshotResult | None = None,
    *, namespaces: NamespaceInventory | None = None, advanced: bool = False,
) -> SnapshotResult:
    """Evaluate validated rules, taking continuous finding attribution from the parent."""
    previous_findings: dict[FindingKey, int] = {}
    if previous is not None:
        previous_findings.update({
            _finding_key(finding): finding.first_seen_at_step
            for result in previous.rules
            for finding in result.findings
        })

    pods: list[Pod] = []
    policies: list[NetworkPolicy] = []
    for resource in sorted(snapshot.resources.values(), key=lambda value: value.identity):
        if isinstance(resource, Pod):
            pods.append(resource)
        else:
            policies.append(resource)

    evaluator = PolicyEvaluator(policies, namespaces)
    return SnapshotResult(
        snapshot,
        tuple(_evaluate_rule(snapshot.index, pods, evaluator, rule, previous_findings) for rule in rules),
        advanced or namespaces is not None or uses_advanced_model(snapshot.resources.values(), rules),
        tuple(sorted({pod.identity.namespace for pod in pods})),
    )


def analyze(
    snapshots: Sequence[Snapshot], rules: Sequence[SecurityRule],
    *, namespaces: NamespaceInventory | None = None, advanced: bool = False,
) -> tuple[SnapshotResult, ...]:
    """Evaluate each rule independently and retain continuous finding attribution."""
    validate_rules(rules)
    advanced = advanced or namespaces is not None or any(
        uses_advanced_model(snapshot.resources.values(), rules) for snapshot in snapshots
    )
    evaluations: list[SnapshotResult] = []
    previous = None
    for snapshot in snapshots:
        previous = evaluate_snapshot(snapshot, rules, previous, namespaces=namespaces, advanced=advanced)
        evaluations.append(previous)
    return tuple(evaluations)
