"""Evaluate directional policy permission for represented Pod pairs."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .models import (
    NAMESPACE_NAME_LABEL, Direction, InputError, Labels, NetworkPolicy, Pod, PolicyPeer,
    ResourceId, Selector,
)

type NamespaceInventory = Mapping[str, Labels]

def matches_namespace(
    selector: Selector, namespace: str, inventory: NamespaceInventory
) -> bool:
    labels = dict(inventory.get(namespace, ()))
    if namespace not in inventory and namespace != "default":
        keys = {key for key, _ in selector.match_labels}
        keys.update(expression.key for expression in selector.match_expressions)
        if keys - {NAMESPACE_NAME_LABEL}:
            raise InputError(
                f"Namespace {namespace!r} needs explicit label metadata for selector evaluation. "
                "Provide it with --namespaces."
            )
    if labels.get(NAMESPACE_NAME_LABEL, namespace) != namespace:
        raise InputError(f"Namespace {namespace!r} has a conflicting {NAMESPACE_NAME_LABEL} label")
    labels[NAMESPACE_NAME_LABEL] = namespace
    return selector.matches(tuple(labels.items()))


@dataclass(frozen=True, slots=True)
class RuleMatch:
    policy: ResourceId
    rule_index: int


@dataclass(frozen=True, slots=True)
class DirectionDecision:
    applicable_policies: tuple[ResourceId, ...]
    matching_rules: tuple[RuleMatch, ...]

    @property
    def permitted(self) -> bool:
        return not self.applicable_policies or bool(self.matching_rules)

    @property
    def reason(self) -> str:
        if not self.applicable_policies:
            return "NON_ISOLATED"
        if self.matching_rules:
            return "ALLOW_RULE_MATCHED"
        return "NO_MATCHING_ALLOW_RULE"


class PolicyEvaluator:
    """Index one snapshot's policies and evaluate either direction."""

    def __init__(
        self, policies: Iterable[NetworkPolicy], namespaces: NamespaceInventory | None = None
    ) -> None:
        self.namespaces: NamespaceInventory = {} if namespaces is None else namespaces
        self._policies: dict[tuple[str, Direction], list[NetworkPolicy]] = {}
        for policy in sorted(policies, key=lambda item: item.identity):
            for direction in policy.policy_types:
                self._policies.setdefault((policy.identity.namespace, direction), []).append(policy)

    def _peer_matches(self, selector: Selector | PolicyPeer, pod: Pod, namespace: str) -> bool:
        if isinstance(selector, Selector):
            return namespace == pod.identity.namespace and selector.matches(pod.labels)
        if selector.pod_selector is not None and not selector.pod_selector.matches(pod.labels):
            return False
        return matches_namespace(selector.namespace_selector, pod.identity.namespace, self.namespaces)

    def decide(
        self, endpoint: Pod, peer: Pod, direction: Direction, protocol: str, port: int
    ) -> DirectionDecision:
        namespace = endpoint.identity.namespace
        applicable: list[ResourceId] = []
        matching: list[RuleMatch] = []
        for policy in self._policies.get((namespace, direction), ()):
            if not policy.pod_selector.matches(endpoint.labels):
                continue
            applicable.append(policy.identity)
            rules = policy.ingress if direction == "Ingress" else policy.egress
            for index, rule in enumerate(rules, start=1):
                if rule.ports and not any(entry.matches(protocol, port) for entry in rule.ports):
                    continue
                # Resolve all relevant peers so missing inventory is reported independent
                # of alternative peer ordering.
                peers = [self._peer_matches(selector, peer, namespace) for selector in rule.peers]
                if not peers or any(peers):
                    matching.append(RuleMatch(policy.identity, index))
        return DirectionDecision(tuple(applicable), tuple(matching))
