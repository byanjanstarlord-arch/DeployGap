"""Immutable values shared by parsing, replay, and analysis."""

from dataclasses import dataclass
from typing import Literal

type Labels = tuple[tuple[str, str], ...]
type Action = Literal["apply", "delete"]
type Direction = Literal["Ingress", "Egress"]
type Assertion = Literal[
    "only_allowed_sources", "only_allowed_connections", "required_connections_allowed"
]
type SelectorOperator = Literal["In", "NotIn", "Exists", "DoesNotExist"]
NAMESPACE_NAME_LABEL = "kubernetes.io/metadata.name"

SUPPORTED_API_VERSIONS = {
    "Pod": "v1",
    "NetworkPolicy": "networking.k8s.io/v1",
}


class InputError(ValueError):
    """Invalid input or an unsupported feature."""


@dataclass(frozen=True, order=True, slots=True)
class ResourceId:
    api_version: str
    kind: str
    namespace: str
    name: str

    def __str__(self) -> str:
        return f"{self.api_version} {self.kind} {self.namespace}/{self.name}"


@dataclass(frozen=True, slots=True)
class LabelExpression:
    key: str
    operator: SelectorOperator
    values: tuple[str, ...] = ()

    def matches(self, value: str | None) -> bool:
        match self.operator:
            case "In":
                return value in self.values
            case "NotIn":
                return value not in self.values
            case "Exists":
                return value is not None
            case "DoesNotExist":
                return value is None
            case _:
                raise InputError(f"unsupported label selector operator {self.operator!r}")


@dataclass(frozen=True, slots=True)
class Selector:
    match_labels: Labels
    match_expressions: tuple[LabelExpression, ...] = ()

    def matches(self, labels: Labels) -> bool:
        if not all(label in labels for label in self.match_labels):
            return False
        if not self.match_expressions:
            return True
        values = dict(labels)
        return all(expression.matches(values.get(expression.key)) for expression in self.match_expressions)


@dataclass(frozen=True, slots=True)
class Pod:
    identity: ResourceId
    labels: Labels


@dataclass(frozen=True, slots=True)
class IngressPort:
    protocol: str
    port: int | None

    def matches(self, protocol: str, port: int) -> bool:
        return self.protocol == protocol and (self.port is None or self.port == port)


@dataclass(frozen=True, slots=True)
class PolicyPeer:
    pod_selector: Selector | None
    namespace_selector: Selector


@dataclass(frozen=True, slots=True)
class IngressRule:
    peers: tuple[Selector | PolicyPeer, ...]
    ports: tuple[IngressPort, ...]


@dataclass(frozen=True, slots=True)
class NetworkPolicy:
    identity: ResourceId
    pod_selector: Selector
    ingress: tuple[IngressRule, ...]
    egress: tuple[IngressRule, ...] = ()
    policy_types: tuple[Direction, ...] = ("Ingress",)

    @property
    def uses_advanced_policy(self) -> bool:
        return (
            self.policy_types != ("Ingress",) or bool(self.egress)
            or bool(self.pod_selector.match_expressions)
            or any(
                isinstance(peer, PolicyPeer) or bool(peer.match_expressions)
                for rule in self.ingress for peer in rule.peers
            )
        )


type Resource = Pod | NetworkPolicy


@dataclass(frozen=True, slots=True)
class DeploymentStep:
    name: str
    action: Action
    resource: ResourceId


@dataclass(frozen=True, slots=True)
class SecurityRule:
    rule_id: str
    description: str
    namespace: str | None
    target_selector: Selector
    allowed_source_selector: Selector | None
    protocol: str
    port: int
    assertion: Assertion
    required_source_selector: Selector | None = None
    source_namespace_selector: Selector | None = None
    target_namespace_selector: Selector | None = None
    missing_endpoints: Literal["violation", "coverage_gap"] = "violation"

    @property
    def uses_advanced_policy(self) -> bool:
        return (
            self.assertion != "only_allowed_sources" or self.namespace is None
            or bool(self.target_selector.match_expressions)
            or bool(self.allowed_source_selector and self.allowed_source_selector.match_expressions)
        )
