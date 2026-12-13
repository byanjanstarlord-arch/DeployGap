"""Combine source egress and destination ingress policy decisions."""

from dataclasses import dataclass

from .models import InputError, NetworkPolicy, Pod, ResourceId
from .policy_evaluator import DirectionDecision, NamespaceInventory, PolicyEvaluator
from .simulator import Snapshot


@dataclass(frozen=True, slots=True)
class ConnectivityDecision:
    source: ResourceId
    target: ResourceId
    protocol: str
    port: int
    ingress: DirectionDecision
    egress: DirectionDecision

    @property
    def permitted(self) -> bool:
        return self.ingress.permitted and self.egress.permitted


def validate_traffic(protocol: str, port: int) -> None:
    if protocol != "TCP":
        raise InputError("the model supports only TCP")
    if type(port) is not int or not 1 <= port <= 65535:
        raise InputError("the model requires a numeric port from 1 to 65535")


def evaluate_flow(
    evaluator: PolicyEvaluator, source: Pod, target: Pod, protocol: str, port: int
) -> ConnectivityDecision:
    """Evaluate a distinct pair with traffic fields validated by the caller."""
    return ConnectivityDecision(
        source.identity, target.identity, protocol, port,
        evaluator.decide(target, source, "Ingress", protocol, port),
        evaluator.decide(source, target, "Egress", protocol, port),
    )


def evaluate_connectivity(
    snapshot: Snapshot, source: ResourceId, target: ResourceId, protocol: str, port: int,
    *, namespaces: NamespaceInventory | None = None,
) -> ConnectivityDecision:
    """Resolve and evaluate one modeled flow using a snapshot's resources."""
    validate_traffic(protocol, port)
    origin, destination = snapshot.resources.get(source), snapshot.resources.get(target)
    if not isinstance(origin, Pod) or not isinstance(destination, Pod):
        raise InputError("connectivity evaluation requires two represented Pods")
    if source == target:
        raise InputError("connectivity evaluation requires two distinct Pods")
    evaluator = PolicyEvaluator(
        (resource for resource in snapshot.resources.values() if isinstance(resource, NetworkPolicy)),
        namespaces,
    )
    return evaluate_flow(evaluator, origin, destination, protocol, port)
