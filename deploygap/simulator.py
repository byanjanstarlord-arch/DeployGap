"""Replay explicit deployment operations and validate the declared final state."""

from collections.abc import Mapping, MutableMapping, Sequence, Set
from dataclasses import dataclass
from types import MappingProxyType

from .models import DeploymentStep, InputError, Resource, ResourceId


class OperationPreconditionError(InputError):
    """The operation cannot be applied to the current modeled state."""


class FinalStateMismatch(InputError):
    """An executable order ended in a different modeled state."""


@dataclass(frozen=True, slots=True)
class Snapshot:
    """A read-only copy of modeled resources after a deployment step."""

    index: int
    step: DeploymentStep | None
    resources: Mapping[ResourceId, Resource]

    def __post_init__(self) -> None:
        object.__setattr__(self, "resources", MappingProxyType(dict(self.resources)))


def _describe_resources(identities: Set[ResourceId]) -> str:
    return ", ".join(str(identity) for identity in sorted(identities))


def verify_final_state(
    actual: Mapping[ResourceId, Resource], expected: Mapping[ResourceId, Resource]
) -> None:
    if actual == expected:
        return
    missing = expected.keys() - actual.keys()
    unexpected = actual.keys() - expected.keys()
    changed = {
        identity for identity in actual.keys() & expected.keys()
        if actual[identity] != expected[identity]
    }
    differences = [
        f"{label}: {_describe_resources(identities)}"
        for label, identities in (
            ("missing", missing),
            ("unexpected", unexpected),
            ("different modeled configuration", changed),
        )
        if identities
    ]
    detail = " | ".join(differences)
    raise FinalStateMismatch(f"final state differs from declared after state ({detail})")


def apply_step(
    current: MutableMapping[ResourceId, Resource],
    after: Mapping[ResourceId, Resource],
    step: DeploymentStep,
    index: int,
) -> None:
    """Apply one operation to the caller's working resource map."""
    identity = step.resource
    context = f"step {index} ({step.name!r})"
    if step.action == "apply":
        if identity not in after:
            raise OperationPreconditionError(
                f"{context}: apply references a resource absent from after: {identity}"
            )
        current[identity] = after[identity]
    elif step.action == "delete":
        if identity not in current:
            raise OperationPreconditionError(
                f"{context}: cannot delete a nonexistent resource: {identity}"
            )
        del current[identity]
    else:
        raise ValueError(f"unexpected deployment action {step.action!r}")


def simulate(
    before: Mapping[ResourceId, Resource],
    after: Mapping[ResourceId, Resource],
    steps: Sequence[DeploymentStep],
) -> tuple[Snapshot, ...]:
    """Return the initial snapshot and one snapshot per operation, in order."""
    current = dict(before)
    snapshots = [Snapshot(0, None, current)]

    for index, step in enumerate(steps, start=1):
        apply_step(current, after, step, index)
        snapshots.append(Snapshot(index, step, current))

    verify_final_state(current, after)
    return tuple(snapshots)
