"""Complete modeled orderings and their Phase 1 replay format."""

from dataclasses import dataclass
from typing import Literal

import yaml

from .security_engine import SnapshotResult

type WitnessKind = Literal["unsafe", "safe", "coverage_limited"]


@dataclass(frozen=True, slots=True)
class Witness:
    witness_id: str
    kind: WitnessKind
    operation_refs: tuple[int, ...]
    trace: tuple[SnapshotResult, ...]

    @property
    def first_violating_position(self) -> int | None:
        return next(
            (result.snapshot.index for result in self.trace if result.status == "VIOLATION"),
            None,
        )

    @property
    def coverage_complete(self) -> bool:
        return all(
            rule.coverage_reason is None for state in self.trace for rule in state.rules
        )


def export_ordered_plan(witness: Witness) -> str:
    """Serialize the witness as the Phase 1 steps document."""
    steps: list[dict[str, object]] = []
    for state in witness.trace[1:]:
        step = state.snapshot.step
        if step is None:
            raise ValueError("witness is missing an operation after its initial state")
        entry: dict[str, object] = {"name": step.name, "action": step.action}
        if step.action == "apply":
            entry["source"] = "after"
        entry.update(
            kind=step.resource.kind,
            namespace=step.resource.namespace,
            resource_name=step.resource.name,
        )
        steps.append(entry)
    return "# DeployGap witness plan format 1\n" + yaml.safe_dump(
        {"steps": steps}, sort_keys=False, allow_unicode=True
    )
