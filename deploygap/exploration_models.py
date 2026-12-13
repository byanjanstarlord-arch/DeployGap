"""Structured inputs and results of deployment-order exploration."""

from dataclasses import dataclass
from typing import Literal

from .dependency_graph import Dependency
from .models import DeploymentStep, InputError
from .security_engine import CoverageReason, SnapshotResult
from .witness import Witness

type TerminationReason = Literal["EXHAUSTED", "MAX_STATES", "MAX_ORDERINGS"]
type ExplorationStatus = Literal[
    "UNSAFE_ORDER_FOUND", "NO_UNSAFE_ORDER_FOUND_COMPLETE", "INCONCLUSIVE", "NO_VALID_ORDER"
]


@dataclass(frozen=True, slots=True)
class ExplorationLimits:
    max_states: int = 10_000
    max_orderings: int = 1_000
    max_witnesses: int = 3

    def __post_init__(self) -> None:
        for name in ("max_states", "max_orderings", "max_witnesses"):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise InputError(f"--{name.replace('_', '-')} requires a positive integer")


@dataclass(frozen=True, slots=True)
class ExplorationStatistics:
    states_visited: int
    completed_candidates: int
    invalid_branches: int
    invalid_final_orderings: int
    unsafe_orderings: int
    violation_free_orderings: int
    fully_covered_violation_free_orderings: int
    orderings_with_coverage_gaps: int

    @property
    def valid_complete_orderings(self) -> int:
        return self.unsafe_orderings + self.violation_free_orderings


@dataclass(frozen=True, slots=True)
class ExplorationCoverageWarning:
    rule_id: str
    reason: CoverageReason
    state_visits: int
    first_operation_prefix: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class ExplorationResult:
    operations: tuple[DeploymentStep, ...]
    dependencies: tuple[Dependency, ...]
    limits: ExplorationLimits
    statistics: ExplorationStatistics
    initial: SnapshotResult
    termination_reason: TerminationReason
    unsafe_witnesses: tuple[Witness, ...]
    safe_witness: Witness | None
    coverage_limited_witness: Witness | None
    coverage_warnings: tuple[ExplorationCoverageWarning, ...]

    @property
    def complete(self) -> bool:
        return self.termination_reason == "EXHAUSTED"

    @property
    def status(self) -> ExplorationStatus:
        if self.statistics.unsafe_orderings:
            return "UNSAFE_ORDER_FOUND"
        if not self.complete:
            return "INCONCLUSIVE"
        if not self.statistics.valid_complete_orderings:
            return "NO_VALID_ORDER"
        return "NO_UNSAFE_ORDER_FOUND_COMPLETE"

    def exit_code(self, *, fail_on_no_candidates: bool = False) -> int:
        if self.status == "NO_VALID_ORDER":
            return 2
        if self.status == "UNSAFE_ORDER_FOUND":
            return 1
        if self.status == "INCONCLUSIVE":
            return 4
        if fail_on_no_candidates and self.statistics.orderings_with_coverage_gaps:
            return 3
        return 0
