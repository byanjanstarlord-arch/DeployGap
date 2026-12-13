"""Validate deployment precedence and identify enabled operations."""

from collections.abc import Iterator, Sequence, Set
from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter

from .models import InputError


@dataclass(frozen=True, slots=True, order=True)
class Dependency:
    before_step: int
    after_step: int
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class DependencyGraph:
    dependencies: tuple[Dependency, ...]
    prerequisites: tuple[frozenset[int], ...]

    @classmethod
    def build(cls, operation_count: int, dependencies: Sequence[Dependency]) -> "DependencyGraph":
        if operation_count < 0:
            raise ValueError("operation count cannot be negative")
        predecessors: dict[int, set[int]] = {
            index: set() for index in range(1, operation_count + 1)
        }
        for edge in dependencies:
            before, after = edge.before_step, edge.after_step
            for index in (before, after):
                if type(index) is not int or index not in predecessors:
                    raise InputError(f"unknown dependency step {index!r} (plan has {operation_count} operations)")
            if before == after:
                raise InputError(f"step {before} cannot depend on itself")
            if before in predecessors[after]:
                raise InputError(f"duplicate dependency {before} -> {after}")
            predecessors[after].add(before)

        try:
            TopologicalSorter({index: sorted(items) for index, items in predecessors.items()}).prepare()
        except CycleError as error:
            cycle = " -> ".join(map(str, error.args[1]))
            raise InputError(f"dependency cycle: {cycle}") from error

        return cls(
            tuple(sorted(dependencies)),
            tuple(frozenset(items) for items in predecessors.values()),
        )

    @property
    def operation_count(self) -> int:
        return len(self.prerequisites)

    def enabled(self, completed: Set[int]) -> Iterator[int]:
        """Yield eligible operation references in original plan order."""
        for index, required in enumerate(self.prerequisites, start=1):
            if index not in completed and required.issubset(completed):
                yield index
