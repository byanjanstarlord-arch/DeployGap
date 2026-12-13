"""Measure small exhaustive searches with and without a dependency chain."""

import gc
from pathlib import Path
from time import perf_counter
import tracemalloc

from deploygap.dependency_graph import Dependency
from deploygap.exploration_models import ExplorationLimits
from deploygap.explorer import explore
from deploygap.models import DeploymentStep, Pod, ResourceId
from deploygap.parser import parse_manifests, parse_rules

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
LIMITS = ExplorationLimits(max_states=20_000, max_orderings=6_000)


def main() -> None:
    before = parse_manifests(EXAMPLES / "before.yaml")
    rules = parse_rules(EXAMPLES / "security_rules.yaml")
    print("operations,dependencies,states_visited,admissible_orders,seconds,peak_traced_kib")
    for size in (3, 5, 7):
        after = dict(before)
        steps: list[DeploymentStep] = []
        for index in range(1, size + 1):
            identity = ResourceId("v1", "Pod", "default", f"background-{index}")
            after[identity] = Pod(identity, (("role", "frontend"),))
            steps.append(DeploymentStep(f"Create {identity.name}", "apply", identity))
        chain = tuple(Dependency(index, index + 1) for index in range(1, size))

        for label, edges in (("none", ()), ("chain", chain)):
            gc.collect()
            tracemalloc.start()
            start = perf_counter()
            try:
                result = explore(before, after, steps, rules, dependencies=edges, limits=LIMITS)
                elapsed = perf_counter() - start
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            if not result.complete or result.status != "NO_UNSAFE_ORDER_FOUND_COMPLETE":
                raise RuntimeError(f"unexpected benchmark result: {result.status}")
            stats = result.statistics
            print(
                f"{size},{label},{stats.states_visited},{stats.valid_complete_orderings},"
                f"{elapsed:.6f},{peak / 1024:.1f}"
            )


if __name__ == "__main__":
    main()
