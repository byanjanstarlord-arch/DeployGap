"""Measure Phase 3 exploration with increasing represented flow counts."""

import gc
import tracemalloc
from dataclasses import replace
from pathlib import Path
from time import perf_counter

from deploygap.explorer import explore
from deploygap.models import DeploymentStep, Pod, ResourceId
from deploygap.parser import parse_manifests, parse_namespaces, parse_rules, parse_steps

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "phase3"


def main() -> None:
    baseline = parse_manifests(EXAMPLE / "before.yaml", advanced=True)
    target = parse_manifests(EXAMPLE / "after.yaml", advanced=True)
    namespaces = parse_namespaces(EXAMPLE / "namespaces.yaml")
    rules = parse_rules(EXAMPLE / "security_rules.yaml")
    steps = list(parse_steps(EXAMPLE / "deployment_steps.yaml"))
    pods = [resource for resource in baseline.values() if isinstance(resource, Pod)]
    for index in range(1, 3):
        identity = ResourceId("v1", "Pod", "default", f"background-{index}")
        target[identity] = Pod(identity, ())
        steps.append(DeploymentStep(f"Create {identity.name}", "apply", identity))

    print("pods_initial,policies_initial,assertions,prefixes,orders,unsafe,seconds,peak_traced_kib")
    for copies in (1, 4, 12):
        before, after = dict(baseline), dict(target)
        for index in range(1, copies):
            for pod in pods:
                identity = replace(pod.identity, name=f"{pod.identity.name}-{index}")
                before[identity] = after[identity] = Pod(identity, pod.labels)
        gc.collect()
        tracemalloc.start()
        start = perf_counter()
        try:
            result = explore(before, after, steps, rules, namespaces=namespaces)
            elapsed = perf_counter() - start
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        stats = result.statistics
        if not result.complete or stats.valid_complete_orderings != 24 or stats.unsafe_orderings != 12:
            raise RuntimeError("unexpected fixture results")
        print(
            f"{len(pods) * copies},{len(baseline) - len(pods)},{len(rules)},"
            f"{stats.states_visited},{stats.valid_complete_orderings},{stats.unsafe_orderings},"
            f"{elapsed:.6f},{peak / 1024:.1f}"
        )


if __name__ == "__main__":
    main()
