"""Check dependency input and graph ordering."""

from pathlib import Path

import pytest

from deploygap.dependency_graph import Dependency, DependencyGraph
from deploygap.models import InputError
from deploygap.parser import parse_dependencies


@pytest.mark.parametrize("size", [0, 1, 3])
def test_independent_graph(size: int) -> None:
    graph = DependencyGraph.build(size, ())
    assert tuple(graph.enabled(set())) == tuple(range(1, size + 1))


def test_branching_prerequisites_and_disconnected_operation() -> None:
    graph = DependencyGraph.build(
        5, (Dependency(3, 4), Dependency(1, 3), Dependency(2, 4), Dependency(1, 2))
    )
    assert tuple(graph.enabled(set())) == (1, 5)
    assert tuple(graph.enabled({1})) == (2, 3, 5)
    assert tuple(graph.enabled({1, 3})) == (2, 5)
    assert tuple(graph.enabled({1, 2, 3, 5})) == (4,)
    assert tuple(graph.enabled({1, 2, 3, 4, 5})) == ()


@pytest.mark.parametrize(("edges", "message"), [
    ((Dependency(1, 2), Dependency(1, 2, "duplicate")), "duplicate dependency"),
    ((Dependency(1, 1),), "depend on itself"),
    ((Dependency(2, 99),), "unknown dependency step 99"),
    ((Dependency(1, 2), Dependency(2, 3), Dependency(3, 1)), "dependency cycle"),
    ((Dependency(1, 2), Dependency(2, 1)), "dependency cycle"),
])
def test_invalid_graph(edges: tuple[Dependency, ...], message: str) -> None:
    with pytest.raises(InputError, match=message):
        DependencyGraph.build(3, edges)


@pytest.mark.parametrize(("content", "message"), [
    ("dependencies: null", "expected a list"),
    ("dependencies: [{before_step: true, after_step: 2}]", "before_step"),
    ("dependencies: [{before_step: 1, after_step: 0}]", "after_step"),
    ("dependencies: [{before_step: 1}]", "missing required field"),
    ("dependencies: [{before_step: 1, after_step: 2, other: false}]", "unsupported field"),
    ("dependencies: [{before_step: 1, after_step: 2, reason: 0}]", "reason"),
])
def test_invalid_dependency_yaml(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "dependencies.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InputError, match=message):
        parse_dependencies(path)


def test_dependency_yaml_preserves_explanation(tmp_path: Path) -> None:
    path = tmp_path / "dependencies.yaml"
    path.write_text(
        "dependencies: [{before_step: 2, after_step: 1, reason: Policy first}]",
        encoding="utf-8",
    )
    graph = DependencyGraph.build(2, parse_dependencies(path))
    assert graph.dependencies == (Dependency(2, 1, "Policy first"),)
    assert tuple(graph.enabled(set())) == (2,)
