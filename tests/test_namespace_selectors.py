"""Verify namespace inventory validation and shared selector semantics."""

from pathlib import Path

import pytest
import yaml

from deploygap.connectivity import evaluate_connectivity
from deploygap.models import InputError, LabelExpression, ResourceId, Selector
from deploygap.parser import parse_manifests, parse_namespaces, parse_steps
from deploygap.simulator import Snapshot

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "phase3"
FRONTEND = ResourceId("v1", "Pod", "web", "frontend")
VISITOR = ResourceId("v1", "Pod", "web", "visitor")
PAYMENT = ResourceId("v1", "Pod", "payments", "payment")


@pytest.mark.parametrize(("operator", "values", "expected"), [
    ("In", ("frontend",), (True, False, False)),
    ("NotIn", ("frontend",), (False, True, True)),
    ("Exists", (), (True, True, False)),
    ("DoesNotExist", (), (False, False, True)),
])
def test_expression_operator(operator: str, values: tuple[str, ...], expected: tuple[bool, ...]) -> None:
    selector = Selector((), (LabelExpression("role", operator, values),))
    fixtures = ((("role", "frontend"),), (("role", "visitor"),), ())
    assert tuple(selector.matches(labels) for labels in fixtures) == expected
    combined = Selector((("environment", "production"),), selector.match_expressions)
    assert all(not combined.matches(labels) for labels in fixtures)


def test_multiple_expressions_combine_with_match_labels() -> None:
    selector = Selector(
        (("environment", "production"),),
        (
            LabelExpression("role", "In", ("frontend", "worker")),
            LabelExpression("role", "NotIn", ("worker",)),
            LabelExpression("partition", "Exists"),
            LabelExpression("quarantined", "DoesNotExist"),
        ),
    )
    approved = (("environment", "production"), ("role", "frontend"), ("partition", ""))
    assert selector.matches(approved)
    assert not selector.matches(approved[:-1])
    assert not selector.matches((*approved, ("quarantined", "")))


@pytest.mark.parametrize(("requirement", "message"), [
    ({"key": "role", "operator": "In"}, "one or more"),
    ({"key": "role", "operator": "NotIn", "values": []}, "one or more"),
    ({"key": "role", "operator": "Exists", "values": ["frontend"]}, "zero"),
    ({"key": "role", "operator": "DoesNotExist", "values": ["frontend"]}, "zero"),
    ({"key": "invalid key", "operator": "Exists"}, "label key"),
    ({"key": "role", "operator": "Other"}, "operator"),
    ({"key": "role", "operator": "In", "values": [True]}, "string label value"),
])
def test_invalid_policy_expressions(tmp_path: Path, requirement: dict, message: str) -> None:
    content = {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "invalid"},
        "spec": {"podSelector": {"matchExpressions": [requirement]}},
    }
    path = tmp_path / "invalid.yaml"
    path.write_text(yaml.safe_dump(content), encoding="utf-8")
    with pytest.raises(InputError, match=message):
        parse_manifests(path, advanced=True)


def test_combined_selector_and_alternative_peers(tmp_path: Path) -> None:
    inventory = parse_namespaces(EXAMPLE / "namespaces.yaml")
    assert ("kubernetes.io/metadata.name", "web") in inventory["web"]
    content = (EXAMPLE / "before.yaml").read_text(encoding="utf-8")
    path = tmp_path / "before.yaml"
    paired = "namespaceSelector: {matchLabels: {environment: production}}\n          podSelector:"
    alternative = paired.replace("\n          podSelector:", "\n        - podSelector:")
    assert paired in content
    for manifest, expected in ((content, False), (content.replace(paired, alternative), True)):
        path.write_text(manifest, encoding="utf-8")
        snapshot = Snapshot(0, None, parse_manifests(path, advanced=True))
        assert evaluate_connectivity(snapshot, FRONTEND, PAYMENT, "TCP", 8080, namespaces=inventory).permitted
        assert evaluate_connectivity(snapshot, VISITOR, PAYMENT, "TCP", 8080, namespaces=inventory).permitted is expected


def test_namespace_expressions_and_inventory_changes(tmp_path: Path) -> None:
    manifest = (EXAMPLE / "before.yaml").read_text(encoding="utf-8").replace(
        "namespaceSelector: {matchLabels: {environment: production}}",
        "namespaceSelector: {matchExpressions: [{key: environment, operator: In, values: [production]}]}",
    )
    path = tmp_path / "before.yaml"
    path.write_text(manifest, encoding="utf-8")
    snapshot = Snapshot(0, None, parse_manifests(path, advanced=True))
    prod = parse_namespaces(EXAMPLE / "namespaces.yaml")
    stage = {**prod, "web": (("environment", "staging"),)}
    assert evaluate_connectivity(snapshot, FRONTEND, PAYMENT, "TCP", 8080, namespaces=prod).permitted
    assert not evaluate_connectivity(snapshot, FRONTEND, PAYMENT, "TCP", 8080, namespaces=stage).permitted
    with pytest.raises(InputError, match="Namespace 'web' needs explicit label metadata"):
        evaluate_connectivity(snapshot, FRONTEND, PAYMENT, "TCP", 8080)


def test_empty_namespace_selector_needs_no_user_labels(tmp_path: Path) -> None:
    manifest = (EXAMPLE / "before.yaml").read_text(encoding="utf-8").replace(
        "namespaceSelector: {matchLabels: {environment: production}}", "namespaceSelector: {}",
    )
    path = tmp_path / "before.yaml"
    path.write_text(manifest, encoding="utf-8")
    assert evaluate_connectivity(
        Snapshot(0, None, parse_manifests(path, advanced=True)), FRONTEND, PAYMENT, "TCP", 8080
    ).permitted


def test_namespace_inventory_validation_and_lifecycle_exclusion(tmp_path: Path) -> None:
    path = tmp_path / "namespace.yaml"
    path.write_text(
        "apiVersion: v1\nkind: Namespace\nmetadata: {name: web, labels: {kubernetes.io/metadata.name: wrong}}\n",
        encoding="utf-8",
    )
    with pytest.raises(InputError, match="must match metadata.name"):
        parse_namespaces(path)
    with pytest.raises(InputError, match="unsupported kind 'Namespace'"):
        parse_manifests(path, advanced=True)
    path.write_text("steps: [{name: Remove, action: delete, kind: Namespace, resource_name: web}]\n", encoding="utf-8")
    with pytest.raises(InputError, match="unsupported kind 'Namespace'"):
        parse_steps(path)
