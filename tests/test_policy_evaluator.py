"""Verify directional policy semantics with an independent generated truth table."""

from itertools import product
from pathlib import Path

import pytest
import yaml

from deploygap.connectivity import evaluate_connectivity
from deploygap.models import InputError, ResourceId
from deploygap.parser import parse_manifests
from deploygap.simulator import Snapshot

SOURCE = ResourceId("v1", "Pod", "web", "frontend")
TARGET = ResourceId("v1", "Pod", "payments", "payment")
PODS = [
    {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": SOURCE.name, "namespace": SOURCE.namespace, "labels": {"role": "frontend"},
    }},
    {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": TARGET.name, "namespace": TARGET.namespace, "labels": {"app": "payment"},
    }},
]


def _policy(name: str, direction: str, mode: str) -> dict:
    peer = SOURCE if direction == "Ingress" else TARGET
    endpoint = TARGET if direction == "Ingress" else SOURCE
    key = "from" if direction == "Ingress" else "to"
    rule = {
        key: [{"namespaceSelector": {"matchLabels": {
            "kubernetes.io/metadata.name": peer.namespace if mode != "wrong-namespace" else "other",
        }}}],
        "ports": [{"port": 8080 if mode != "wrong-port" else 8081}, {"port": 443}],
    }
    return {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": endpoint.namespace},
        "spec": {
            "podSelector": {"matchLabels": {"unused": "label"}} if mode == "unselected" else {},
            "policyTypes": [direction], direction.lower(): [] if mode == "deny" else [rule],
        },
    }


def test_generated_reference_matrix(tmp_path: Path) -> None:
    """The oracle uses fixture categories and regular set membership."""
    path = tmp_path / "policies.yaml"
    configurations = (
        (), ("deny",), ("allow",), ("unselected",),
        ("wrong-port",), ("wrong-namespace",), ("deny", "allow"),
    )
    for ingress_modes, egress_modes in product(configurations, repeat=2):
        specs = [*PODS]
        for direction, modes in (("Ingress", ingress_modes), ("Egress", egress_modes)):
            specs.extend(_policy(f"{direction.lower()}-{n}", direction, mode) for n, mode in enumerate(modes))
        path.write_text(yaml.safe_dump_all(specs), encoding="utf-8")
        for port in (8080, 443):
            state = Snapshot(0, None, parse_manifests(path, advanced=True))
            result = evaluate_connectivity(state, SOURCE, TARGET, "TCP", port)
            grants = {"allow"} if port == 8080 else {"allow", "wrong-port"}
            expected = tuple(
                not (set(modes) - {"unselected"}) or bool(set(modes) & grants)
                for modes in (ingress_modes, egress_modes)
            )
            assert (result.ingress.permitted, result.egress.permitted) == expected
            assert result.permitted == all(expected)
            path.write_text(yaml.safe_dump_all(reversed(specs)), encoding="utf-8")
            assert evaluate_connectivity(
                Snapshot(0, None, parse_manifests(path, advanced=True)), SOURCE, TARGET, "TCP", port
            ) == result


@pytest.mark.parametrize(("extra", "scope", "permissions"), [
    ({"egress": []}, ("Ingress",), (False, True)),
    ({"egress": [{}]}, ("Ingress", "Egress"), (False, True)),
    ({"policyTypes": [], "egress": [{}]}, ("Ingress", "Egress"), (False, True)),
    ({"policyTypes": ["Egress"], "egress": []}, ("Egress",), (True, False)),
    ({"policyTypes": ["Egress", "Ingress"], "egress": []}, ("Ingress", "Egress"), (False, False)),
    ({"policyTypes": ["Ingress"], "egress": [{}]}, ("Ingress",), (False, True)),
])
def test_effective_policy_types_and_direction_independence(
    tmp_path: Path, extra: dict, scope: tuple[str, ...], permissions: tuple[bool, bool]
) -> None:
    # Co-locate Pods so the same namespace-wide policy selects both.
    pods = [PODS[0], {**PODS[1], "metadata": {**PODS[1]["metadata"], "namespace": SOURCE.namespace}}]
    policy = _policy("directions", "Egress", "deny")
    policy["spec"] = {"podSelector": {}, **extra}
    path = tmp_path / "policies.yaml"
    path.write_text(yaml.safe_dump_all([*pods, policy]), encoding="utf-8")
    resources = parse_manifests(path, advanced=True)
    parsed = resources[ResourceId("networking.k8s.io/v1", "NetworkPolicy", "web", "directions")]
    assert parsed.policy_types == scope
    target = ResourceId("v1", "Pod", "web", "payment")
    result = evaluate_connectivity(Snapshot(0, None, resources), SOURCE, target, "TCP", 8080)
    assert (result.ingress.permitted, result.egress.permitted) == permissions


@pytest.mark.parametrize(("spec", "error"), [
    ({"egress": [{"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}]}]}, "ipBlock"),
    ({"egress": [{"ports": [{"port": "http"}]}]}, "named ports"),
    ({"egress": [{"ports": [{"port": 80, "endPort": 81}]}]}, "endPort"),
    ({"egress": [{"ports": [{"port": 80, "protocol": "UDP"}]}]}, "supports TCP"),
    ({"egress": [{"from": []}]}, "unsupported field"),
    ({"policyTypes": ["Egress", "Egress"]}, "duplicate policy direction"),
    ({"policyTypes": "Egress"}, "expected a list"),
    ({"policyTypes": ["Other"]}, "expected Ingress or Egress"),
])
def test_invalid_advanced_policy(tmp_path: Path, spec: dict, error: str) -> None:
    policy = _policy("invalid", "Egress", "deny")
    policy["spec"] = {"podSelector": {}, **spec}
    path = tmp_path / "invalid.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    with pytest.raises(InputError, match=error):
        parse_manifests(path, advanced=True)
