"""Exercise YAML decoding, validation, and the public parsing contracts."""

from pathlib import Path

import pytest

from deploygap.models import InputError, NetworkPolicy, Pod, ResourceId
from deploygap.parser import parse_manifests, parse_rules, parse_steps

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
POD = """apiVersion: v1
kind: Pod
metadata:
  name: client
  labels:
    example.org/team: ""
"""
POLICY = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: restrict
spec:
"""
STEP = """steps:
  - name: Create client
    action: apply
    source: after
    kind: Pod
    resource_name: client
"""


def test_single_document(tmp_path: Path) -> None:
    path = tmp_path / "before.yaml"
    path.write_text(POD, encoding="utf-8")
    identity = ResourceId("v1", "Pod", "default", "client")
    assert parse_manifests(path) == {identity: Pod(identity, (("example.org/team", ""),))}


def test_multi_document_and_namespace(tmp_path: Path) -> None:
    path = tmp_path / "before.yaml"
    path.write_text(
        POD + "---\n" + POD.replace("  name:", "  namespace: payments\n  name:"),
        encoding="utf-8",
    )
    assert {identity.namespace for identity in parse_manifests(path)} == {"default", "payments"}


def test_examples_use_expected_models() -> None:
    resources = parse_manifests(EXAMPLES / "before.yaml")
    assert len(resources) == 4
    policy = next(resource for resource in resources.values() if isinstance(resource, NetworkPolicy))
    assert policy.pod_selector.match_labels == (("app", "payment"), ("version", "v1"))
    assert policy.ingress[0].ports[0].port == 8080
    assert parse_steps(EXAMPLES / "deployment_steps.yaml")[0].resource.name == "payment-v2"
    assert parse_rules(EXAMPLES / "security_rules.yaml")[0].rule_id == "PAYMENT_INGRESS_001"


@pytest.mark.parametrize(("content", "message"), [
    (POD.replace("  name: client\n", ""), r"metadata\.name"),
    (POD.replace("v1", "v2"), "apiVersion"),
    (POD.replace("kind: Pod", "kind: Deployment"), "unsupported kind"),
    (POD + "---\n" + POD, "duplicate resource"),
    (POD.replace("client", "Invalid_Name"), "DNS subdomain"),
    (POD.replace("  name:", "  namespace: with.dots\n  name:"), "DNS label"),
    (POD.replace("team", "-team"), "invalid Kubernetes label key"),
    (POD.replace('""', "on"), "expected a string label value"),
    (POD + "spec: {hostNetwork: true}\n", "hostNetwork"),
    ("apiVersion: [\n", "invalid YAML"),
    ("# blank\n", "YAML input is empty"),
    (POD + "---\nnull\n", "document 2: expected a mapping"),
    ("!!python/object:builtins.object {}\n", "invalid YAML"),
    ("kind: Pod\nkind: Pod\n", "duplicate mapping key"),
    ("metadata: &loop {name: *loop}\n", "YAML aliases"),
    (POLICY + "  podSelector: {matchExpressions: []}\n", "matchExpressions"),
    (POLICY + "  ingress: [{from: [{namespaceSelector: {}}]}]\n", "namespaceSelector"),
    (POLICY + "  ingress: [{from: [{ipBlock: {cidr: 10.0.0.0/24}}]}]\n", "ipBlock"),
    (POLICY + "  ingress: [{ports: [{port: http}]}]\n", "named ports"),
    (POLICY + "  ingress: [{ports: [{port: 80, endPort: 90}]}]\n", "endPort"),
    (POLICY + "  ingress: [{ports: [{port: true}]}]\n", "numeric port"),
    (POLICY + "  ingress: [{ports: [{protocol: UDP}]}]\n", "supports TCP"),
    (POLICY + "  egress: []\n", "egress"),
    (POLICY + "  policyTypes: [Egress]\n", "egress"),
])
def test_bad_manifests(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InputError, match=message):
        parse_manifests(path)


def test_explicit_empty_state(tmp_path: Path) -> None:
    path = tmp_path / "empty.yaml"
    path.write_text("[]\n", encoding="utf-8")
    assert parse_manifests(path) == {}


@pytest.mark.parametrize("value", ["!!bool invalid", "!!timestamp invalid", "!!int ''"])
def test_malformed_tagged_scalar_is_an_input_error(tmp_path: Path, value: str) -> None:
    path = tmp_path / "malformed.yaml"
    path.write_text(POD.replace('""', value), encoding="utf-8")
    with pytest.raises(InputError, match=r"malformed\.yaml: invalid YAML"):
        parse_manifests(path)


def test_ingress_validation_identifies_the_resource_and_field(tmp_path: Path) -> None:
    path = tmp_path / "bad_port.yaml"
    path.write_text(POLICY + "  ingress: [{ports: [{port: 0}]}]\n", encoding="utf-8")
    with pytest.raises(InputError, match=r"bad_port\.yaml.*NetworkPolicy default/restrict.*\.ports\[1\]\.port"):
        parse_manifests(path)


@pytest.mark.parametrize(("content", "message"), [
    (STEP.replace("source: after", "source: before"), "requires source: after"),
    (STEP.replace("action: apply", "action: delete"), "does not accept source"),
    (STEP.replace("action: apply", "action: create"), "expected apply or delete"),
    (STEP.replace("kind: Pod", "kind: Service"), "unsupported kind"),
    (STEP.replace("resource_name: client", "resource_name: missing!"), "DNS subdomain"),
    (STEP.replace("    resource_name: client\n", ""), "missing required field"),
    (STEP.replace("Create client", r'"Create \e client"'), "printable text on one line"),
])
def test_bad_step_references(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "steps.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(InputError, match=message):
        parse_steps(path)


@pytest.mark.parametrize(("before", "after", "message"), [
    ("protocol: TCP", "protocol: UDP", "supports TCP"),
    ("port: 8080", "port: 65536", "numeric port"),
    ("assertion: only_allowed_sources", "assertion: allow_everyone", "only_allowed_sources"),
])
def test_bad_security_rules(tmp_path: Path, before: str, after: str, message: str) -> None:
    path = tmp_path / "rules.yaml"
    content = (EXAMPLES / "security_rules.yaml").read_text(encoding="utf-8")
    path.write_text(content.replace(before, after), encoding="utf-8")
    with pytest.raises(InputError, match=message):
        parse_rules(path)


def test_unreadable_manifest_is_an_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="cannot read UTF-8 YAML"):
        parse_manifests(tmp_path)


def test_merge_keys_are_rejected_before_yaml_construction(tmp_path: Path) -> None:
    path = tmp_path / "merge.yaml"
    path.write_text(POD + "  <<: {namespace: default}\n", encoding="utf-8")
    with pytest.raises(InputError, match="YAML merge keys are unsupported"):
        parse_manifests(path)
