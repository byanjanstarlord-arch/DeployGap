"""Load local YAML and validate the Phase 1 input contracts."""

import re
from collections.abc import Iterator
from pathlib import Path
from typing import cast

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from .dependency_graph import Dependency
from .models import (
    NAMESPACE_NAME_LABEL,
    SUPPORTED_API_VERSIONS,
    DeploymentStep,
    Direction,
    IngressPort,
    IngressRule,
    InputError,
    LabelExpression,
    Labels,
    NetworkPolicy,
    PolicyPeer,
    Pod,
    Resource,
    ResourceId,
    SecurityRule,
    Selector,
)

_DNS_LABEL = r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?"
_DNS_SUBDOMAIN = rf"{_DNS_LABEL}(?:\.{_DNS_LABEL})*"
_LABEL_COMPONENT = r"[A-Za-z0-9](?:[-A-Za-z0-9_.]*[A-Za-z0-9])?"
_STRING_TAG = "tag:yaml.org,2002:str"
_MERGE_TAG = "tag:yaml.org,2002:merge"
_NULL_TAG = "tag:yaml.org,2002:null"
_DEFAULT_NAMESPACE = "default"


def _check_yaml_nodes(node: Node, seen: set[Node], path: Path) -> None:
    """Reject ambiguous YAML before SafeLoader constructs Python dictionaries."""
    location = f"{path}:{node.start_mark.line + 1}"
    if node in seen:
        raise InputError(f"{location}: YAML aliases are unsupported")
    seen.add(node)

    if isinstance(node, MappingNode):
        keys: set[str] = set()
        for key, value in node.value:
            _check_yaml_nodes(key, seen, path)
            key_location = f"{path}:{key.start_mark.line + 1}"
            if key.tag == _MERGE_TAG:
                raise InputError(f"{key_location}: YAML merge keys are unsupported")
            if not isinstance(key, ScalarNode) or key.tag != _STRING_TAG:
                raise InputError(f"{key_location}: mapping keys must be strings")
            if key.value in keys:
                raise InputError(f"{key_location}: duplicate mapping key {key.value!r}")
            keys.add(key.value)
            _check_yaml_nodes(value, seen, path)
    elif isinstance(node, SequenceNode):
        for item in node.value:
            _check_yaml_nodes(item, seen, path)


def _load_yaml(path: Path) -> list[tuple[object, str]]:
    try:
        content = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as error:
        raise InputError(f"{path}: cannot read UTF-8 YAML ({error})") from error

    try:
        # Inspect only the representation graph, then use the safe constructor.
        blank_documents: set[int] = set()
        for index, node in enumerate(yaml.compose_all(content, Loader=yaml.SafeLoader), start=1):
            _check_yaml_nodes(node, set(), path)
            if node.tag == _NULL_TAG and node.start_mark.index == node.end_mark.index:
                blank_documents.add(index)
        try:
            documents = list(yaml.safe_load_all(content))
        except (AttributeError, LookupError) as error:
            # PyYAML scalar constructors can raise these for malformed explicit tags.
            raise InputError(f"{path}: invalid YAML (malformed tagged scalar)") from error
    except InputError:
        raise
    except yaml.MarkedYAMLError as error:
        line = f":{error.problem_mark.line + 1}" if error.problem_mark else ""
        raise InputError(f"{path}{line}: invalid YAML ({error.problem})") from error
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        raise InputError(f"{path}: invalid YAML ({type(error).__name__})") from error

    populated = [
        (document, f"{path}, document {index}")
        for index, document in enumerate(documents, start=1)
        if index not in blank_documents
    ]
    if not populated:
        raise InputError(f"{path}: YAML input is empty")
    return populated


def _mapping(value: object, context: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise InputError(f"{context}: expected a mapping")
    return cast(dict[str, object], value)


def _fields(
    value: object, context: str, *, required: set[str], optional: set[str] | None = None
) -> dict[str, object]:
    mapping = _mapping(value, context)
    extra = set(mapping) - required - (optional or set())
    if extra:
        extras = ", ".join(repr(field) for field in sorted(extra))
        raise InputError(f"{context}: unsupported field(s): {extras}")
    missing = required - mapping.keys()
    if missing:
        raise InputError(f"{context}: missing required field(s): {', '.join(sorted(missing))}")
    return mapping


def _single_mapping(path: Path, key: str) -> tuple[dict[str, object], str]:
    documents = _load_yaml(path)
    if len(documents) != 1:
        raise InputError(f"{path}: expected exactly one YAML document")
    document, context = documents[0]
    return _fields(document, context, required={key}), context


def _items(value: object, context: str) -> Iterator[tuple[object, str]]:
    if not isinstance(value, list):
        raise InputError(f"{context}: expected a list")
    for index, item in enumerate(value, start=1):
        yield item, f"{context}[{index}]"


def _string(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InputError(f"{context}: expected a nonblank string")
    return value


def _name(value: object, context: str, *, namespace: bool = False) -> str:
    name = _string(value, context)
    pattern = _DNS_LABEL if namespace else _DNS_SUBDOMAIN
    limit = 63 if namespace else 253
    if len(name) > limit or not re.fullmatch(pattern, name):
        syntax = "DNS label" if namespace else "DNS subdomain"
        raise InputError(f"{context}: expected a {syntax} of at most {limit} characters")
    return name


def _namespace(value: object, context: str) -> str:
    return _name(value, context, namespace=True)


def _labels(value: object, context: str) -> Labels:
    labels = _mapping(value, context)
    result: list[tuple[str, str]] = []
    for key, label_value in labels.items():
        prefix, slash, name = key.rpartition("/")
        if (
            (slash and (len(prefix) > 253 or not re.fullmatch(_DNS_SUBDOMAIN, prefix)))
            or len(name) > 63
            or not re.fullmatch(_LABEL_COMPONENT, name)
        ):
            raise InputError(f"{context}: invalid Kubernetes label key {key!r}")
        if not isinstance(label_value, str):
            raise InputError(f"{context}.{key}: expected a string label value. Quote it in YAML.")
        if label_value and (
            len(label_value) > 63 or not re.fullmatch(_LABEL_COMPONENT, label_value)
        ):
            raise InputError(f"{context}.{key}: invalid Kubernetes label value")
        result.append((key, label_value))
    return tuple(sorted(result))


def _expression(value: object, context: str) -> LabelExpression:
    fields = _fields(value, context, required={"key", "operator"}, optional={"values"})
    key = _string(fields["key"], f"{context}.key")
    operator = fields["operator"]
    if operator not in ("In", "NotIn", "Exists", "DoesNotExist"):
        raise InputError(f"{context}.operator: expected In, NotIn, Exists, or DoesNotExist")
    _labels({key: ""}, context)
    values = tuple(
        _labels({key: item}, where)[0][1]
        for item, where in _items(fields.get("values", []), f"{context}.values")
    )
    if bool(values) != (operator in ("In", "NotIn")):
        raise InputError(f"{context}.values: {operator} requires "
                         f"{'one or more' if operator in ('In', 'NotIn') else 'zero'} values")
    return LabelExpression(key, operator, tuple(sorted(set(values))))


def _selector(value: object, context: str, *, advanced: bool = False) -> Selector:
    optional = {"matchLabels", "matchExpressions"} if advanced else {"matchLabels"}
    fields = _fields(value, context, required=set(), optional=optional)
    return Selector(
        _labels(fields.get("matchLabels", {}), f"{context}.matchLabels"),
        tuple(
            _expression(item, where)
            for item, where in _items(fields.get("matchExpressions", []), f"{context}.matchExpressions")
        ),
    )


def _protocol(value: object, context: str) -> str:
    if value != "TCP":
        raise InputError(f"{context}: unsupported protocol. Phase 1 supports TCP.")
    return "TCP"


def _port(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise InputError(
            f"{context}: use a numeric port from 1 to 65535. Phase 1 rejects named ports."
        )
    return value


def _peer(value: object, context: str, *, advanced: bool) -> Selector | PolicyPeer:
    if not advanced:
        fields = _fields(value, context, required={"podSelector"})
        return _selector(fields["podSelector"], f"{context}.podSelector")
    fields = _fields(value, context, required=set(), optional={"podSelector", "namespaceSelector"})
    if not fields:
        raise InputError(f"{context}: expected podSelector or namespaceSelector")
    pod = (
        _selector(fields["podSelector"], f"{context}.podSelector", advanced=True)
        if "podSelector" in fields else None
    )
    if "namespaceSelector" in fields:
        namespace = _selector(fields["namespaceSelector"], f"{context}.namespaceSelector", advanced=True)
        return PolicyPeer(pod, namespace)
    assert pod is not None
    return pod


def _ingress_port(value: object, context: str) -> IngressPort:
    fields = _fields(value, context, required=set(), optional={"protocol", "port"})
    return IngressPort(
        protocol=_protocol(fields.get("protocol", "TCP"), f"{context}.protocol"),
        port=_port(fields["port"], f"{context}.port") if "port" in fields else None,
    )


def _policy_rule(value: object, context: str, peer_field: str, *, advanced: bool) -> IngressRule:
    fields = _fields(value, context, required=set(), optional={peer_field, "ports"})
    peers = _items(fields.get(peer_field, []), f"{context}.{peer_field}")
    ports = _items(fields.get("ports", []), f"{context}.ports")
    return IngressRule(
        peers=tuple(_peer(item, where, advanced=advanced) for item, where in peers),
        ports=tuple(_ingress_port(item, where) for item, where in ports),
    )


def _api_version(kind: str, context: str) -> str:
    if kind not in SUPPORTED_API_VERSIONS:
        raise InputError(f"{context}: unsupported kind {kind!r}")
    return SUPPORTED_API_VERSIONS[kind]


def _policy_types(value: object, context: str, *, has_egress: bool) -> tuple[Direction, ...]:
    directions: list[Direction] = []
    for item, where in _items(value, context):
        if item not in ("Ingress", "Egress"):
            raise InputError(f"{where}: expected Ingress or Egress")
        if item in directions:
            raise InputError(f"{where}: duplicate policy direction {item}")
        directions.append(item)
    if directions:
        return tuple(direction for direction in ("Ingress", "Egress") if direction in directions)
    return ("Ingress", "Egress") if has_egress else ("Ingress",)


def _resource(value: object, context: str, *, advanced: bool) -> Resource:
    fields = _fields(
        value, context, required={"apiVersion", "kind", "metadata"}, optional={"spec", "status"}
    )
    kind = _string(fields.get("kind"), f"{context}.kind")
    version = _api_version(kind, f"{context}.kind")
    if fields.get("apiVersion") != version:
        raise InputError(f"{context}.apiVersion: {kind} requires {version!r}")

    metadata_context = f"{context}.metadata"
    metadata = _mapping(fields.get("metadata"), metadata_context)
    identity = ResourceId(
        version,
        kind,
        _namespace(metadata.get("namespace", _DEFAULT_NAMESPACE), f"{metadata_context}.namespace"),
        _name(metadata.get("name"), f"{metadata_context}.name"),
    )
    resource_context = f"{context}, {kind} {identity.namespace}/{identity.name}"
    labels = _labels(metadata.get("labels", {}), f"{resource_context}.metadata.labels")
    spec_context = f"{resource_context}.spec"
    if kind == "Pod":
        spec = _mapping(fields.get("spec", {}), spec_context)
        if "hostNetwork" in spec and spec["hostNetwork"] is not False:
            raise InputError(f"{spec_context}.hostNetwork: only the default value false is supported")
        return Pod(identity, labels)

    spec = _fields(
        fields.get("spec"), spec_context, required=set(),
        optional={"policyTypes", "podSelector", "ingress", "egress"} if advanced
        else {"policyTypes", "podSelector", "ingress"},
    )
    if not advanced and spec.get("policyTypes", []) not in ([], ["Ingress"]):
        raise InputError(
            f"{spec_context}.policyTypes: egress is unsupported in legacy mode. "
            "Use --advanced-network-policy for the extended model."
        )
    ingress = tuple(
        _policy_rule(item, where, "from", advanced=advanced)
        for item, where in _items(spec.get("ingress", []), f"{spec_context}.ingress")
    )
    egress = tuple(
        _policy_rule(item, where, "to", advanced=advanced)
        for item, where in _items(spec.get("egress", []), f"{spec_context}.egress")
    )
    return NetworkPolicy(
        identity,
        _selector(spec.get("podSelector", {}), f"{spec_context}.podSelector", advanced=advanced),
        ingress,
        egress,
        _policy_types(spec.get("policyTypes", []), f"{spec_context}.policyTypes", has_egress=bool(egress)),
    )


def parse_manifests(path: Path, *, advanced: bool = False) -> dict[ResourceId, Resource]:
    """Read a complete snapshot from a multi-document Kubernetes YAML file."""
    documents = _load_yaml(path)
    if len(documents) == 1 and documents[0][0] == []:
        return {}

    resources: dict[ResourceId, Resource] = {}
    for document, context in documents:
        resource = _resource(document, context, advanced=advanced)
        if resource.identity in resources:
            raise InputError(f"{context}: duplicate resource {resource.identity}")
        resources[resource.identity] = resource
    return resources


def parse_namespaces(path: Path) -> dict[str, Labels]:
    """Read the static inventory of Namespace names and labels."""
    inventory: dict[str, Labels] = {}
    for document, context in _load_yaml(path):
        fields = _fields(
            document, context, required={"apiVersion", "kind", "metadata"}, optional={"spec", "status"}
        )
        if fields["apiVersion"] != "v1" or fields["kind"] != "Namespace":
            raise InputError(f"{context}: expected a v1 Namespace")
        metadata = _mapping(fields["metadata"], f"{context}.metadata")
        if "namespace" in metadata:
            raise InputError(f"{context}.metadata.namespace: Namespace is cluster-scoped")
        name = _namespace(metadata.get("name"), f"{context}.metadata.name")
        if name in inventory:
            raise InputError(f"{context}: duplicate Namespace {name!r}")
        labels = dict(_labels(metadata.get("labels", {}), f"{context}.metadata.labels"))
        if labels.get(NAMESPACE_NAME_LABEL, name) != name:
            raise InputError(f"{context}: {NAMESPACE_NAME_LABEL} must match metadata.name")
        labels[NAMESPACE_NAME_LABEL] = name
        inventory[name] = tuple(sorted(labels.items()))
    return inventory


def parse_steps(path: Path) -> tuple[DeploymentStep, ...]:
    """Read deployment operations in the supplied order."""
    root, context = _single_mapping(path, "steps")
    steps: list[DeploymentStep] = []
    for item, where in _items(root["steps"], f"{context}.steps"):
        fields = _fields(
            item, where,
            required={"name", "action", "kind", "resource_name"},
            optional={"namespace", "source"},
        )
        action = fields["action"]
        if action != "apply" and action != "delete":
            raise InputError(f"{where}.action: expected apply or delete")
        if action == "apply" and fields.get("source") != "after":
            raise InputError(f"{where}.source: apply requires source: after")
        if action == "delete" and "source" in fields:
            raise InputError(f"{where}.source: delete does not accept source")

        kind = _string(fields["kind"], f"{where}.kind")
        identity = ResourceId(
            _api_version(kind, f"{where}.kind"),
            kind,
            _namespace(fields.get("namespace", _DEFAULT_NAMESPACE), f"{where}.namespace"),
            _name(fields["resource_name"], f"{where}.resource_name"),
        )
        name = _string(fields["name"], f"{where}.name")
        if not name.isprintable():
            raise InputError(f"{where}.name: expected printable text on one line")
        steps.append(DeploymentStep(name, action, identity))
    return tuple(steps)


def parse_rules(path: Path) -> tuple[SecurityRule, ...]:
    """Read unique, explicitly scoped network assertions."""
    root, context = _single_mapping(path, "rules")
    rules: dict[str, SecurityRule] = {}
    for item, where in _items(root["rules"], f"{context}.rules"):
        fields = _fields(
            item, where,
            required={
                "id", "description", "target_selector", "protocol", "port", "assertion",
            },
            optional={
                "namespace", "source_namespace_selector", "target_namespace_selector",
                "allowed_source_selector", "required_source_selector", "missing_endpoints",
            },
        )
        rule_id = _string(fields["id"], f"{where}.id")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", rule_id):
            raise InputError(f"{where}.id: invalid rule ID")
        if rule_id in rules:
            raise InputError(f"{where}.id: duplicate rule ID {rule_id!r}")
        assertion = fields["assertion"]
        if assertion not in ("only_allowed_sources", "only_allowed_connections", "required_connections_allowed"):
            raise InputError(f"{where}.assertion: expected only_allowed_sources, "
                             "only_allowed_connections, or required_connections_allowed")
        required = assertion == "required_connections_allowed"
        source_key = "required_source_selector" if required else "allowed_source_selector"
        other_key = "allowed_source_selector" if required else "required_source_selector"
        if source_key not in fields or other_key in fields:
            raise InputError(f"{where}: {assertion} requires {source_key} and disallows {other_key}")
        endpoint_mode = fields.get("missing_endpoints", "violation")
        if endpoint_mode not in ("violation", "coverage_gap") or ("missing_endpoints" in fields and not required):
            raise InputError(f"{where}.missing_endpoints: use violation or coverage_gap only with required_connections_allowed")
        namespace_scope = {"source_namespace_selector", "target_namespace_selector"}
        if "namespace" in fields and namespace_scope & fields.keys():
            raise InputError(f"{where}: use namespace or both namespace selectors")
        if "namespace" not in fields and not namespace_scope <= fields.keys():
            raise InputError(f"{where}: namespace or both namespace selectors are required")

        def selector(field: str) -> Selector | None:
            return _selector(fields[field], f"{where}.{field}", advanced=True) if field in fields else None

        rules[rule_id] = SecurityRule(
            rule_id=rule_id,
            description=_string(fields["description"], f"{where}.description"),
            namespace=_namespace(fields["namespace"], f"{where}.namespace") if "namespace" in fields else None,
            target_selector=_selector(fields["target_selector"], f"{where}.target_selector", advanced=True),
            allowed_source_selector=selector("allowed_source_selector"),
            protocol=_protocol(fields["protocol"], f"{where}.protocol"),
            port=_port(fields["port"], f"{where}.port"),
            assertion=assertion,
            required_source_selector=selector("required_source_selector"),
            source_namespace_selector=selector("source_namespace_selector"),
            target_namespace_selector=selector("target_namespace_selector"),
            missing_endpoints=endpoint_mode,
        )
    if not rules:
        raise InputError(f"{context}.rules: expected at least one security rule")
    return tuple(rules.values())


def parse_dependencies(path: Path) -> tuple[Dependency, ...]:
    """Read explicit precedence edges using original one-based step indexes."""
    root, context = _single_mapping(path, "dependencies")
    dependencies: list[Dependency] = []
    for item, where in _items(root["dependencies"], f"{context}.dependencies"):
        fields = _fields(
            item, where, required={"before_step", "after_step"}, optional={"reason"}
        )
        before, after = fields["before_step"], fields["after_step"]
        if type(before) is not int or before < 1:
            raise InputError(f"{where}.before_step: expected a positive integer step index")
        if type(after) is not int or after < 1:
            raise InputError(f"{where}.after_step: expected a positive integer step index")
        reason = _string(fields["reason"], f"{where}.reason") if "reason" in fields else None
        if reason is not None and not reason.isprintable():
            raise InputError(f"{where}.reason: expected printable text on one line")
        dependencies.append(Dependency(before, after, reason))
    return tuple(dependencies)
