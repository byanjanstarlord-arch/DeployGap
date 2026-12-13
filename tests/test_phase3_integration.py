"""Exercise Phase 3 inputs through replay, search, and witness export."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from deploygap.models import InputError
from deploygap.parser import parse_rules

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "phase3"


def _run(
    command: str, *options: str, steps: Path = EXAMPLE / "deployment_steps.yaml",
    rules: Path = EXAMPLE / "security_rules.yaml", namespaces: Path | None = EXAMPLE / "namespaces.yaml",
) -> subprocess.CompletedProcess[str]:
    args = [
        sys.executable, "-m", "deploygap.cli", command,
        "--before", str(EXAMPLE / "before.yaml"), "--after", str(EXAMPLE / "after.yaml"),
        "--rules", str(rules), "--steps", str(steps),
    ]
    if namespaces is not None:
        args.extend(("--namespaces", str(namespaces)))
    return subprocess.run([*args, *options], capture_output=True, encoding="utf-8", check=False)


def test_required_connectivity_regression_text_and_json() -> None:
    output = _run("analyze", "--format", "json")
    assert output.returncode == 1, output.stderr
    report = json.loads(output.stdout)
    assert report["schema_version"] == report["network_policy_schema_version"] == 1
    assert [state["status"] for state in report["snapshots"]] == ["PASS", "VIOLATION", "PASS"]
    assert report["snapshots"][1]["modeled_namespaces"] == ["payments", "web"]
    protected, required = report["snapshots"][1]["rules"]
    assert protected["status"] == "PASS"
    assert required["status"] == "VIOLATION"
    (finding,) = report["findings"]
    assert finding["reason"] == "REQUIRED_CONNECTION_BLOCKED_BY_INGRESS"
    assert finding["finding_id"] in required["finding_ids"]
    assert finding["first_seen_at_step"] == finding["snapshot_index"] == 1
    flow = finding["decision"]
    assert flow == required["network_policy"]["pairs"][0]
    assert flow["egress"]["permitted"] and not flow["ingress"]["permitted"] and not flow["permitted"]
    assert flow["egress"]["matching_rules"][0]["rule_index"] == 1
    assert flow["ingress"]["applicable_policies"][0]["name"] == "isolate-payment"
    text = _run("analyze")
    assert text.returncode == 1
    assert "Required connectivity finding" in text.stdout
    assert "Source egress: ALLOWED" in text.stdout and "Destination ingress: DENIED" in text.stdout


def test_exploration_finds_fully_covered_order_and_replays_unsafe_witness(tmp_path: Path) -> None:
    witness = tmp_path / "ordered steps.yaml"
    output = _run("explore", "--format", "json", "--export-witness", str(witness))
    assert output.returncode == 1, output.stderr
    report = json.loads(output.stdout)
    assert report["complete"] and report["network_policy_schema_version"] == 1
    assert report["statistics"]["unsafe_orderings"] == 1
    assert report["statistics"]["fully_covered_violation_free_orderings"] == 1
    assert report["safe_witness"]["operation_refs"] == [2, 1]
    assert report["safe_witness"]["coverage_complete"]
    (unsafe,) = report["unsafe_witnesses"]
    assert unsafe["operation_refs"] == [1, 2]
    assert unsafe["first_violating_position"] == 1 and unsafe["final_state_matches"]
    required = unsafe["trace"][1]["findings"]
    replay = _run("analyze", "--format", "json", steps=witness)
    assert replay.returncode == 1
    assert json.loads(replay.stdout)["findings"] == required
    assert output.stdout == _run("explore", "--format", "json").stdout


def test_constrained_and_incomplete_exploration_remain_distinct() -> None:
    constrained = _run("explore", "--format", "json", "--dependencies", str(EXAMPLE / "unsafe_first.yaml"))
    limited = _run("explore", "--format", "json", "--max-states", "2")
    assert constrained.returncode == 1 and limited.returncode == 4
    report = json.loads(constrained.stdout)
    assert report["status"] == "UNSAFE_ORDER_FOUND" and report["complete"]
    assert report["safe_witness"] is None and report["statistics"]["valid_complete_orderings"] == 1
    partial = json.loads(limited.stdout)
    assert partial["status"] == "INCONCLUSIVE" and not partial["complete"]
    assert not partial["unsafe_witnesses"]


def test_namespace_inventory_error_and_output_protection() -> None:
    missing = _run("analyze", namespaces=None)
    assert missing.returncode == 2 and "needs explicit label metadata" in missing.stderr
    assert missing.stdout == ""
    for command, flag in (("analyze", "--output"), ("explore", "--export-witness")):
        collision = _run(command, flag, str(EXAMPLE / "namespaces.yaml"))
        assert collision.returncode == 2 and "different from every input" in collision.stderr


def test_explicit_opt_in_with_only_legacy_assertions(tmp_path: Path) -> None:
    examples = EXAMPLE.parent
    manifest = (examples / "before.yaml").read_text(encoding="utf-8").replace(
        "policyTypes: [Ingress]", "policyTypes: [Ingress, Egress]",
    )
    path = tmp_path / "manifests.yaml"
    path.write_text(manifest, encoding="utf-8")
    steps = tmp_path / "steps.yaml"
    steps.write_text("steps: []\n", encoding="utf-8")
    args = [
        sys.executable, "-m", "deploygap.cli", "analyze",
        "--before", str(path), "--after", str(path), "--steps", str(steps),
        "--rules", str(examples / "security_rules.yaml"), "--format", "json",
    ]
    legacy = subprocess.run(args, capture_output=True, encoding="utf-8", check=False)
    extended = subprocess.run(
        [*args, "--advanced-network-policy"], capture_output=True, encoding="utf-8", check=False,
    )
    assert legacy.returncode == 2 and "egress is unsupported" in legacy.stderr
    assert extended.returncode == 0, extended.stderr
    assert json.loads(extended.stdout)["network_policy_schema_version"] == 1


@pytest.mark.parametrize(("changes", "error"), [
    ({"allowed_source_selector": {}}, "requires required_source_selector"),
    ({"namespace": "default"}, "use namespace or both"),
    ({"missing_endpoints": "ignore"}, "coverage_gap"),
    ({"target_namespace_selector": None}, "expected a mapping"),
    ({"assertion": "unknown"}, "expected only_allowed_sources"),
])
def test_invalid_rule_field_combinations(tmp_path: Path, changes: dict, error: str) -> None:
    rules = yaml.safe_load((EXAMPLE / "security_rules.yaml").read_text(encoding="utf-8"))
    rules["rules"][1].update(changes)
    path = tmp_path / "invalid rules.yaml"
    path.write_text(yaml.safe_dump(rules), encoding="utf-8")
    with pytest.raises(InputError, match=error):
        parse_rules(path)


@pytest.mark.parametrize("command", ["analyze", "explore"])
def test_optional_endpoint_gap_preserves_strict_exit_code(tmp_path: Path, command: str) -> None:
    rules = yaml.safe_load((EXAMPLE / "security_rules.yaml").read_text(encoding="utf-8"))
    required = rules["rules"][1]
    required["required_source_selector"]["matchLabels"]["role"] = "absent"
    required["missing_endpoints"] = "coverage_gap"
    path = tmp_path / "coverage rules.yaml"
    path.write_text(yaml.safe_dump(rules), encoding="utf-8")
    result = _run(command, "--format", "json", "--fail-on-no-candidates", rules=path)
    assert result.returncode == 3, result.stderr
    assert "MISSING_REQUIRED_ENDPOINT" in result.stdout
    if command == "explore":
        report = json.loads(result.stdout)
        assert report["safe_witness"] is None and report["coverage_limited_witness"] is not None
