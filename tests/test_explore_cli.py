"""Verify the installed command's public exploration contracts."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _run(
    *extra: str,
    command: str = "explore",
    before: Path = EXAMPLES / "before.yaml",
    after: Path = EXAMPLES / "after.yaml",
    steps: Path = EXAMPLES / "deployment_steps.yaml",
) -> subprocess.CompletedProcess[str]:
    return subprocess.run([
        sys.executable, "-m", "deploygap.cli", command,
        "--before", str(before),
        "--after", str(after),
        "--steps", str(steps),
        "--rules", str(EXAMPLES / "security_rules.yaml"),
        *extra,
    ], capture_output=True, encoding="utf-8", check=False)


def test_text_and_json_reports_agree(tmp_path: Path) -> None:
    output = tmp_path / "exploration report.json"
    result = _run("--format", "json", "--output", str(output))
    report = json.loads(output.read_text(encoding="utf-8"))
    assert result.returncode == report["exit_code"] == 1
    assert result.stdout == result.stderr == ""
    assert report["report_type"] == "deployment_order_exploration"
    assert report["exploration_schema_version"] == 1
    assert report["status"] == "UNSAFE_ORDER_FOUND"
    assert report["termination_reason"] == "EXHAUSTED" and report["complete"]
    assert report["dependencies_total"] == 0 and report["operations_total"] == 3
    assert report["statistics"] == {
        "states_visited": 16, "completed_candidates": 6, "invalid_branches": 0,
        "invalid_final_orderings": 0, "valid_complete_orderings": 6,
        "unsafe_orderings": 3, "violation_free_orderings": 3,
        "fully_covered_violation_free_orderings": 1, "orderings_with_coverage_gaps": 3,
    }
    first = report["unsafe_witnesses"][0]
    assert first["final_state_matches"] and first["first_violating_position"] == 1
    assert first["order"][0]["original_step"] == first["order"][0]["position"] == 1
    finding = first["trace"][1]["findings"][0]
    assert finding["reason"] == "no_ingress_isolation"
    assert finding["target"]["name"] == "payment-v2"
    state_names = {resource["identity"]["name"] for resource in first["first_violation_resources"]}
    assert {"payment-v2", "payment-v1", "payment-ingress"} <= state_names
    assert report["safe_witness"]["operation_refs"] == [2, 1, 3]
    assert report["coverage_warnings"][0]["reason"] == "NO_MATCHING_TARGETS"
    assert any("policy enforcement timing" in limitation for limitation in report["limitations"])
    assert output.read_text(encoding="utf-8") == _run("--format", "json").stdout
    text = _run()
    assert text.returncode == 1
    assert "Valid complete orderings: 6" in text.stdout
    assert "First violation: after operation 1" in text.stdout
    assert "Result: UNSAFE_ORDER_FOUND" in text.stdout


@pytest.mark.parametrize(("fixture", "flags", "exit_code", "valid", "unsafe", "gaps"), [
    ("unconstrained.yaml", (), 1, 6, 3, 3),
    ("dependencies.yaml", (), 1, 3, 1, 1),
    ("policy_first.yaml", (), 0, 3, 0, 2),
    ("policy_first.yaml", ("--fail-on-no-candidates",), 3, 3, 0, 2),
    ("policy_first_covered.yaml", ("--fail-on-no-candidates",), 0, 1, 0, 0),
    ("unsafe_first.yaml", ("--fail-on-no-candidates",), 1, 3, 3, 1),
])
def test_dependency_examples_and_strict_coverage(
    fixture: str, flags: tuple[str, ...], exit_code: int, valid: int, unsafe: int, gaps: int,
) -> None:
    result = _run("--dependencies", str(EXAMPLES / "phase2" / fixture), "--format", "json", *flags)
    assert result.returncode == exit_code, result.stderr
    report = json.loads(result.stdout)
    assert report["complete"]
    assert report["exit_code"] == exit_code
    assert report["statistics"]["valid_complete_orderings"] == valid
    assert report["statistics"]["unsafe_orderings"] == unsafe
    assert report["statistics"]["orderings_with_coverage_gaps"] == gaps


@pytest.mark.parametrize(("limit", "value", "code", "status", "reason"), [
    ("--max-states", "2", 4, "INCONCLUSIVE", "MAX_STATES"),
    ("--max-orderings", "1", 1, "UNSAFE_ORDER_FOUND", "MAX_ORDERINGS"),
])
def test_limited_search_status_and_exit(
    limit: str, value: str, code: int, status: str, reason: str,
) -> None:
    result = _run(limit, value, "--format", "json", "--fail-on-no-candidates")
    assert result.returncode == code
    report = json.loads(result.stdout)
    assert not report["complete"]
    assert report["status"] == status
    assert report["termination_reason"] == reason
    text = _run(limit, value)
    assert text.returncode == code
    assert "Exploration complete: NO" in text.stdout
    assert "Counts cover the explored subset." in text.stdout


@pytest.mark.parametrize(("witness_id", "expected_code", "first_operation"), [
    ("UNSAFE-001", 1, "Create payment-v2"),
    ("SAFE-001", 0, "Update payment policy"),
])
def test_cli_witness_export_and_phase_one_round_trip(
    tmp_path: Path, witness_id: str, expected_code: int, first_operation: str,
) -> None:
    path = tmp_path / "ordered plan.yaml"
    exploration = _run("--export-witness", str(path), "--witness-id", witness_id, "--format", "json")
    assert exploration.returncode == 1
    plan = _run("--format", "json", command="analyze", steps=path)
    assert plan.returncode == expected_code
    evidence = json.loads(plan.stdout)
    assert evidence["schema_version"] == 1
    assert "exploration_schema_version" not in evidence
    assert evidence["final_state"]["status"] == "PASS"
    assert evidence["snapshots"][1]["operation"]["name"] == first_operation
    if expected_code == 1:
        exploration_json = json.loads(exploration.stdout)
        assert evidence["findings"] == exploration_json["unsafe_witnesses"][0]["trace"][1]["findings"]


def test_exhausted_search_with_no_valid_order_returns_report(tmp_path: Path) -> None:
    steps = tmp_path / "empty steps.yaml"
    steps.write_text("steps: []\n", encoding="utf-8")
    result = _run("--format", "json", steps=steps)
    assert result.returncode == 2
    assert json.loads(result.stdout)["status"] == "NO_VALID_ORDER"


def test_handles_dependency_errors_without_partial_report(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    output.write_text("previous", encoding="utf-8")
    result = _run("--dependencies", str(EXAMPLES / "phase2" / "cycle.yaml"), "--output", str(output))
    assert result.returncode == 2
    assert not result.stdout
    assert "dependency cycle" in result.stderr and "Traceback" not in result.stderr
    assert output.read_text(encoding="utf-8") == "previous"


def test_missing_and_unknown_dependency_references(tmp_path: Path) -> None:
    path = tmp_path / "dependencies.yaml"
    missing = _run("--dependencies", str(path))
    assert missing.returncode == 2 and "cannot read" in missing.stderr
    path.write_text("dependencies: [{before_step: 9, after_step: 1}]", encoding="utf-8")
    unknown = _run("--dependencies", str(path))
    assert unknown.returncode == 2 and "unknown dependency step 9" in unknown.stderr


def test_explore_reuses_manifest_validation(tmp_path: Path) -> None:
    before = tmp_path / "before.yaml"
    assert "cannot read" in _run(before=before).stderr
    manifest = (EXAMPLES / "before.yaml").read_text(encoding="utf-8")
    before.write_text(manifest.replace("[Ingress]", "[Ingress, Egress]"), encoding="utf-8")
    unsupported = _run(before=before)
    assert unsupported.returncode == 2 and not unsupported.stdout
    assert "egress is unsupported" in unsupported.stderr


@pytest.mark.parametrize("flag", ["--max-states", "--max-orderings", "--max-witnesses"])
@pytest.mark.parametrize("value", ["0", "-1"])
def test_limits_must_be_positive(flag: str, value: str) -> None:
    result = _run(flag, value)
    assert result.returncode == 2
    assert flag in result.stderr and "positive integer" in result.stderr


def test_outputs_cannot_replace_inputs_or_each_other(tmp_path: Path) -> None:
    dependency = EXAMPLES / "phase2" / "policy_first.yaml"
    for flag in ("--output", "--export-witness"):
        result = _run("--dependencies", str(dependency), flag, str(dependency))
        assert result.returncode == 2 and "different from every input" in result.stderr
    path = tmp_path / "both.txt"
    same = _run("--output", str(path), "--export-witness", str(path))
    assert same.returncode == 2 and "must use different files" in same.stderr
    assert not path.exists()


def test_unknown_witness_does_not_write_output(tmp_path: Path) -> None:
    exported = tmp_path / "plan.yaml"
    result = _run("--export-witness", str(exported), "--witness-id", "NOT-RETAINED")
    assert result.returncode == 2
    assert "unknown witness ID" in result.stderr
    assert not exported.exists()
