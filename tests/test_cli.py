"""Run the complete pipeline through the command-line interface."""

import json
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
DEFAULT_DENY = """---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress: []
"""


@pytest.fixture
def target_gap_plan(tmp_path: Path) -> tuple[Path, Path]:
    manifests = EXAMPLES / "before.yaml"
    steps = tmp_path / "target_gap.yaml"
    steps.write_text(
        """steps:
  - name: Remove payment
    action: delete
    kind: Pod
    resource_name: payment-v1
  - name: Restore payment
    action: apply
    source: after
    kind: Pod
    resource_name: payment-v1
""",
        encoding="utf-8",
    )
    return manifests, steps


@pytest.fixture
def mixed_coverage_rules(tmp_path: Path) -> Path:
    original = yaml.safe_load((EXAMPLES / "security_rules.yaml").read_text(encoding="utf-8"))
    (rule,) = original["rules"]
    absent = {
        **deepcopy(rule), "id": "ABSENT_TARGET",
        "target_selector": {"matchLabels": {"app": "other"}},
    }
    path = tmp_path / "mixed_rules.yaml"
    path.write_text(yaml.safe_dump({"rules": [rule, absent]}), encoding="utf-8")
    return path


def _run(
    *extra: str,
    before: Path = EXAMPLES / "before.yaml",
    after: Path = EXAMPLES / "after.yaml",
    steps: Path = EXAMPLES / "deployment_steps.yaml",
    rules: Path = EXAMPLES / "security_rules.yaml",
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable, "-m", "deploygap.cli", "analyze",
            "--before", str(before), "--after", str(after),
            "--steps", str(steps), "--rules", str(rules),
            *extra,
        ],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )


def test_help() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "deploygap.cli", "--help"],
        capture_output=True,
        text=True,
        check=True,
    )

    assert "usage: deploygap" in result.stdout
    assert "analyze" in result.stdout


def test_secure_transition_when_policy_is_updated_first(tmp_path: Path) -> None:
    original = yaml.safe_load((EXAMPLES / "deployment_steps.yaml").read_text(encoding="utf-8"))
    create, update, delete = original["steps"]
    path = tmp_path / "secure_steps.yaml"
    path.write_text(yaml.safe_dump({"steps": [update, create, delete]}), encoding="utf-8")

    result = _run(steps=path)

    assert result.returncode == 0
    assert result.stderr == ""
    assert "[PASS] Step 1: Update payment policy" in result.stdout
    assert "Security findings: 0" in result.stdout


def test_temporary_violation_text() -> None:
    result = _run()

    assert result.returncode == 1
    assert result.stderr == ""
    assert "Initial state: PASS" in result.stdout
    assert "Final state:   PASS" in result.stdout
    assert "[VIOLATION] Step 1: Create payment-v2" in result.stdout
    assert "[PASS] Step 2: Update payment policy" in result.stdout
    assert "[PASS] Step 3: Remove payment-v1" in result.stdout
    assert "Security findings: 1" in result.stdout
    assert "Destination: default/payment-v2 (TCP/8080)" in result.stdout
    assert "Simulated source: default/untrusted-client" in result.stdout


def test_json_report_contains_stable_operation_references(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    result = _run("--format", "json", "--output", str(output))
    data = json.loads(output.read_text(encoding="utf-8"))

    assert result.returncode == 1
    assert result.stdout == result.stderr == ""
    assert data["schema_version"] == 1
    assert data["analysis_mode"] == "deterministic_simulation"
    assert data["initial_state"] == {"snapshot_index": 0, "status": "PASS"}
    assert data["final_state"] == {"snapshot_index": 3, "status": "PASS"}
    assert data["operation_count"] == 3
    assert data["finding_count"] == 1
    (finding,) = data["findings"]
    state = data["snapshots"][finding["snapshot_index"]]
    assert state["operation"]["name"] == "Create payment-v2"
    assert state["operation"]["resource"]["name"] == finding["target"]["name"] == "payment-v2"
    assert state["rules"][0]["finding_ids"] == [finding["finding_id"]]
    assert finding["first_seen_at_step"] == 1
    assert finding["reason"] == "no_ingress_isolation"
    assert [evidence["source"]["name"] for evidence in finding["unapproved_sources"]] == [
        "payment-v1",
        "untrusted-client",
    ]
    assert json.loads(_run("--format", "json").stdout) == data


def test_default_deny_mitigates_violation_and_reports_blocked_frontend(tmp_path: Path) -> None:
    before = tmp_path / "before.yaml"
    after = tmp_path / "after.yaml"
    for path in (before, after):
        path.write_text(
            (EXAMPLES / path.name).read_text(encoding="utf-8") + DEFAULT_DENY,
            encoding="utf-8",
        )

    result = _run("--format", "json", before=before, after=after)
    data = json.loads(result.stdout)

    assert result.returncode == 0
    assert data["finding_count"] == 0
    assert [state["status"] for state in data["snapshots"]] == ["PASS"] * 4
    (pair,) = data["snapshots"][1]["rules"][0]["blocked_approved_pairs"]
    assert pair["source"]["name"] == "frontend"
    assert pair["target"]["name"] == "payment-v2"
    assert data["snapshots"][2]["rules"][0]["blocked_approved_pairs"] == []
    text = _run(before=before, after=after)
    assert text.returncode == 0
    assert "Blocked Approved Ingress" in text.stdout
    assert "Approved source frontend is denied ingress to default/payment-v2" in text.stdout


def test_missing_file_has_helpful_exit_code(tmp_path: Path) -> None:
    result = _run(before=tmp_path / "missing.yaml")

    assert result.returncode == 2
    assert result.stdout == ""
    assert "missing.yaml" in result.stderr
    assert "cannot read" in result.stderr
    assert "Traceback" not in result.stderr


def test_bad_argument_has_exit_code_two() -> None:
    result = _run("--format", "xml")
    assert result.returncode == 2
    assert "invalid choice" in result.stderr


def test_unsupported_policy_returns_actionable_error(tmp_path: Path) -> None:
    before = tmp_path / "before.yaml"
    before.write_text(
        (EXAMPLES / "before.yaml").read_text(encoding="utf-8").replace(
            "  policyTypes: [Ingress]", "  policyTypes: [Ingress, Egress]"
        ),
        encoding="utf-8",
    )
    result = _run(before=before)
    assert result.returncode == 2
    assert "policyTypes" in result.stderr
    assert "egress is unsupported" in result.stderr.lower()
    assert "Traceback" not in result.stderr


def test_refuses_to_overwrite_an_input(tmp_path: Path) -> None:
    before = tmp_path / "before.yaml"
    original = (EXAMPLES / "before.yaml").read_bytes()
    before.write_bytes(original)
    result = _run("--output", str(before), before=before)
    assert result.returncode == 2
    assert "report output must be different" in result.stderr
    assert before.read_bytes() == original


def test_output_failure_is_an_analysis_error(tmp_path: Path) -> None:
    result = _run("--output", str(tmp_path / "missing-parent" / "report.json"))
    assert result.returncode == 2
    assert "missing-parent" in result.stderr
    assert "Traceback" not in result.stderr


def test_empty_plan_with_initial_violation_reports_one_snapshot(tmp_path: Path) -> None:
    manifests = tmp_path / "manifests.yaml"
    content = (EXAMPLES / "after.yaml").read_text(encoding="utf-8")
    manifests.write_text(content.rsplit("\n---\n", maxsplit=1)[0] + "\n", encoding="utf-8")
    steps = tmp_path / "steps.yaml"
    steps.write_text("steps: []\n", encoding="utf-8")
    result = _run("--format", "json", before=manifests, after=manifests, steps=steps)
    data = json.loads(result.stdout)

    assert result.returncode == 1
    assert data["operation_count"] == 0
    assert data["finding_count"] == 1
    assert data["initial_state"] == data["final_state"] == {
        "snapshot_index": 0, "status": "VIOLATION"
    }
    assert data["snapshots"][0]["operation"] is None


def test_temporarily_absent_target_has_coverage_warning_in_both_formats(
    target_gap_plan: tuple[Path, Path],
) -> None:
    manifests, steps = target_gap_plan
    text = _run(before=manifests, after=manifests, steps=steps)
    output = _run("--format", "json", before=manifests, after=manifests, steps=steps)
    data = json.loads(output.stdout)

    assert text.returncode == output.returncode == 0
    assert "Security Coverage Summary" in text.stdout
    assert "[NO_CANDIDATES] Step 1: Remove payment" in text.stdout
    assert "Warning [NO_MATCHING_TARGETS] Step 1: Remove payment" in text.stdout
    assert "NO VIOLATIONS FOUND (LIMITED COVERAGE)" in text.stdout
    assert data["finding_count"] == 0
    assert [snapshot["status"] for snapshot in data["snapshots"]] == [
        "PASS", "NO_CANDIDATES", "PASS"
    ]
    (rule,) = data["snapshots"][1]["rules"]
    assert rule["coverage_reason"] == "NO_MATCHING_TARGETS"
    assert rule["evaluated_pairs"] == rule["target_count"] == 0
    assert data["coverage_summary"] == {
        "rule_assessments": 3,
        "rule_assessments_with_violations": 0,
        "rules_with_no_candidates": 1,
        "snapshots_with_no_candidates": 1,
        "evaluated_pairs": 4,
        "warnings": [
            {
                "rule_id": "PAYMENT_INGRESS_001",
                "snapshot_index": 1,
                "reason": "NO_MATCHING_TARGETS",
            },
        ],
    }


def test_new_coverage_fields_preserve_schema_v1_and_mixed_results(
    mixed_coverage_rules: Path,
) -> None:
    output = _run("--format", "json", rules=mixed_coverage_rules)
    text = _run(rules=mixed_coverage_rules)
    data = json.loads(output.stdout)
    baseline_rules = json.loads(_run("--format", "json").stdout)

    assert output.returncode == text.returncode == 1
    assert output.stdout == _run("--format", "json", rules=mixed_coverage_rules).stdout
    assert data["schema_version"] == 1
    assert set(data) >= {
        "schema_version", "analysis_mode", "initial_state", "final_state",
        "operation_count", "finding_count", "snapshots", "findings", "limitations",
    }
    assert data["findings"] == baseline_rules["findings"]
    assert "[VIOLATION] Step 1: Create payment-v2" in text.stdout
    assert "Warning [NO_MATCHING_TARGETS] Step 1: Create payment-v2 | ABSENT_TARGET" in text.stdout
    assert data["snapshots"][1]["status"] == "VIOLATION"
    coverage = data["coverage_summary"]
    assert coverage["rule_assessments"] == 8
    assert coverage["rule_assessments_with_violations"] == 1
    assert coverage["rules_with_no_candidates"] == 1
    assert coverage["snapshots_with_no_candidates"] == 4
    assert len(coverage["warnings"]) == 4
    for snapshot, warning in zip(data["snapshots"], coverage["warnings"], strict=True):
        evaluated, absent = snapshot["rules"]
        assert evaluated["evaluated_pairs"] == (
            evaluated["approved_pairs_tested"] + evaluated["unapproved_pairs_tested"]
        )
        assert evaluated["coverage_reason"] is None
        assert absent["status"] == "NO_CANDIDATES"
        assert warning == {
            "rule_id": absent["rule_id"],
            "snapshot_index": snapshot["snapshot_index"],
            "reason": absent["coverage_reason"],
        }


def test_strict_coverage_failure_writes_complete_reports(
    tmp_path: Path, target_gap_plan: tuple[Path, Path],
) -> None:
    manifests, steps = target_gap_plan
    flags = ("--fail-on-no-candidates",)
    text = _run(*flags, before=manifests, after=manifests, steps=steps)
    output = tmp_path / "strict.json"
    json_result = _run(
        *flags, "--format", "json", "--output", str(output),
        before=manifests, after=manifests, steps=steps,
    )
    normal_json = _run("--format", "json", before=manifests, after=manifests, steps=steps)

    assert text.returncode == json_result.returncode == 3
    assert "Strict coverage requirements were not satisfied." in text.stdout
    assert "Security findings: 0" in text.stdout
    assert text.stderr == json_result.stderr == json_result.stdout == ""
    assert normal_json.returncode == 0
    assert output.read_text(encoding="utf-8") == normal_json.stdout


def test_strict_mode_preserves_violation_exit_code(mixed_coverage_rules: Path) -> None:
    result = _run("--fail-on-no-candidates", "--format", "json", rules=mixed_coverage_rules)

    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert report["finding_count"] == 1
    assert report["coverage_summary"]["snapshots_with_no_candidates"] == 4


def test_strict_mode_passes_with_complete_coverage(tmp_path: Path) -> None:
    steps = tmp_path / "none.yaml"
    steps.write_text("steps: []\n", encoding="utf-8")
    before = EXAMPLES / "before.yaml"
    result = _run("--fail-on-no-candidates", before=before, after=before, steps=steps)

    assert result.returncode == 0
    assert "Rules with no candidates: 0" in result.stdout
    assert "Strict coverage requirements were not satisfied" not in result.stdout


@pytest.mark.parametrize("gap_index", [0, 1])
def test_strict_mode_checks_initial_and_final_states(
    tmp_path: Path, target_gap_plan: tuple[Path, Path], gap_index: int,
) -> None:
    manifest, gap_steps = target_gap_plan
    documents = list(yaml.safe_load_all(manifest.read_text(encoding="utf-8")))
    absent_target = tmp_path / "no_payment.yaml"
    absent_target.write_text(
        yaml.safe_dump_all([doc for doc in documents if doc["metadata"]["name"] != "payment-v1"]),
        encoding="utf-8",
    )
    states = [manifest, manifest]
    states[gap_index] = absent_target
    operations = yaml.safe_load(gap_steps.read_text(encoding="utf-8"))["steps"]
    steps = tmp_path / "one_step.yaml"
    steps.write_text(yaml.safe_dump({"steps": [operations[1 - gap_index]]}), encoding="utf-8")

    result = _run(
        "--fail-on-no-candidates", "--format", "json",
        before=states[0], after=states[1], steps=steps,
    )

    assert result.returncode == 3
    data = json.loads(result.stdout)
    (warning,) = data["coverage_summary"]["warnings"]
    assert warning["snapshot_index"] == gap_index
    assert warning["reason"] == "NO_MATCHING_TARGETS"


def test_strict_mode_preserves_input_and_output_error_precedence(
    tmp_path: Path, target_gap_plan: tuple[Path, Path],
) -> None:
    flags = ("--fail-on-no-candidates",)
    bad_input = _run(*flags, before=tmp_path / "missing.yaml")
    manifests, steps = target_gap_plan
    bad_output = _run(
        *flags, "--output", str(tmp_path / "missing" / "report.json"),
        before=manifests, after=manifests, steps=steps,
    )

    assert bad_input.returncode == bad_output.returncode == 2
    assert "cannot read" in bad_input.stderr
    assert "report.json" in bad_output.stderr
    assert bad_input.stdout == bad_output.stdout == ""


def test_invalid_replay_leaves_existing_report_intact(tmp_path: Path) -> None:
    original = yaml.safe_load((EXAMPLES / "deployment_steps.yaml").read_text(encoding="utf-8"))
    steps = tmp_path / "invalid_steps.yaml"
    original["steps"][-1]["resource_name"] = "never-present"
    steps.write_text(yaml.safe_dump(original), encoding="utf-8")
    report = tmp_path / "report.json"
    report.write_bytes(b'{"previous_report": true}\n')

    result = _run("--format", "json", "--output", str(report), steps=steps)

    assert result.returncode == 2
    assert result.stdout == ""
    assert "step 3" in result.stderr
    assert "cannot delete a nonexistent resource" in result.stderr
    assert report.read_bytes() == b'{"previous_report": true}\n'


def test_json_is_identical_when_manifest_document_order_changes(tmp_path: Path) -> None:
    before = tmp_path / "before.yaml"
    after = tmp_path / "after.yaml"
    for path in (before, after):
        fixture = (EXAMPLES / path.name).read_text(encoding="utf-8")
        documents = list(yaml.safe_load_all(fixture))
        path.write_text(yaml.safe_dump_all(reversed(documents)), encoding="utf-8")

    baseline = _run("--format", "json")
    reordered = _run("--format", "json", before=before, after=after)

    assert baseline.returncode == reordered.returncode == 1
    assert baseline.stdout == reordered.stdout
