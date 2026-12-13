"""Round-trip a retained ordering into Phase 1 replay."""

from pathlib import Path

import pytest

from deploygap.explorer import explore
from deploygap.parser import parse_manifests, parse_rules, parse_steps
from deploygap.security_engine import analyze
from deploygap.simulator import simulate
from deploygap.witness import export_ordered_plan

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@pytest.mark.parametrize("kind", ["unsafe", "safe"])
def test_exported_witness_replays_complete_evidence(tmp_path: Path, kind: str) -> None:
    before = parse_manifests(EXAMPLES / "before.yaml")
    after = parse_manifests(EXAMPLES / "after.yaml")
    steps = parse_steps(EXAMPLES / "deployment_steps.yaml")
    rules = parse_rules(EXAMPLES / "security_rules.yaml")
    result = explore(before, after, steps, rules)
    witness = result.unsafe_witnesses[0] if kind == "unsafe" else result.safe_witness
    assert witness is not None
    assert sorted(witness.operation_refs) == [1, 2, 3]
    exported = tmp_path / "exported plan.yaml"
    exported.write_text(export_ordered_plan(witness), encoding="utf-8")
    ordered_steps = parse_steps(exported)
    assert ordered_steps == tuple(steps[index - 1] for index in witness.operation_refs)
    replay = analyze(simulate(before, after, ordered_steps), rules)
    assert replay == witness.trace
    assert replay[-1].snapshot.resources == after
    if kind == "unsafe":
        assert witness.first_violating_position == 1
        finding = replay[1].rules[0].findings[0]
        assert finding.target.name == "payment-v2"
        assert any(source.source.name == "untrusted-client" for source in finding.unapproved_sources)
    else:
        assert witness.first_violating_position is None and witness.coverage_complete
