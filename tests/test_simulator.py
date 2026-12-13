"""Verify replay ordering, resource references, and independent snapshots."""

from pathlib import Path

import pytest

from deploygap.models import DeploymentStep, InputError, Pod, ResourceId
from deploygap.parser import parse_manifests, parse_steps
from deploygap.simulator import simulate

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_create_update_delete_and_preserve_snapshots() -> None:
    before = parse_manifests(EXAMPLES / "before.yaml")
    after = parse_manifests(EXAMPLES / "after.yaml")
    steps = parse_steps(EXAMPLES / "deployment_steps.yaml")
    payment_v1 = ResourceId("v1", "Pod", "default", "payment-v1")
    payment_v2 = ResourceId("v1", "Pod", "default", "payment-v2")
    policy = ResourceId("networking.k8s.io/v1", "NetworkPolicy", "default", "payment-ingress")

    initial, created, updated, final = simulate(before, after, steps)

    assert initial.resources == before
    assert payment_v2 not in initial.resources
    assert created.resources[payment_v2] == after[payment_v2]
    assert created.resources[policy] == before[policy]
    assert updated.resources[policy] == after[policy]
    assert payment_v1 in updated.resources
    assert payment_v1 not in final.resources
    assert final.resources == after
    assert [snapshot.step for snapshot in (created, updated, final)] == list(steps)

    with pytest.raises(TypeError):
        initial.resources[payment_v2] = after[payment_v2]  # type: ignore[index]
    before.clear()
    assert payment_v1 in initial.resources


def test_delete_nonexistent_resource() -> None:
    identity = ResourceId("v1", "Pod", "default", "missing")
    with pytest.raises(InputError, match="step 1.*cannot delete a nonexistent resource.*missing"):
        simulate({}, {}, (DeploymentStep("Remove missing", "delete", identity),))


def test_apply_requires_resource_in_after() -> None:
    identity = ResourceId("v1", "Pod", "default", "missing")
    with pytest.raises(InputError, match="step 1.*absent from after.*missing"):
        simulate({}, {}, (DeploymentStep("Apply missing", "apply", identity),))


def test_apply_creates_when_absent_and_replaces_when_present() -> None:
    identity = ResourceId("v1", "Pod", "default", "pod")
    old = Pod(identity, ())
    current = Pod(identity, (("version", "v2"),))
    step = DeploymentStep("Set version", "apply", identity)
    after = {identity: current}

    assert simulate({}, after, (step,))[1].resources == after
    assert simulate({identity: old}, after, (step,))[1].resources == after


def test_operations_are_order_sensitive() -> None:
    identity = ResourceId("v1", "Pod", "default", "pod")
    after = {identity: Pod(identity, ())}
    apply = DeploymentStep("Add pod", "apply", identity)
    delete = DeploymentStep("Remove pod", "delete", identity)

    snapshots = simulate({}, after, (apply, delete, apply))

    assert [identity in state.resources for state in snapshots] == [False, True, False, True]
    with pytest.raises(InputError, match="step 1.*cannot delete"):
        simulate({}, after, (delete, apply, apply))


def test_final_state_mismatch_identifies_missing_unexpected_and_changed() -> None:
    changed = ResourceId("v1", "Pod", "default", "changed")
    missing = ResourceId("v1", "Pod", "default", "missing")
    extra = ResourceId("v1", "Pod", "default", "extra")
    before = {changed: Pod(changed, ()), extra: Pod(extra, ())}
    after = {changed: Pod(changed, (("version", "v2"),)), missing: Pod(missing, ())}

    with pytest.raises(InputError, match="missing: .*missing.*unexpected: .*extra.*configuration: .*changed"):
        simulate(before, after, ())


def test_no_operations_accepts_matching_states() -> None:
    assert len(simulate({}, {}, ())) == 1
