"""ADR-020 §34 (Item 5b): the domain fence derives the timeout and deadline for a ``real`` request
shape, validates the recorded slots by kind and fails closed with named reasons. Host-free."""

from __future__ import annotations

import copy
from dataclasses import replace
from typing import Any

import pytest

from app.domain import launch_decision as ld
from app.domain.execution_classification import ExecutionClass
from app.domain.launch_decision import (
    LaunchOutcome,
    evaluate_fence,
    real_slot_shape_reasons,
)
from app.services.real_launch.builder import RealRequestBundle
from tests.test_real_launch_fence_spec import (  # noqa: F401  (env is a fixture)
    NOW_NS,
    READY,
    Env,
    assess_real_fence,
    env,
    fence_facts,
    prelaunch_record,
)

PROBE = {"tool_id": "http-probe", "tool_version": "1.0.0"}


def _slots(env_: Env) -> list[dict[str, Any]]:
    facts = fence_facts(env_, PROBE)
    return [copy.deepcopy(dict(s)) for s in facts.base.stored_request.resource_requirements]  # type: ignore[union-attr]


def _with_slots(env_: Env, slots: Any) -> Any:
    """Real fence facts whose recorded request carries ``slots`` (the prelaunch row follows it)."""
    facts = fence_facts(env_, PROBE)
    backend = replace(facts.bundle.backend_request, resource_requirements=tuple(slots))  # type: ignore[union-attr]
    bundle = RealRequestBundle(backend, facts.bundle.broker_request)  # type: ignore[union-attr]
    base = replace(
        facts.base,
        stored_request=backend,
        stored_request_sha256=backend.request_hash,
        prelaunch=prelaunch_record(bundle),
    )
    return replace(facts, base=base, bundle=bundle)


def _container(slots: list[dict[str, Any]]) -> dict[str, Any]:
    return next(s for s in slots if s["kind"] == "scanner_container")


# -- a valid real request ------------------------------------------------------------------------


def test_a_valid_real_slot_shape_has_no_shape_reason(env: Env) -> None:  # noqa: F811
    assert real_slot_shape_reasons(tuple(_slots(env))) == ()


def test_the_domain_fence_now_permits_a_valid_real_probe_request(env: Env) -> None:  # noqa: F811
    result = evaluate_fence(fence_facts(env, PROBE).base)
    assert result.evaluation.outcome is LaunchOutcome.LAUNCH_PERMITTED
    assert result.evaluation.reason_codes == ()
    assert result.final_spec is not None
    assert result.final_spec.execution_class is ExecutionClass.REAL


def test_the_catch_all_is_not_reached_for_a_valid_real_request(env: Env) -> None:  # noqa: F811
    report = assess_real_fence(fence_facts(env, PROBE), readiness=READY)
    assert "domain_evaluation_error" not in report.domain
    assert report.domain == ()


# -- malformed shapes: each denied by its named reason, never a KeyError -----------------------


def _drop(kind: str):  # type: ignore[no-untyped-def]
    return lambda slots: [s for s in slots if s["kind"] != kind]


def _twice(slots: list[dict[str, Any]]) -> list[dict[str, Any]]:
    dup = copy.deepcopy(_container(slots))
    dup["slot_id"] = "scanner2"
    return [*slots, dup]


def _set(key: str, value: Any):  # type: ignore[no-untyped-def]
    def mutate(slots: list[dict[str, Any]]) -> list[dict[str, Any]]:
        _container(slots)[key] = value
        return slots

    return mutate


def _kind(slots: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [*slots, {"kind": "host_path", "path": "/"}]


def _sidecar(slots: list[dict[str, Any]]) -> list[dict[str, Any]]:
    sidecar = copy.deepcopy(_container(slots))
    sidecar["kind"], sidecar["slot_id"] = "sidecar_container", "side"
    return [*slots, sidecar]


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (_drop("scanner_container"), ld.R_REAL_CONTAINER_MISSING),
        (_twice, ld.R_REAL_CONTAINER_AMBIGUOUS),
        (_set("privileged", True), ld.R_REAL_SLOT_PRIVILEGED),
        (_set("privileged", None), ld.R_REAL_SLOT_PRIVILEGED),
        (_set("cap_add", ["NET_ADMIN"]), ld.R_REAL_SLOT_CAPABILITIES),
        (_set("cap_add", "NET_ADMIN"), ld.R_REAL_SLOT_CAPABILITIES),
        (_set("read_only_root", False), ld.R_REAL_SLOT_ROOTFS_WRITABLE),
        (_set("mounts", [{"handle": "home", "mode": "rw"}]), ld.R_REAL_SLOT_MOUNT_INVALID),
        (_set("mounts", [{"handle": "runtime", "mode": "rw"}]), ld.R_REAL_SLOT_MOUNT_INVALID),
        (_set("mounts", [{"handle": "output", "mode": "ro"}]), ld.R_REAL_SLOT_MOUNT_INVALID),
        (
            _set(
                "mounts",
                [{"handle": "output", "mode": "rw"}, {"handle": "output", "mode": "rw"}],
            ),
            ld.R_REAL_SLOT_MOUNT_INVALID,
        ),
        (_set("mounts", "output"), ld.R_REAL_SLOT_MOUNT_INVALID),
        (_set("mounts", ["output"]), ld.R_REAL_SLOT_MOUNT_INVALID),
        (_kind, ld.R_REAL_SLOT_KIND_UNKNOWN),
        (_sidecar, ld.R_REAL_SIDECAR_UNSUPPORTED),
    ],
)
def test_each_malformed_shape_is_denied_by_its_named_reason(
    env: Env,  # noqa: F811
    mutate: Any,
    reason: str,
) -> None:
    facts = _with_slots(env, mutate(_slots(env)))
    evaluation = evaluate_fence(facts.base).evaluation
    assert evaluation.outcome is LaunchOutcome.DENIED
    assert reason in evaluation.reason_codes
    report = assess_real_fence(facts, readiness=READY)
    assert reason in report.domain and "domain_evaluation_error" not in report.domain
    assert not report.allowed and report.spec is None


@pytest.mark.parametrize("bad", [(), None, "slots", 7, [1, 2], [{"nokind": 1}], [{"kind": 3}]])
def test_a_non_slot_value_is_malformed_and_never_raises(bad: Any) -> None:
    assert real_slot_shape_reasons(bad) == (ld.R_REAL_SLOTS_MALFORMED,)


def test_a_missing_timeout_key_is_irrelevant_for_real_and_a_missing_kind_is_not(
    env: Env,  # noqa: F811
) -> None:
    slots = _slots(env)
    assert all("timeout_seconds" not in s for s in slots)  # real slots record no timeout
    assert ld.R_REAL_SLOTS_MALFORMED in real_slot_shape_reasons([{"slot_id": "x"}])


# -- non-widening and agreement with the real spec -----------------------------------------------


def test_the_derived_values_come_only_from_the_request_and_never_widen_it(env: Env) -> None:  # noqa: F811
    facts = fence_facts(env, PROBE)
    result = evaluate_fence(facts.base)
    prior = facts.base.prelaunch
    assert prior is not None and result.final_spec is not None
    remaining_s = (result.effective_deadline_boot_ns - NOW_NS) // 1_000_000_000
    assert result.container_timeout_seconds == max(1, remaining_s)
    assert result.effective_deadline_boot_ns <= prior.lifetime_deadline_boot_ns
    spec = result.final_spec
    assert spec.mounts == () and spec.entries == ()  # the domain spec adds nothing
    assert spec.timeout_seconds == result.container_timeout_seconds
    assert spec.request_hash == facts.base.stored_request.request_hash  # type: ignore[union-attr]


def test_a_shorter_live_authority_narrows_the_derived_timeout(env: Env) -> None:  # noqa: F811
    facts = fence_facts(env, PROBE)
    prior = facts.base.prelaunch
    assert prior is not None
    wide = evaluate_fence(facts.base)
    narrowed = evaluate_fence(
        replace(
            facts.base,
            authority_live_boot_ns=NOW_NS + ld.MIN_REAL_RUNTIME_NS + 5_000_000_000,
        )
    )
    assert narrowed.evaluation.allowed
    assert narrowed.container_timeout_seconds < wide.container_timeout_seconds  # type: ignore[operator]
    below = evaluate_fence(replace(facts.base, authority_live_boot_ns=NOW_NS + 1_000_000_000))
    assert ld.R_NO_TIME in below.evaluation.reason_codes  # real needs the minimum runtime


def test_the_domain_timeout_agrees_with_the_real_spec_timeout(env: Env) -> None:  # noqa: F811
    facts = fence_facts(env, PROBE)
    domain = evaluate_fence(facts.base)
    report = assess_real_fence(facts, readiness=READY)
    assert report.allowed and report.spec is not None
    assert report.spec.timeout_seconds == domain.container_timeout_seconds
    assert report.spec.effective_deadline_boot_ns == domain.effective_deadline_boot_ns


# -- the simulation derivation is untouched -------------------------------------------------------


def test_the_simulation_derivation_still_reads_its_own_shape() -> None:
    import inspect

    src = inspect.getsource(ld.evaluate_fence)
    assert 'request.resource_requirements[0]["timeout_seconds"]' in src
    assert 'slots[0].get("kind") != "scanner_container"' in src
    assert 'slots[0].get("network") != "none"' in src


# -- real still cannot launch ---------------------------------------------------------------------


def test_a_valid_real_probe_fence_is_still_denied_by_the_other_layers(env: Env) -> None:  # noqa: F811
    from app.services.real_launch.readiness import Verdict

    for over, expect in (
        ({"entry_evidence": ()}, "real:entry_evidence_missing"),
        ({"engagement_lab_flag": False}, "real:"),
        ({"host": None}, "real:host_class_unavailable"),
    ):
        report = assess_real_fence(fence_facts(env, PROBE, **over), readiness=READY)
        assert report.domain == () and not report.allowed and report.spec is None
        assert any(r.startswith(expect) for r in report.reasons)
    not_ready = assess_real_fence(fence_facts(env, PROBE), readiness=Verdict.deny("reaper_latched"))
    assert not not_ready.allowed and "readiness:reaper_latched" in not_ready.reasons


def test_the_shipped_reaper_still_refuses_and_nothing_launches(tmp_path: Any) -> None:
    import inspect

    from app.reaper.engine import Reaper

    assert inspect.signature(Reaper.__init__).parameters["accepted_classes"].default == frozenset()
    from app.domain.execution_classification import ELIGIBLE_EXECUTION_CLASSES

    assert ELIGIBLE_EXECUTION_CLASSES == frozenset({ExecutionClass.SIMULATION})
