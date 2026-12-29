"""ADR-020 §33 (Item 5): class eligibility is adapter-aware. ``real`` is eligible only for the
adapter pair in ``REAL_CREATABLE_ADAPTERS`` (``("http-probe", "1.0.0")``) at creation, at the
prelaunch and fence evaluators and at the launch permit. Eligibility is not a launch: the
reaper's empty ``accepted_classes`` and the real-specific layers still decide. Host-free; no test
here changes the class gate."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from app.domain.execution_classification import (
    ELIGIBLE_EXECUTION_CLASSES,
    REAL_CREATABLE_ADAPTERS,
    ExecutionClass,
    RecordedNetworkMode,
    creation_denial_reasons,
    is_class_eligible,
    is_launch_eligible,
)
from app.domain.launch_decision import (
    R_CONTROLS_UNMET,
    HostnameScopeBasis,
    LaunchOutcome,
    LaunchStage,
    evaluate,
)
from app.domain.launch_decision import R_REAL_NOT_SUPPORTED as OLD_BLANKET
from app.services.launch_permit import LaunchPermit, PermitAuthority, PermitError
from tests.test_launch_decisions_stage3 import _facts, _reasons, _request
from tests.test_real_launch_fence_spec import (  # noqa: F401  (env is a fixture)
    READY,
    Env,
    assess_real_fence,
    env,
    fence_facts,
)

PROBE = ("http-probe", "1.0.0")
BOTH = (ExecutionClass.SIMULATION, ExecutionClass.REAL)
CLASS_GATE = "execution_class_not_eligible"
R, S, U = ExecutionClass.REAL, ExecutionClass.SIMULATION, ExecutionClass.UNCLASSIFIED


# -- the rule ------------------------------------------------------------------------------------


def test_the_single_source_of_truth_is_the_probe_pair_and_the_adapterless_set_is_unchanged() -> (
    None
):
    assert REAL_CREATABLE_ADAPTERS == frozenset({PROBE})
    assert ELIGIBLE_EXECUTION_CLASSES == frozenset({S})
    assert not is_class_eligible(R)  # adapter-less: still denied


@pytest.mark.parametrize(
    ("klass", "adapter", "eligible"),
    [
        (R, PROBE, True),
        (R, ("http-probe", "1.0.1"), False),  # another version
        (R, ("http-probe", "2.0.0"), False),
        (R, ("Http-Probe", "1.0.0"), False),  # exact match only
        (R, ("nuclei", "1.0.0"), False),  # another adapter
        (R, ("mock-scanner", "1.0.0"), False),
        (R, None, False),  # no adapter: fail closed
        (R, ("http-probe",), False),  # malformed
        (R, ("http-probe", "1.0.0", "x"), False),
        (R, ["http-probe", "1.0.0"], False),
        (R, (b"http-probe", "1.0.0"), False),
        (R, ("http-probe", 1), False),
        (U, PROBE, False),  # unclassified is never eligible
        (U, None, False),
        (S, None, True),  # simulation is unchanged, with or without an adapter
        (S, ("mock-scanner", "1.0.0"), True),
        (S, PROBE, True),
    ],
)
def test_the_eligibility_truth_table(klass: ExecutionClass, adapter: Any, eligible: bool) -> None:
    assert is_launch_eligible(klass, adapter) is eligible


def test_creation_and_launch_use_the_same_rule() -> None:
    for klass in (R, S, U):
        for adapter in (PROBE, ("nuclei", "1.0.0"), None):
            denied = CLASS_GATE in creation_denial_reasons(klass, BOTH, adapter=adapter)
            assert denied is (not is_launch_eligible(klass, adapter))


# -- the evaluators ------------------------------------------------------------------------------


def _real(adapter_id: str = "http-probe", adapter_version: str = "1.0.0") -> Any:
    from app.domain.launch_decision import simulation_resource_requirements as res

    return _request(
        execution_class=R,
        adapter_id=adapter_id,
        adapter_version=adapter_version,
        network_mode=RecordedNetworkMode.RESTRICTED_EGRESS,
        hostname_scope_basis=HostnameScopeBasis.NOT_ENFORCED,
        pinned_target_set_hash="a" * 64,
        resource_requirements=res(
            adapter_id=adapter_id, adapter_version=adapter_version, timeout_seconds=60
        ),
    )


def test_a_valid_real_probe_prelaunch_passes_the_class_gate_and_nothing_blanket_denies_it() -> None:
    result = evaluate(LaunchStage.PRELAUNCH, _facts(_real(), engagement_permitted_classes=BOTH))
    assert result.outcome is LaunchOutcome.PROVISION_AUTHORIZED
    assert OLD_BLANKET not in result.reason_codes and R_CONTROLS_UNMET not in result.reason_codes


@pytest.mark.parametrize(
    "pair", [("nuclei", "1.0.0"), ("http-probe", "1.0.1"), ("mock-scanner", "1.0.0"), ("", "")]
)
def test_any_other_adapter_is_denied_by_the_class_gate_alone(pair: tuple[str, str]) -> None:
    reasons = _reasons(_facts(_real(*pair), engagement_permitted_classes=BOTH))
    assert reasons == (CLASS_GATE,)


def test_the_engagement_must_still_permit_real_for_the_probe() -> None:
    reasons = _reasons(_facts(_real(), engagement_permitted_classes=(S,)))
    assert CLASS_GATE not in reasons and reasons  # permission is separate from eligibility


def test_a_probe_fence_passes_the_class_gate_but_the_domain_derivation_still_denies(
    env: Env,  # noqa: F811
) -> None:
    """Finding (ADR-020 §33): once the class gate passes, ``evaluate_fence`` derives the final spec
    from a simulation-shaped request (one ``scanner_container`` slot with ``timeout_seconds``) and
    raises ``KeyError`` for a ``real`` request. ``assess_real_fence`` catches it and denies with
    ``domain_evaluation_error`` (fail closed). That is an accident of shape, not a designed gate:
    a real-aware derivation is a separate, deliberate change and is not made here."""
    report = assess_real_fence(
        fence_facts(env, {"tool_id": "http-probe", "tool_version": "1.0.0"}), readiness=READY
    )
    assert CLASS_GATE not in report.domain  # the class gate is passed
    assert report.domain == ("domain_evaluation_error",)
    assert report.real == () and report.readiness == ()  # the real-specific layers all passed
    assert not report.allowed and report.spec is None


def test_the_same_fence_for_another_adapter_is_denied_only_by_the_class_gate(env: Env) -> None:  # noqa: F811
    report = assess_real_fence(
        fence_facts(env, {"tool_id": "nuclei", "tool_version": "1.0.0"}), readiness=READY
    )
    assert report.domain == (CLASS_GATE,) and report.real == ()
    assert not report.allowed and report.spec is None


# -- what still blocks a probe run, with the class gate passed ------------------------------------


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"entry_evidence": ()}, "real:entry_evidence_missing"),
        ({"engagement_lab_flag": None}, None),
        ({"engagement_lab_flag": False}, None),
    ],
)
def test_real_specific_layers_still_deny_a_probe_fence(
    env: Env,  # noqa: F811
    over: dict[str, Any],
    reason: str | None,
) -> None:
    report = assess_real_fence(
        fence_facts(env, {"tool_id": "http-probe", "tool_version": "1.0.0"}, **over),
        readiness=READY,
    )
    assert not report.allowed and report.spec is None
    assert CLASS_GATE not in report.domain  # the class gate is passed; the denial is elsewhere
    if reason is not None:
        assert reason in report.reasons
    else:
        assert report.real  # the lab-flag layer denies


def test_a_readiness_failure_still_denies_a_probe_fence(env: Env) -> None:  # noqa: F811
    from app.services.real_launch.readiness import Verdict

    report = assess_real_fence(
        fence_facts(env, {"tool_id": "http-probe", "tool_version": "1.0.0"}),
        readiness=Verdict.deny("reaper_latched"),
    )
    assert not report.allowed and "readiness:reaper_latched" in report.reasons


def test_the_shipped_reaper_still_accepts_no_class_so_a_probe_run_cannot_register(
    tmp_path: Path,
) -> None:
    import inspect

    from app.reaper.engine import Reaper
    from tests.test_broker_reaper_ownership import INSTALL, NOW_NS, Role, World, intent

    assert inspect.signature(Reaper.__init__).parameters["accepted_classes"].default == frozenset()
    w = World(tmp_path)
    bare = Reaper(
        ledger=w.ledger, signer=w.signer, installation_id=INSTALL, boot_id=w.reaper.boot_id,
        daemon=w.daemon, dirs=w.dirs,
    )  # fmt: skip
    reply = bare.register_intent(Role.BROKER, intent().model_dump_json(), now_boot_ns=NOW_NS)
    assert not reply.ok and reply.reason == "class_not_accepted"
    assert not w.dirs.state  # nothing was created for the refused intent


# -- the launch permit ---------------------------------------------------------------------------


def _permit(authority: PermitAuthority, klass: str, adapter: tuple[str, str]) -> LaunchPermit:
    return authority.issue(
        execution_id="e1", fence_decision_id="d1", final_spec_hash="h" * 64,
        execution_class=klass, adapter_id=adapter[0], adapter_version=adapter[1],
        runtime_kind="rootless", daemon_id="daemon-1", deployment_fingerprint="f" * 64,
        timeout_seconds=60,
    )  # fmt: skip


def _verify(authority: PermitAuthority, permit: LaunchPermit) -> None:
    authority.verify_and_consume(
        permit, execution_id="e1", adapter_id=permit.adapter_id, daemon_id="daemon-1",
        timeout_seconds=60,
    )  # fmt: skip


def test_the_permit_follows_the_same_rule() -> None:
    authority = PermitAuthority(monotonic_fn=time.monotonic)
    _verify(authority, _permit(authority, "simulation", ("mock-scanner", "1.0.0")))
    _verify(authority, _permit(authority, "real", PROBE))  # the probe pair passes the class check
    for klass, pair in (
        ("real", ("nuclei", "1.0.0")),
        ("real", ("http-probe", "1.0.1")),
        ("unclassified", PROBE),
        ("bogus", PROBE),
    ):
        with pytest.raises(PermitError):
            _verify(authority, _permit(authority, klass, pair))


def test_a_permit_cannot_be_retargeted_to_the_probe_after_issue() -> None:
    from dataclasses import replace

    authority = PermitAuthority(monotonic_fn=time.monotonic)
    other = _permit(authority, "real", ("nuclei", "1.0.0"))
    forged = replace(other, adapter_id="http-probe")  # the signature covers the adapter pair
    with pytest.raises(PermitError, match="signature"):
        _verify(authority, forged)
