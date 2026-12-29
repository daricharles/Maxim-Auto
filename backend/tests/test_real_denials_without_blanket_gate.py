"""ADR-020 §32 (Item 4): the unconditional ``real_launch_not_supported`` is gone from the prelaunch
and fence evaluators. These tests pin what replaces it: ``real`` is denied by the class gate and by
each real-specific condition on its own, and nothing else was weakened. Since §33 the class gate
passes for the probe pair, so these tests use the probe adapter and need no patching. Host-free."""

from __future__ import annotations

import pytest

import app.domain.launch_decision as ld
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.launch_decision import R_REAL_NOT_SUPPORTED as OLD_BLANKET
from tests.test_launch_decisions_stage3 import NOW_NS, SECOND, _facts, _reasons, _request

BOTH = (ExecutionClass.SIMULATION, ExecutionClass.REAL)
CLASS_GATE = "execution_class_not_eligible"


def _real_request(adapter_id: str = "http-probe", adapter_version: str = "1.0.0") -> object:
    from app.domain.launch_decision import HostnameScopeBasis, simulation_resource_requirements

    return _request(
        execution_class=ExecutionClass.REAL,
        adapter_id=adapter_id,
        adapter_version=adapter_version,
        resource_requirements=simulation_resource_requirements(
            adapter_id=adapter_id, adapter_version=adapter_version, timeout_seconds=60
        ),
        network_mode=RecordedNetworkMode.RESTRICTED_EGRESS,
        hostname_scope_basis=HostnameScopeBasis.NOT_ENFORCED,
        pinned_target_set_hash="a" * 64,
    )


def test_a_valid_real_prelaunch_for_another_adapter_is_denied_only_by_the_class_gate() -> None:
    facts = _facts(_real_request("nuclei", "1.0.0"), engagement_permitted_classes=BOTH)  # type: ignore[arg-type]
    reasons = _reasons(facts)
    assert reasons == (CLASS_GATE,)
    assert OLD_BLANKET not in reasons


def test_no_evaluator_emits_the_old_blanket_reason_for_real_or_anything_else() -> None:
    import inspect

    source = inspect.getsource(ld)
    assert source.count("R_REAL_NOT_SUPPORTED") == 1  # only the constant's definition remains


@pytest.mark.parametrize(
    ("override", "reason"),
    [
        ({"authority_valid_until_boot_ns": NOW_NS}, ld.R_NO_AUTHORITY),
        ({"checkpoint_b_allow": False}, ld.R_CHECKPOINT_NOT_ALLOW),
        ({"stop_latched": True}, ld.R_STOP_LATCHED),
        ({"cancellation_requested": True}, ld.R_CANCELLED),
        ({"run_binding_ok": False}, ld.R_RUN_BINDING),
        ({"execution_status": "queued"}, ld.R_NOT_PREPARING),
        ({"engagement_permitted_classes": (ExecutionClass.SIMULATION,)}, ld.R_NOT_PERMITTED),
    ],
)
def test_each_real_denial_fires_on_its_own_for_the_probe_adapter(
    override: dict[str, object], reason: str
) -> None:
    base: dict[str, object] = {"engagement_permitted_classes": BOTH}
    base.update(override)
    reasons = _reasons(_facts(_real_request(), **base))  # type: ignore[arg-type]
    assert reasons == (reason,)  # exactly that denial, no blanket reason alongside it


def test_an_expired_short_lifetime_real_request_is_denied_for_time_alone() -> None:
    short = _facts(
        _real_request(),  # type: ignore[arg-type]
        engagement_permitted_classes=BOTH,
        authority_valid_until_boot_ns=NOW_NS + 2 * SECOND,
    )
    assert ld.R_NO_TIME in _reasons(short)  # real needs more than the simulation minimum


def test_unmet_controls_still_deny_real_for_the_probe_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ld, "real_controls_satisfied", lambda: False)
    reasons = _reasons(_facts(_real_request(), engagement_permitted_classes=BOTH))  # type: ignore[arg-type]
    assert reasons == (ld.R_CONTROLS_UNMET,)
