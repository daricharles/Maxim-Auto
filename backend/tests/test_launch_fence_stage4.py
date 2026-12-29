"""ADR-020 Stage 4: the final launch fence, launch binding, non-widening and the permit.

Temporary databases only. No Docker, no network. A permit or a fence decision is never created
for `real`, and RUNNING requires a permitting decision bound in the same UPDATE.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command

from app.core.exceptions import ValidationAppError
from app.domain.controls_manifest import controls_manifest_hash
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.executions import ExecutionStatus
from app.domain.launch_decision import (
    R_BOOT_CHANGED,
    R_CANCELLED,
    R_CLASS_MISMATCH,
    R_CONTROLS_UNMET,
    R_DEPLOYMENT_CHANGED,
    R_IDENTITY_CHANGED,
    R_NO_AUTHORITY,
    R_NO_TIME,
    R_NOT_PERMITTED,
    R_NOT_PREPARING,
    R_PRELAUNCH_MISSING,
    R_REAL_NOT_SUPPORTED,
    R_RECEIPT_UNEXPECTED,
    R_REQUEST_ARTIFACT,
    R_RUN_BINDING,
    R_RUNTIME_IDENTITY,
    R_SNAPSHOT_INVALID,
    R_SPEC_WIDENS,
    R_STOP_LATCHED,
    FenceFacts,
    HostnameScopeBasis,
    LaunchOutcome,
    LaunchStage,
    PrelaunchRecord,
    ProvisionRequest,
    canonical_json,
    evaluate,
    evaluate_fence,
    narrow_authority,
    narrow_classes,
    sha256_hex,
    simulation_resource_requirements,
)
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.services import docker_runtime
from app.services.docker_runtime import ContainerExecutionRequest, DockerCliRuntime
from app.services.launch_fence import LaunchFenceService
from app.services.launch_permit import PermitAuthority, PermitError, process_permit_authority
from tests.test_launch_decisions_stage3 import (
    _claimed,
    _db_file,
    _decide,
    _decision_row,
    _insert,
    _rows,
)
from tests.test_scanning_engine import BASE_NOW, _alembic_config

SECOND = 1_000_000_000
NOW_NS = 1_000 * SECOND
UUID = "00000000-0000-4000-8000-000000000001"
SNAP = "00000000-0000-4000-8000-0000000000aa"
S, R = ExecutionClass.SIMULATION, ExecutionClass.REAL


def _request(**over: object) -> ProvisionRequest:
    base: dict[str, object] = {
        "execution_id": UUID,
        "assessment_id": UUID,
        "engagement_id": UUID,
        "target_id": UUID,
        "run_id": None,
        "execution_class": S,
        "adapter_id": MOCK_SCANNER_ID,
        "adapter_version": MOCK_SCANNER_VERSION,
        "network_mode": RecordedNetworkMode.NONE,
        "runtime_kind": "rootless",
        "daemon_id": "daemon-1",
        "deployment_fingerprint": "f" * 64,
        "controls_manifest_hash": controls_manifest_hash(),
        "pinned_target_set_hash": None,
        "lifetime_deadline_boot_ns": NOW_NS + 60 * SECOND,
        "hostname_scope_basis": HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK,
        "boot_id": "boot-1",
        "resource_requirements": simulation_resource_requirements(
            adapter_id=MOCK_SCANNER_ID, adapter_version=MOCK_SCANNER_VERSION, timeout_seconds=60
        ),
    }
    base.update(over)
    return ProvisionRequest(**base)  # type: ignore[arg-type]


def _prior(request: ProvisionRequest, **over: object) -> PrelaunchRecord:
    base: dict[str, object] = {
        "decision_id": UUID,
        "stage": "prelaunch",
        "outcome": "provision_authorized",
        "execution_class": request.execution_class,
        "adapter_id": request.adapter_id,
        "adapter_version": request.adapter_version,
        "network_mode": request.network_mode,
        "runtime_kind": request.runtime_kind,
        "daemon_id": request.daemon_id,
        "deployment_fingerprint": request.deployment_fingerprint,
        "controls_manifest_hash": request.controls_manifest_hash,
        "boot_id": request.boot_id,
        "permitted_classes": (S,),
        "policy_snapshot_id": SNAP,
        "pinned_target_set_hash": None,
        "pins_valid_until_boot_ns": None,
        "lifetime_deadline_boot_ns": request.lifetime_deadline_boot_ns,
        "authority_valid_until_boot_ns": NOW_NS + 3600 * SECOND,
        "hostname_scope_basis": request.hostname_scope_basis.value,
        "request_hash": request.request_hash,
        "envelope_hash": request.envelope_hash,
        "resource_requirements_hash": request.resource_requirements_hash,
        "run_id": request.run_id,
    }
    base.update(over)
    return PrelaunchRecord(**base)  # type: ignore[arg-type]


def _facts(request: ProvisionRequest | None = None, **over: object) -> FenceFacts:
    request = request or _request()
    base: dict[str, object] = {
        "prelaunch": _prior(request),
        "stored_request_sha256": request.request_hash,
        "stored_request": request,
        "execution_status": "preparing",
        "persisted_class": request.execution_class,
        "registry_class": request.execution_class,
        "execution_network_mode": request.network_mode,
        "execution_adapter_id": request.adapter_id,
        "execution_adapter_version": request.adapter_version,
        "execution_runtime_kind": request.runtime_kind,
        "execution_daemon_id": request.daemon_id,
        "execution_run_id": request.run_id,
        "engagement_permitted_classes": (S,),
        "authority_live_boot_ns": NOW_NS + 3600 * SECOND,
        "stop_latched": False,
        "cancellation_requested": False,
        "run_binding_ok": True,
        "snapshot_valid": True,
        "current_deployment_fingerprint": request.deployment_fingerprint,
        "current_controls_manifest_hash": request.controls_manifest_hash,
        "current_boot_id": request.boot_id,
        "receipt_present": False,
        "now_boot_ns": NOW_NS,
    }
    base.update(over)
    return FenceFacts(**base)  # type: ignore[arg-type]


def _denied(facts: FenceFacts) -> tuple[str, ...]:
    result = evaluate_fence(facts)
    assert result.evaluation.outcome is LaunchOutcome.DENIED
    assert result.final_spec is None
    return result.evaluation.reason_codes


# --- evaluator --------------------------------------------------------------------------


def test_complete_facts_permit_a_simulation_launch_with_a_derived_spec() -> None:
    result = evaluate_fence(_facts())
    assert result.evaluation.outcome is LaunchOutcome.LAUNCH_PERMITTED
    spec = result.final_spec
    assert spec is not None
    assert (spec.mounts, spec.entries) == ((), ())
    assert spec.network_mode is RecordedNetworkMode.NONE
    assert spec.container_name == f"cs-exec-{UUID}"
    assert spec.timeout_seconds == 60
    assert spec.request_hash == _request().request_hash
    assert result.permitted_classes == (S,)
    assert sha256_hex(spec.canonical()) == spec.final_spec_hash
    # `evaluate` dispatches the fence stage only for fence facts.
    assert evaluate(LaunchStage.FENCE, _facts()).outcome is LaunchOutcome.LAUNCH_PERMITTED


@pytest.mark.parametrize(
    "name",
    [
        "prelaunch",
        "stored_request_sha256",
        "stored_request",
        "execution_status",
        "persisted_class",
        "registry_class",
        "execution_network_mode",
        "execution_adapter_id",
        "execution_adapter_version",
        "engagement_permitted_classes",
        "authority_live_boot_ns",
        "stop_latched",
        "cancellation_requested",
        "run_binding_ok",
        "snapshot_valid",
        "current_deployment_fingerprint",
        "current_controls_manifest_hash",
        "current_boot_id",
        "receipt_present",
        "now_boot_ns",
    ],
)
def test_a_missing_live_fact_denies(name: str) -> None:
    assert f"missing_fact:{name}" in _denied(dataclasses.replace(_facts(), **{name: None}))


def test_live_checks_are_never_delegated_to_the_prelaunch_row() -> None:
    # Everything below is fine in the stored prelaunch row and wrong now.
    assert R_STOP_LATCHED in _denied(_facts(stop_latched=True))
    assert R_CANCELLED in _denied(_facts(cancellation_requested=True))
    assert R_NOT_PREPARING in _denied(_facts(execution_status="cancelling"))
    assert R_RUN_BINDING in _denied(_facts(run_binding_ok=False))
    assert R_SNAPSHOT_INVALID in _denied(_facts(snapshot_valid=False))
    assert R_NO_AUTHORITY in _denied(_facts(authority_live_boot_ns=NOW_NS))
    assert R_NO_TIME in _denied(_facts(now_boot_ns=NOW_NS + 61 * SECOND))
    assert R_RECEIPT_UNEXPECTED in _denied(_facts(receipt_present=True))


def test_prelaunch_must_be_an_authorizing_prelaunch_row() -> None:
    request = _request()
    assert R_PRELAUNCH_MISSING in _denied(_facts(prelaunch=_prior(request, outcome="denied")))
    assert R_PRELAUNCH_MISSING in _denied(_facts(prelaunch=_prior(request, stage="fence")))


def test_identity_and_deployment_may_not_change_between_stages() -> None:
    request = _request()
    assert R_IDENTITY_CHANGED in _denied(_facts(execution_adapter_version="9.9.9"))
    assert R_IDENTITY_CHANGED in _denied(
        _facts(execution_network_mode=RecordedNetworkMode.RESTRICTED_EGRESS)
    )
    assert R_IDENTITY_CHANGED in _denied(_facts(execution_run_id=UUID))
    assert R_RUNTIME_IDENTITY in _denied(_facts(execution_daemon_id="other"))
    assert R_RUNTIME_IDENTITY in _denied(_facts(execution_runtime_kind=None))
    assert R_DEPLOYMENT_CHANGED in _denied(_facts(current_deployment_fingerprint="0" * 64))
    assert R_DEPLOYMENT_CHANGED in _denied(_facts(current_controls_manifest_hash="0" * 64))
    assert R_BOOT_CHANGED in _denied(_facts(current_boot_id="another-boot"))
    assert R_REQUEST_ARTIFACT in _denied(_facts(stored_request_sha256="0" * 64))
    other = _request(daemon_id="daemon-2")
    assert R_REQUEST_ARTIFACT in _denied(_facts(stored_request=other))
    assert R_CLASS_MISMATCH in _denied(_facts(registry_class=R))
    assert R_CLASS_MISMATCH in _denied(_facts(persisted_class=R))
    assert request.request_hash  # sanity


def test_authority_can_only_narrow() -> None:
    p = NOW_NS + 3600 * SECOND
    assert narrow_authority(p, p + 10 * SECOND) == p  # an extension is ignored
    assert narrow_authority(p, p - 10 * SECOND) == p - 10 * SECOND
    shortened = evaluate_fence(_facts(authority_live_boot_ns=NOW_NS + 10 * SECOND))
    assert shortened.authority_valid_until_boot_ns == NOW_NS + 10 * SECOND
    assert shortened.container_timeout_seconds == 10  # the run is shortened, never lengthened
    assert shortened.final_spec is not None and shortened.final_spec.timeout_seconds == 10
    extended = evaluate_fence(_facts(authority_live_boot_ns=NOW_NS + 99_999 * SECOND))
    assert extended.authority_valid_until_boot_ns == NOW_NS + 3600 * SECOND
    assert extended.container_timeout_seconds == 60  # the prelaunch deadline still bounds it


def test_a_provisioning_delay_shortens_the_container_timeout() -> None:
    delayed = evaluate_fence(_facts(now_boot_ns=NOW_NS + 25 * SECOND))
    assert delayed.container_timeout_seconds == 35
    sub_second = evaluate_fence(_facts(now_boot_ns=NOW_NS + 60 * SECOND - SECOND // 2))
    assert sub_second.container_timeout_seconds == 1  # a short simulation is not denied
    assert sub_second.evaluation.outcome is LaunchOutcome.LAUNCH_PERMITTED


def test_permitted_classes_can_only_narrow() -> None:
    assert narrow_classes((S, R), (S,)) == (S,)  # a class added later is ignored
    assert narrow_classes((R,), (S, R)) == (R,)
    assert narrow_classes((), (S,)) == ()
    assert R_NOT_PERMITTED in _denied(_facts(engagement_permitted_classes=()))  # class removed
    added = evaluate_fence(_facts(engagement_permitted_classes=(S, R)))
    assert added.permitted_classes == (S,)
    assert added.evaluation.outcome is LaunchOutcome.LAUNCH_PERMITTED


def test_real_is_denied_at_the_fence_whatever_the_facts() -> None:
    request = _request(
        execution_class=R,
        network_mode=RecordedNetworkMode.RESTRICTED_EGRESS,
        hostname_scope_basis=HostnameScopeBasis.NOT_ENFORCED,
        pinned_target_set_hash="a" * 64,
    )
    facts = _facts(
        request,
        prelaunch=_prior(request, permitted_classes=(S, R)),
        engagement_permitted_classes=(S, R),
    )
    reasons = _denied(facts)
    assert "execution_class_not_eligible" in reasons
    assert R_REAL_NOT_SUPPORTED not in reasons  # no blanket denial (ADR-020 §32)
    assert R_CONTROLS_UNMET not in reasons  # the manifest is satisfied; other gates still deny


def test_the_final_spec_cannot_add_anything_to_the_request() -> None:
    widened = (
        {
            **dict(
                simulation_resource_requirements(
                    adapter_id=MOCK_SCANNER_ID,
                    adapter_version=MOCK_SCANNER_VERSION,
                    timeout_seconds=60,
                )[0]
            ),
            "mounts": ["/home"],
        },
    )
    request = _request(resource_requirements=widened)
    assert R_SPEC_WIDENS in _denied(_facts(request))


def test_stored_request_round_trips_only_when_byte_identical() -> None:
    request = _request()
    assert ProvisionRequest.from_canonical(request.canonical()) == request
    assert ProvisionRequest.from_canonical(request.canonical() + " ") is None
    assert ProvisionRequest.from_canonical("not json") is None
    tampered = json.loads(request.canonical())
    tampered["daemon_id"] = "x"
    assert ProvisionRequest.from_canonical(canonical_json(tampered)) is not None  # a new request
    assert (
        ProvisionRequest.from_canonical(canonical_json(tampered)).request_hash  # type: ignore[union-attr]
        != request.request_hash
    )


# --- permit -----------------------------------------------------------------------------


def _issue(authority: PermitAuthority, **over: object):  # type: ignore[no-untyped-def]
    args: dict[str, object] = {
        "execution_id": "e1",
        "fence_decision_id": "d1",
        "final_spec_hash": "0" * 64,
        "execution_class": "simulation",
        "adapter_id": "mock-scanner",
        "adapter_version": "1.0.0",
        "runtime_kind": "rootless",
        "daemon_id": "daemon-1",
        "deployment_fingerprint": "f" * 64,
        "timeout_seconds": 30,
    }
    args.update(over)
    return authority.issue(**args)  # type: ignore[arg-type]


def _verify(authority: PermitAuthority, permit, **over: object) -> None:  # type: ignore[no-untyped-def]
    args: dict[str, object] = {
        "execution_id": "e1",
        "adapter_id": "mock-scanner",
        "daemon_id": "daemon-1",
        "timeout_seconds": 30,
    }
    args.update(over)
    authority.verify_and_consume(permit, **args)  # type: ignore[arg-type]


def test_a_permit_is_single_use_and_bound_to_one_spawn() -> None:
    authority = PermitAuthority()
    permit = _issue(authority)
    _verify(authority, permit)
    with pytest.raises(PermitError, match="already used"):
        _verify(authority, permit)
    for bad in (
        {"execution_id": "e2"},
        {"adapter_id": "shannon"},
        {"daemon_id": "daemon-2"},
        {"timeout_seconds": 31},
    ):
        with pytest.raises(PermitError, match="does not match"):
            _verify(authority, _issue(authority), **bad)
    with pytest.raises(PermitError, match="required"):
        _verify(authority, None)


def test_a_forged_foreign_expired_or_revoked_permit_is_refused() -> None:
    authority = PermitAuthority()
    forged = dataclasses.replace(_issue(authority), timeout_seconds=9999)
    with pytest.raises(PermitError, match="signature"):
        _verify(authority, forged, timeout_seconds=9999)
    with pytest.raises(PermitError, match="signature"):
        _verify(authority, _issue(PermitAuthority()))  # another process's key
    clock = [100.0]
    short = PermitAuthority(monotonic_fn=lambda: clock[0], ttl_seconds=5.0)
    permit = _issue(short)
    clock[0] = 105.0
    with pytest.raises(PermitError, match="expired"):
        _verify(short, permit)
    revoked = PermitAuthority()
    permit = _issue(revoked)
    revoked.revoke_execution("e1")
    with pytest.raises(PermitError, match="revoked"):
        _verify(revoked, permit)
    stopped = PermitAuthority()
    permit = _issue(stopped)
    stopped.revoke_all()
    with pytest.raises(PermitError, match="revoked"):
        _verify(stopped, permit)
    # Issuance is not blocked for good: the fence denies while the stop latch is set, and a
    # later permit (after a reset) works. Only the permits issued before the stop are dead.
    _verify(stopped, _issue(stopped))
    with pytest.raises(PermitError, match="revoked"):
        _verify(stopped, permit)


def test_a_real_permit_is_never_accepted() -> None:
    authority = PermitAuthority()
    permit = _issue(authority, execution_class="real")
    with pytest.raises(PermitError, match="not eligible"):
        _verify(authority, permit)


@pytest.mark.asyncio
async def test_the_runtime_refuses_to_start_anything_without_a_valid_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _identity(self: DockerCliRuntime) -> str:
        return "daemon-1"

    async def _no_process(*_: object, **__: object) -> object:
        pytest.fail("nothing may be launched without a permit")

    monkeypatch.setattr(DockerCliRuntime, "verify_daemon", _identity)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _no_process)
    from app.domain.scanners import ClosedScannerRegistry

    profile = ClosedScannerRegistry().resolve(tool_id="mock-scanner", tool_version="1.0.0").profile
    execution_id = str(uuid4())

    def request(**over: object) -> ContainerExecutionRequest:
        return ContainerExecutionRequest(
            execution_id=execution_id,
            container_name=f"cs-exec-{execution_id}",
            profile=profile,
            env_vars={},
            timeout_seconds=20,
            **over,  # type: ignore[arg-type]
        )

    runtime = DockerCliRuntime()
    with pytest.raises(docker_runtime.RuntimeUnavailableError, match="permit is required"):
        await runtime.run_scanner(request())
    wrong = process_permit_authority().issue(
        execution_id=str(uuid4()),
        fence_decision_id="d",
        final_spec_hash="0" * 64,
        execution_class="simulation",
        adapter_id="mock-scanner",
        adapter_version="1.0.0",
        runtime_kind="rootless",
        daemon_id="daemon-1",
        deployment_fingerprint="f" * 64,
        timeout_seconds=20,
    )
    with pytest.raises(docker_runtime.RuntimeUnavailableError, match="does not match"):
        await runtime.run_scanner(request(permit=wrong))
    good = process_permit_authority().issue(
        execution_id=execution_id,
        fence_decision_id="d",
        final_spec_hash="0" * 64,
        execution_class="simulation",
        adapter_id="mock-scanner",
        adapter_version="1.0.0",
        runtime_kind="rootless",
        daemon_id="daemon-1",
        deployment_fingerprint="f" * 64,
        timeout_seconds=20,
    )
    event = asyncio.Event()
    event.set()  # cancellation requested before spawn
    with pytest.raises(docker_runtime.RuntimeUnavailableError, match="cancellation"):
        await runtime.run_scanner(request(permit=good), cancel_event=event)


# --- service and worker integration -----------------------------------------------------


def _fence_service(session, *, authority_s: float | None = 5000.0, now: float = 1000.0):  # type: ignore[no-untyped-def]
    async def live(_session: object, _engagement: str) -> float | None:
        return authority_s

    return LaunchFenceService(
        session,
        now_boot_fn=lambda: now,
        now_fn=lambda: BASE_NOW,
        boot_id_fn=lambda: "boot-test-1",
        authority_live_fn=live,
    )


@pytest.mark.asyncio
async def test_fence_permits_binds_the_decision_and_makes_the_row_running(tmp_path: Path) -> None:
    db, _, _, runtime, exec_id = await _claimed(tmp_path, "s4_ok.db")
    try:
        assert (await _decide(db, exec_id)).allowed
        async with db.session_factory() as s:
            result = await _fence_service(s).fence_and_start(execution_id=exec_id, actor="t")
        assert result.permitted and result.decision_id and result.failed is None
        path = _db_file(tmp_path, "s4_ok.db")
        (row,) = _rows(
            path, "SELECT status, launch_decision_id, container_id FROM assessment_executions"
        )
        assert (row["status"], row["launch_decision_id"]) == ("running", result.decision_id)
        assert row["container_id"] == f"cs-exec-{exec_id}"
        fence = _rows(path, "SELECT * FROM execution_launch_decisions WHERE stage='fence'")[0]
        prelaunch = _rows(path, "SELECT * FROM execution_launch_decisions WHERE stage='prelaunch'")[
            0
        ]
        assert fence["outcome"] == "launch_permitted"
        assert fence["provision_decision_id"] == prelaunch["id"]
        assert fence["lifetime_deadline_boot_ns"] == prelaunch["lifetime_deadline_boot_ns"]
        assert fence["authority_valid_until_boot_ns"] <= prelaunch["authority_valid_until_boot_ns"]
        (spec,) = _rows(path, "SELECT * FROM execution_launch_artifacts WHERE kind='final_spec'")
        assert spec["sha256"] == fence["final_spec_hash"] == sha256_hex(spec["canonical_json"])
        events = {
            r["event_type"]
            for r in _rows(path, "SELECT event_type FROM audit_events WHERE resource_id=?", exec_id)
        }
        assert {"execution.launch_permitted", "execution.started"} <= events
        assert runtime.run_requests == []  # the fence starts nothing by itself
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_authority_shortened_or_extended_between_stages(tmp_path: Path) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "s4_short.db")
    try:
        assert (await _decide(db, exec_id)).allowed
        async with db.session_factory() as s:
            result = await _fence_service(s, authority_s=1010.0).fence_and_start(
                execution_id=exec_id, actor="t"
            )
        assert result.permitted
        assert result.evaluation.container_timeout_seconds == 10
        (fence,) = _rows(
            _db_file(tmp_path, "s4_short.db"),
            "SELECT authority_valid_until_boot_ns a FROM execution_launch_decisions "
            "WHERE stage='fence'",
        )
        assert fence["a"] == 1010 * SECOND
    finally:
        await db.dispose()
    db, _, _, _, exec_id = await _claimed(tmp_path, "s4_ext.db")
    try:
        assert (await _decide(db, exec_id)).allowed
        async with db.session_factory() as s:
            result = await _fence_service(s, authority_s=99999.0).fence_and_start(
                execution_id=exec_id, actor="t"
            )
        assert result.permitted
        (fence,) = _rows(
            _db_file(tmp_path, "s4_ext.db"),
            "SELECT authority_valid_until_boot_ns a FROM execution_launch_decisions "
            "WHERE stage='fence'",
        )
        assert fence["a"] == 5000 * SECOND  # the extension was ignored
    finally:
        await db.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "what", ["stop_latch", "expired_authority", "class_removed", "expired_snapshot"]
)
async def test_a_live_change_after_prelaunch_denies_and_fails_in_one_transaction(
    tmp_path: Path, what: str
) -> None:
    db, _, _, runtime, exec_id = await _claimed(tmp_path, f"s4_{what}.db")
    path = _db_file(tmp_path, f"s4_{what}.db")
    try:
        assert (await _decide(db, exec_id)).allowed  # a trigger-valid, authorizing prelaunch row
        conn = sqlite3.connect(path)
        authority_s: float | None = 5000.0
        if what == "stop_latch":
            conn.execute("INSERT OR REPLACE INTO control_state (id, stop_latched) VALUES (1, 1)")
        elif what == "expired_authority":
            authority_s = 999.0
        elif what == "class_removed":
            conn.execute("UPDATE engagements SET permitted_execution_classes_json='[]'")
        else:
            conn.execute(
                "INSERT INTO audit_events (id, schema_version, event_type, actor, source, "
                "resource_type, resource_id, outcome, metadata_json, occurred_at) "
                "SELECT ?, 1, 'policy.checkpoint_pin_expired_post_commit', 't', 't', "
                "'policy_snapshot', policy_snapshot_id, 'info', '{}', '2026-12-24' "
                "FROM execution_launch_decisions WHERE stage='prelaunch'",
                (str(uuid4()),),
            )
        conn.commit()
        conn.close()
        async with db.session_factory() as s:
            result = await _fence_service(s, authority_s=authority_s).fence_and_start(
                execution_id=exec_id, actor="t"
            )
        assert not result.permitted and result.failed is not None
        assert result.failed.status is ExecutionStatus.FAILED
        (fence,) = _rows(
            path,
            "SELECT outcome, reason_codes_json FROM execution_launch_decisions WHERE stage='fence'",
        )
        assert fence["outcome"] == "denied" and json.loads(fence["reason_codes_json"])
        (row,) = _rows(path, "SELECT status, launch_decision_id FROM assessment_executions")
        assert (row["status"], row["launch_decision_id"]) == ("failed", None)
        events = {
            r["event_type"]
            for r in _rows(path, "SELECT event_type FROM audit_events WHERE resource_id=?", exec_id)
        }
        assert {"execution.launch_denied", "execution.failed"} <= events
        assert runtime.run_requests == []
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_fence_without_an_authorizing_prelaunch_fails_without_a_decision(
    tmp_path: Path,
) -> None:
    db, _, _, runtime, exec_id = await _claimed(tmp_path, "s4_noprior.db")
    try:
        async with db.session_factory() as s:
            result = await _fence_service(s).fence_and_start(execution_id=exec_id, actor="t")
        assert not result.permitted and result.failed is not None
        path = _db_file(tmp_path, "s4_noprior.db")
        assert _rows(path, "SELECT 1 FROM execution_launch_decisions") == []
        assert _rows(path, "SELECT status FROM assessment_executions")[0]["status"] == "failed"
        assert runtime.run_requests == []
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_fence_reports_a_lost_race_when_the_row_is_no_longer_preparing(
    tmp_path: Path,
) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "s4_race.db")
    try:
        assert (await _decide(db, exec_id)).allowed
        conn = sqlite3.connect(_db_file(tmp_path, "s4_race.db"))
        conn.execute(
            "UPDATE assessment_executions SET status='cancelling', "
            "cancellation_requested_at='2026-12-24 00:00:00', cleanup_status='pending'"
        )
        conn.commit()
        conn.close()
        async with db.session_factory() as s:
            result = await _fence_service(s).fence_and_start(execution_id=exec_id, actor="t")
        assert result.not_preparing and not result.permitted and result.failed is None
        assert [
            r["stage"]
            for r in _rows(
                _db_file(tmp_path, "s4_race.db"), "SELECT stage FROM execution_launch_decisions"
            )
        ] == ["prelaunch"]
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_the_repository_refuses_running_without_a_decision(tmp_path: Path) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "s4_repo.db")
    try:
        async with db.session_factory() as s:
            repo = SQLAlchemyExecutionRepository(s)
            for kwargs in ({}, {"launch_decision_id": str(uuid4())}):
                if kwargs:
                    # An unrelated id passes the repository guard and meets the database.
                    with pytest.raises(Exception, match=r"launch decision|Integrity|integrity"):
                        await repo.transition_status(
                            exec_id,
                            expected_status=ExecutionStatus.PREPARING,
                            target_status=ExecutionStatus.RUNNING,
                            updated_at=BASE_NOW,
                            **kwargs,
                        )
                else:
                    with pytest.raises(ValidationAppError, match="fence"):
                        await repo.transition_status(
                            exec_id,
                            expected_status=ExecutionStatus.PREPARING,
                            target_status=ExecutionStatus.RUNNING,
                            updated_at=BASE_NOW,
                        )
            with pytest.raises(ValidationAppError, match="only by PREPARING -> RUNNING"):
                await repo.transition_status(
                    exec_id,
                    expected_status=ExecutionStatus.PREPARING,
                    target_status=ExecutionStatus.FAILED,
                    updated_at=BASE_NOW,
                    finished_at=BASE_NOW,
                    launch_decision_id=str(uuid4()),
                )
    finally:
        await db.dispose()


# --- database triggers ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fence_row_triggers_enforce_non_widening_and_the_launch_binding(
    tmp_path: Path,
) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "s4_trg.db")
    path = _db_file(tmp_path, "s4_trg.db")
    try:
        assert (await _decide(db, exec_id)).allowed
        prelaunch = _decision_row(path, exec_id)
        spec_text = canonical_json({"final": "spec"})
        spec_hash = sha256_hex(spec_text)
        artifact = dict(_rows(path, "SELECT * FROM execution_launch_artifacts")[0])
        artifact.update(
            id=str(uuid4()), kind="final_spec", canonical_json=spec_text, sha256=spec_hash
        )

        def fence(**over: object) -> dict[str, object]:
            row = dict(prelaunch)
            row.update(
                id=str(uuid4()),
                stage="fence",
                outcome="launch_permitted",
                provision_decision_id=prelaunch["id"],
                final_spec_hash=spec_hash,
            )
            row.update(over)
            return row

        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        _insert(conn, "execution_launch_artifacts", artifact)
        conn.commit()

        widened = {
            "authority_valid_until_boot_ns": prelaunch["authority_valid_until_boot_ns"] + 1,
            "engagement_permitted_classes_json": json.dumps(["real", "simulation"]),
            "lifetime_deadline_boot_ns": prelaunch["lifetime_deadline_boot_ns"] + 1,
            "pins_valid_until_boot_ns": 5,
            "pinned_target_set_hash": "a" * 64,
            "run_id": str(uuid4()),
            "policy_snapshot_id": str(uuid4()),
            "deployment_fingerprint": "0" * 64,
            "controls_manifest_hash": "0" * 64,
            "boot_id": "other-boot",
            "provision_request_hash": "0" * 64,
            "envelope_hash": "0" * 64,
            "resource_requirements_hash": "0" * 64,
            "hostname_scope_basis": "not_enforced",
            "adapter_version": "9.9.9",
            "daemon_id": "someone-else",
            "provision_decision_id": str(uuid4()),
            "engagement_permitted_classes_json ": json.dumps([]),
        }
        for field, value in widened.items():
            field = field.strip()
            with pytest.raises(
                sqlite3.IntegrityError,
                match=r"must not widen|must match its preparing|snapshot must belong|"
                r"authorizing prelaunch|stored final spec",
            ):
                _insert(conn, "execution_launch_decisions", fence(**{field: value}))
            conn.rollback()
        # No stored final spec for this hash, or none at all.
        for over in ({"final_spec_hash": "b" * 64}, {"final_spec_hash": None}):
            with pytest.raises(sqlite3.IntegrityError, match="stored final spec"):
                _insert(conn, "execution_launch_decisions", fence(**over))
            conn.rollback()
        # A narrower authority and class set is accepted, so each rejection above was the rule.
        good = fence(
            authority_valid_until_boot_ns=prelaunch["authority_valid_until_boot_ns"] - 1,
        )
        _insert(conn, "execution_launch_decisions", good)
        conn.commit()

        # Running requires this decision, bound in the same UPDATE.
        for sql, params, message in (
            ("UPDATE assessment_executions SET status='running'", (), "Running requires"),
            (
                "UPDATE assessment_executions SET status='running', launch_decision_id=?",
                (prelaunch["id"],),
                "Running requires",
            ),
            (
                "UPDATE assessment_executions SET launch_decision_id=?",
                (good["id"],),
                "Running requires",
            ),
        ):
            with pytest.raises(sqlite3.IntegrityError, match=message):
                conn.execute(sql, params)
            conn.rollback()
        conn.execute(
            "UPDATE assessment_executions SET status='running', launch_decision_id=?, "
            "started_at='2026-12-24 00:00:00', container_id='cs'",
            (good["id"],),
        )
        conn.commit()
        # The binding can never change afterwards.
        for value in (None, prelaunch["id"], str(uuid4())):
            with pytest.raises(sqlite3.IntegrityError, match="Running requires"):
                conn.execute("UPDATE assessment_executions SET launch_decision_id=?", (value,))
            conn.rollback()
        conn.commit()
        conn.close()
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_launch_binding_is_unique_per_decision(
    tmp_path: Path,
) -> None:
    from sqlalchemy import text

    from tests.launch_helpers import seed_fence_decision

    db, _, _, _, exec_id = await _claimed(tmp_path, "s4_one.db")
    try:
        async with db.session_factory() as s:
            ld = await seed_fence_decision(s, exec_id)
            await s.execute(
                text(
                    "UPDATE assessment_executions SET status='running', launch_decision_id=:ld "
                    "WHERE id=:i"
                ),
                {"ld": ld, "i": exec_id},
            )
            await s.commit()

        conn = sqlite3.connect(_db_file(tmp_path, "s4_one.db"))
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        assert "uq_assessment_executions_launch_decision" in names
        conn.close()
    finally:
        await db.dispose()


# --- worker end to end ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_worker_runs_through_the_fence_and_hands_the_runtime_a_valid_permit(
    tmp_path: Path,
) -> None:
    from app.services.evidence_store import LocalEvidenceStore
    from app.services.execution_worker import LocalExecutionWorker
    from tests.test_launch_decisions_stage3 import _FakeContainerRuntime, _make_env, _seed_and_queue
    from tests.test_scanning_engine import BASE_NOW as NOW

    db, dns, _ = await _make_env(tmp_path, "s4_worker.db")
    try:
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, dns)
        runtime = _FakeContainerRuntime()
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=runtime,
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="w-s4",
            now_fn=lambda: NOW,
            monotonic_fn=lambda: 100.0,
        )
        assert await worker.claim_next_queued() is not None
        final = await worker.execute_claimed(exec_id)
        assert final.status is ExecutionStatus.COMPLETED
        (request,) = runtime.run_requests
        assert request.permit is not None
        assert request.permit.execution_id == exec_id
        path = _db_file(tmp_path, "s4_worker.db")
        (row,) = _rows(path, "SELECT launch_decision_id FROM assessment_executions")
        assert row["launch_decision_id"] == request.permit.fence_decision_id
        (spec,) = _rows(
            path, "SELECT sha256 FROM execution_launch_artifacts WHERE kind='final_spec'"
        )
        assert request.permit.final_spec_hash == spec["sha256"]
        assert request.timeout_seconds <= request.permit.timeout_seconds
    finally:
        await db.dispose()


# --- migration 0023 ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_0023_downgrade_refuses_with_fence_evidence_and_roundtrips_when_empty(
    tmp_path: Path,
) -> None:
    from app.core.database_guard import DatabaseGuardError

    fresh = tmp_path / "s4_fresh.db"
    cfg = _alembic_config(f"sqlite+aiosqlite:///{fresh}")
    await asyncio.to_thread(command.upgrade, cfg, "head")
    names = {r[0] for r in _rows(fresh, "SELECT name FROM sqlite_master")}
    assert {
        "uq_assessment_executions_launch_decision",
        "trg_executions_launch_binding_update",
        "trg_launch_decisions_fence_not_wider_insert",
    } <= names
    assert "trg_launch_decisions_no_launch_permitted_insert" not in names
    cols = {r["name"] for r in _rows(fresh, "PRAGMA table_info(assessment_executions)")}
    assert "launch_decision_id" in cols
    await asyncio.to_thread(command.downgrade, cfg, "20261224_0022")
    names = {r[0] for r in _rows(fresh, "SELECT name FROM sqlite_master")}
    assert "trg_executions_launch_binding_update" not in names
    assert "trg_launch_decisions_no_launch_permitted_insert" in names  # the placeholder returns
    cols = {r["name"] for r in _rows(fresh, "PRAGMA table_info(assessment_executions)")}
    assert "launch_decision_id" not in cols
    await asyncio.to_thread(command.upgrade, cfg, "head")

    db, _, _, _, exec_id = await _claimed(tmp_path, "s4_down.db")
    dcfg = _alembic_config(f"sqlite+aiosqlite:///{tmp_path / 's4_down.db'}")
    try:
        assert (await _decide(db, exec_id)).allowed
        async with db.session_factory() as s:
            assert (
                await _fence_service(s).fence_and_start(execution_id=exec_id, actor="t")
            ).permitted
    finally:
        await db.dispose()
    conn = sqlite3.connect(tmp_path / "s4_down.db")
    for (trigger,) in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN "
        "('execution_cleanup_tasks')"
    ).fetchall():
        conn.execute(f"DROP TRIGGER {trigger}")  # temp DB only: isolate the 0023 refusal
    conn.execute("UPDATE execution_cleanup_tasks SET state='verified'")
    conn.execute("DROP TRIGGER trg_executions_class_immutable_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_executions_immutable_and_transitions_update")
    conn.execute(
        "UPDATE assessment_executions SET status='failed', cleanup_status='verified', "
        "finished_at=created_at"
    )
    conn.commit()
    conn.close()
    with pytest.raises(DatabaseGuardError, match="fence decisions or launch bindings"):
        await asyncio.to_thread(command.downgrade, dcfg, "20261224_0022")


@pytest.mark.asyncio
async def test_a_database_refusal_during_the_fence_is_a_recorded_failure_not_a_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.exceptions import ConflictError

    db, _, _, runtime, exec_id = await _claimed(tmp_path, "s4_conflict.db")
    try:
        assert (await _decide(db, exec_id)).allowed

        async def refuse(*_a: object, **_k: object) -> None:
            raise ConflictError("Execution status transition violated a database invariant.")

        monkeypatch.setattr(SQLAlchemyExecutionRepository, "transition_status", refuse)
        async with db.session_factory() as s:
            result = await _fence_service(s).fence_and_start(execution_id=exec_id, actor="t")
        assert result.record_failed and not result.permitted
        path = _db_file(tmp_path, "s4_conflict.db")
        # Nothing was committed: no fence decision, no final spec, still preparing, not bound.
        assert _rows(path, "SELECT 1 FROM execution_launch_decisions WHERE stage='fence'") == []
        assert _rows(path, "SELECT 1 FROM execution_launch_artifacts WHERE kind='final_spec'") == []
        (row,) = _rows(path, "SELECT status, launch_decision_id FROM assessment_executions")
        assert (row["status"], row["launch_decision_id"]) == ("preparing", None)
        assert runtime.run_requests == []
    finally:
        await db.dispose()
