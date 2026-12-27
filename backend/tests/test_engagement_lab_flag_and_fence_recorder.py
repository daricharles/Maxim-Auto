"""Migration 0026 (engagement lab flag), its owner-only route and the durable fence recorder.

Temporary databases only. The recorder tests turn a simulation prelaunch row into a ``real``-shaped
one *on a throw-away database* (the production class is immutable and ``real`` stays denied); that
is the only way to exercise the append-only triggers a real permit would meet.
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from alembic import command

from app.core.database_guard import DatabaseGuardError
from app.core.exceptions import ConflictError, NotFoundError
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.services.audit_service import AuditService
from app.services.engagement_service import EngagementService
from app.services.real_launch.fence_recorder import SqlFenceRecorder, SqlLabFlagReader
from app.services.real_launch.final_spec import HostBinding, RealFinalLaunchSpec
from app.services.real_launch.launch_record import FenceNotRecorded
from tests.test_launch_decisions_stage3 import _claimed, _db_file, _decide, _rows
from tests.test_scanning_engine import _alembic_config

ATTESTED = "operator_attested_lab"


def _exec(path: Path, sql: str, *params: Any) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


# -- migration 0026 -------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_new_engagements_default_to_not_lab_and_triggers_lock_the_flag(
    tmp_path: Path,
) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "lab_default.db")
    try:
        path = _db_file(tmp_path, "lab_default.db")
        (e,) = _rows(path, "SELECT id, status, lab_host_attested FROM engagements")
        assert e["lab_host_attested"] == 0
        # Not a draft: the flag cannot be turned on.
        with pytest.raises(sqlite3.IntegrityError, match="locked"):
            _exec(path, "UPDATE engagements SET lab_host_attested = 1")
    finally:
        await db.dispose()
    del exec_id


async def _fresh_db(tmp_path: Path, name: str) -> tuple[Path, Any]:
    path = tmp_path / name
    cfg = _alembic_config(f"sqlite+aiosqlite:///{path}")
    await asyncio.to_thread(command.upgrade, cfg, "head")
    return path, cfg


def _engagement(path: Path, status: str = "draft", flag: int = 0, eid: str = "e1") -> None:
    _exec(
        path,
        "INSERT INTO engagements (id, name, status, lab_host_attested, created_at, updated_at) "
        "VALUES (?, 'n', ?, ?, '2026-12-27', '2026-12-27')",
        eid,
        status,
        flag,
    )


@pytest.mark.asyncio
async def test_flag_can_be_set_on_a_draft_but_not_on_insert_of_an_active_engagement(
    tmp_path: Path,
) -> None:
    path, _ = await _fresh_db(tmp_path, "m26a.db")
    _engagement(path, "draft", 1, "e-draft")
    _engagement(path, "draft", 0, "e-draft0")
    _exec(path, "UPDATE engagements SET lab_host_attested = 1 WHERE id = 'e-draft0'")
    _exec(path, "UPDATE engagements SET lab_host_attested = 0 WHERE id = 'e-draft0'")
    with pytest.raises(sqlite3.IntegrityError, match="draft"):
        _engagement(path, "active", 1, "e-active")
    _engagement(path, "active", 0, "e-active0")
    with pytest.raises(sqlite3.IntegrityError, match="locked"):
        _exec(path, "UPDATE engagements SET lab_host_attested = 1 WHERE id = 'e-active0'")
    with pytest.raises(sqlite3.IntegrityError, match="0 or 1"):
        _engagement(path, "draft", 5, "e-bad")


@pytest.mark.asyncio
async def test_flag_is_frozen_once_the_engagement_leaves_draft_even_if_set(tmp_path: Path) -> None:
    path, _ = await _fresh_db(tmp_path, "m26b.db")
    _engagement(path, "draft", 1, "e1")
    _exec(path, "UPDATE engagements SET status = 'active' WHERE id = 'e1'")
    with pytest.raises(sqlite3.IntegrityError, match="locked"):
        _exec(path, "UPDATE engagements SET lab_host_attested = 0 WHERE id = 'e1'")
    # Clearing and activating in one statement is refused too.
    _engagement(path, "draft", 1, "e2")
    with pytest.raises(sqlite3.IntegrityError, match="locked"):
        _exec(path, "UPDATE engagements SET lab_host_attested = 0, status = 'active' WHERE id='e2'")


@pytest.mark.asyncio
async def test_downgrade_refuses_while_any_engagement_is_flagged_and_roundtrips_when_not(
    tmp_path: Path,
) -> None:
    path, cfg = await _fresh_db(tmp_path, "m26c.db")
    _engagement(path, "draft", 1, "e1")
    with pytest.raises(DatabaseGuardError, match="lab flag"):
        await asyncio.to_thread(command.downgrade, cfg, "20261224_0025")
    _exec(path, "UPDATE engagements SET lab_host_attested = 0 WHERE id = 'e1'")
    _exec(path, "DELETE FROM engagements")
    await asyncio.to_thread(command.downgrade, cfg, "20261224_0025")
    cols = {r["name"] for r in _rows(path, "PRAGMA table_info(engagements)")}
    assert "lab_host_attested" not in cols
    await asyncio.to_thread(command.upgrade, cfg, "head")
    cols = {r["name"] for r in _rows(path, "PRAGMA table_info(engagements)")}
    assert "lab_host_attested" in cols


# -- service and route ----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_service_sets_the_flag_only_on_a_draft_and_audits_it(tmp_path: Path) -> None:
    db, _, _, _, _ = await _claimed(tmp_path, "svc_flag.db")
    path = _db_file(tmp_path, "svc_flag.db")
    try:
        _exec(path, "UPDATE engagements SET status = 'draft'")
        async with db.session_factory() as s:
            svc = EngagementService(
                SQLAlchemyEngagementRepository(s), AuditService.__new__(AuditService)
            )
            del svc
        from app.repositories.audit_repository import SQLAlchemyAuditRepository

        async with db.session_factory() as s:
            svc = EngagementService(
                SQLAlchemyEngagementRepository(s),
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
            )
            eid = _rows(path, "SELECT id FROM engagements")[0]["id"]
            rec = await svc.set_lab_host_attested(eid, value=True)
            assert rec.lab_host_attested is True
            assert (await svc.set_lab_host_attested(eid, value=True)).lab_host_attested is True
            with pytest.raises(NotFoundError):
                await svc.set_lab_host_attested("missing", value=True)
        events = _rows(
            path,
            "SELECT metadata_json FROM audit_events WHERE event_type = ?",
            "policy.engagement_lab_flag_updated",
        )
        assert len(events) == 1 and "operator_attested_lab (unverified)" in events[0][0]
        assert await SqlLabFlagReader(db.session_factory).read(eid) is True
        assert await SqlLabFlagReader(db.session_factory).read("missing") is None
        # Once active (or used) the service refuses, and so would the trigger.
        _exec(path, "UPDATE engagements SET status = 'active'")
        async with db.session_factory() as s:
            svc = EngagementService(SQLAlchemyEngagementRepository(s))
            with pytest.raises(ConflictError):
                await svc.set_lab_host_attested(eid, value=False)
    finally:
        await db.dispose()


def test_the_lab_flag_is_not_reachable_through_generic_updates() -> None:
    from app.schemas.policy import EngagementPolicySettingsUpdate

    assert "lab_host_attested" not in EngagementPolicySettingsUpdate.model_fields
    with pytest.raises(ValueError):
        EngagementPolicySettingsUpdate.model_validate({"lab_host_attested": True})


@pytest.mark.asyncio
async def test_the_route_is_registered_behind_the_api_token_and_is_strict() -> None:
    from app.api.v1.endpoints.policy import router
    from app.schemas.policy import EngagementLabFlagUpdate

    paths = {(m, r.path) for r in router.routes for m in getattr(r, "methods", ())}
    assert ("PUT", "/engagements/{engagement_id}/lab-flag") in paths
    assert ("GET", "/engagements/{engagement_id}/lab-flag") in paths
    with pytest.raises(ValueError):
        EngagementLabFlagUpdate.model_validate({"lab_host_attested": "yes"})
    with pytest.raises(ValueError):
        EngagementLabFlagUpdate.model_validate({"lab_host_attested": True, "x": 1})


# -- the durable fence recorder -------------------------------------------------------------------


async def _real_shaped(
    tmp_path: Path, name: str, *, flag: int
) -> tuple[Any, Path, str, RealFinalLaunchSpec]:
    """A preparing execution plus authorizing prelaunch row reshaped to ``real`` (temp DB only)."""
    db, _, _, _, exec_id = await _claimed(tmp_path, name)
    result = await _decide(db, exec_id)
    assert result.allowed
    path = _db_file(tmp_path, name)
    conn = sqlite3.connect(path)
    for trg in (
        "trg_executions_class_immutable_update",
        "trg_launch_decisions_append_only_update",
        "trg_engagements_lab_flag_locked_update",
    ):
        conn.execute(f"DROP TRIGGER {trg}")
    conn.execute("UPDATE assessment_executions SET execution_class='real'")
    conn.execute(
        "UPDATE execution_launch_decisions SET execution_class='real', "
        'engagement_permitted_classes_json=\'["simulation","real"]\''
    )
    conn.execute("UPDATE engagements SET lab_host_attested = ?", (flag,))
    conn.commit()
    row = conn.execute("SELECT * FROM execution_launch_decisions").fetchone()
    cols = [c[0] for c in conn.execute("SELECT * FROM execution_launch_decisions").description]
    conn.close()
    d = dict(zip(cols, row, strict=True))
    spec = RealFinalLaunchSpec(
        request_hash=d["provision_request_hash"],
        envelope_hash=d["envelope_hash"],
        broker_request_hash="b" * 64,
        broker_envelope_hash="c" * 64,
        provision_receipt_hash="r" * 64,
        execution_id=exec_id,
        execution_class=ExecutionClass.REAL,
        adapter_id=d["adapter_id"],
        adapter_version=d["adapter_version"],
        network_mode=RecordedNetworkMode(d["network_mode"]),
        runtime_kind=d["runtime_kind"],
        daemon_id=d["daemon_id"],
        boot_id=d["boot_id"],
        slot_bindings=(),
        entry_bindings=(),
        mounts=(),
        timeout_seconds=60,
        effective_deadline_boot_ns=1,
        host=HostBinding(ATTESTED, "d" * 64, True),
    )
    return db, path, exec_id, spec


async def _record(db: Any, spec: RealFinalLaunchSpec, **over: Any) -> Any:
    kw: dict[str, Any] = {
        "provision_request_hash": "b" * 64,
        "provision_receipt_hash": "r" * 64,
        "reaper_intent_ack_id": "ack-1",
    }
    kw.update(over)
    return await SqlFenceRecorder(db.session_factory).record_permitted(spec, **kw)


@pytest.mark.asyncio
async def test_a_permitted_fence_is_recorded_atomically_and_is_one_shot(tmp_path: Path) -> None:
    db, path, exec_id, spec = await _real_shaped(tmp_path, "rec_ok.db", flag=1)
    try:
        ref = await _record(db, spec)
        assert ref.execution_id == exec_id and ref.final_spec_hash == spec.final_spec_hash
        assert ref.provision_request_hash == "b" * 64 and ref.provision_receipt_hash == "r" * 64
        (fence,) = _rows(path, "SELECT * FROM execution_launch_decisions WHERE stage = 'fence'")
        assert fence["outcome"] == "launch_permitted" and fence["id"] == ref.decision_id
        assert (
            fence["reaper_intent_ack_id"] == "ack-1" and fence["provision_receipt_hash"] == "r" * 64
        )
        (art,) = _rows(path, "SELECT * FROM execution_launch_artifacts WHERE kind = 'final_spec'")
        assert art["sha256"] == spec.final_spec_hash and art["canonical_json"] == spec.canonical()
        events = _rows(
            path,
            "SELECT metadata_json FROM audit_events WHERE event_type = ?",
            "execution.fence_recorded",
        )
        assert len(events) == 1 and '"allows_execution": false' in events[0][0]
        # It records a decision, never a launch: the execution is still preparing.
        (state,) = _rows(path, "SELECT status, allows_execution FROM assessment_executions")
        assert (state["status"], state["allows_execution"]) == ("preparing", 0)
        # One shot per (execution, stage); the second attempt is refused and adds nothing.
        with pytest.raises(FenceNotRecorded, match="database_refused"):
            await _record(db, spec)
        assert len(_rows(path, "SELECT 1 FROM execution_launch_decisions WHERE stage='fence'")) == 1
        assert (
            len(_rows(path, "SELECT 1 FROM execution_launch_artifacts WHERE kind='final_spec'"))
            == 1
        )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_denied_fence_row_consumes_the_slot(tmp_path: Path) -> None:
    db, path, _, spec = await _real_shaped(tmp_path, "rec_denied.db", flag=1)
    try:
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        prior = dict(conn.execute("SELECT * FROM execution_launch_decisions").fetchone())
        prior.update(
            id="deny-1",
            stage="fence",
            outcome="denied",
            provision_decision_id=prior["id"],
            reason_codes_json='["x"]',
        )
        cols = ", ".join(prior)
        marks = ", ".join("?" * len(prior))
        conn.execute(
            f"INSERT INTO execution_launch_decisions ({cols}) VALUES ({marks})",  # noqa: S608
            tuple(prior.values()),
        )
        conn.commit()
        conn.close()
        with pytest.raises(FenceNotRecorded, match="database_refused"):
            await _record(db, spec)
        assert (
            len(_rows(path, "SELECT 1 FROM execution_launch_artifacts WHERE kind='final_spec'"))
            == 0
        )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_refusals_leave_nothing_behind(tmp_path: Path) -> None:
    db, path, _, spec = await _real_shaped(tmp_path, "rec_refuse.db", flag=0)
    try:
        with pytest.raises(FenceNotRecorded, match="lab_flag_not_set"):
            await _record(db, spec)
        _exec(path, "UPDATE engagements SET lab_host_attested = 1")
        with pytest.raises(FenceNotRecorded, match="receipt_or_ack_missing"):
            await _record(db, spec, reaper_intent_ack_id="")
        with pytest.raises(FenceNotRecorded, match="receipt_hash_mismatch"):
            await _record(db, spec, provision_receipt_hash="9" * 64)
        import dataclasses

        for over in (
            {"request_hash": "0" * 64},
            {"daemon_id": "other"},
            {"boot_id": "other"},
            {"adapter_version": "9.9.9"},
        ):
            with pytest.raises(FenceNotRecorded, match="prelaunch_decision_disagrees"):
                await _record(db, dataclasses.replace(spec, **over))
        with pytest.raises(FenceNotRecorded, match="lab_flag_not_set"):
            await _record(
                db, dataclasses.replace(spec, host=HostBinding(ATTESTED, "d" * 64, False))
            )
        with pytest.raises(FenceNotRecorded, match="execution_not_real"):
            await _record(db, dataclasses.replace(spec, execution_id="nope"))
        assert _rows(path, "SELECT 1 FROM execution_launch_decisions WHERE stage='fence'") == []
        assert _rows(path, "SELECT 1 FROM execution_launch_artifacts WHERE kind='final_spec'") == []
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_simulation_execution_is_never_recorded_here(tmp_path: Path) -> None:
    db, _, exec_id, spec = await _real_shaped(tmp_path, "rec_sim.db", flag=1)
    path = _db_file(tmp_path, "rec_sim.db")
    try:
        _exec(path, "UPDATE assessment_executions SET execution_class='simulation'")
        with pytest.raises(FenceNotRecorded, match="execution_not_real"):
            await _record(db, spec)
    finally:
        await db.dispose()
    del exec_id


@pytest.mark.asyncio
async def test_a_widening_row_is_refused_by_the_trigger_and_rolled_back(tmp_path: Path) -> None:
    db, path, _, spec = await _real_shaped(tmp_path, "rec_wide.db", flag=1)
    try:
        # The prelaunch row no longer permits `real`: the not-wider trigger must abort the insert.
        _exec(
            path,
            "UPDATE engagements SET lab_host_attested = 1",
        )
        conn = sqlite3.connect(path)
        conn.execute("DROP TRIGGER IF EXISTS trg_launch_decisions_append_only_update")
        conn.execute(
            "UPDATE execution_launch_decisions "
            "SET engagement_permitted_classes_json='[\"simulation\"]'"
        )
        conn.commit()
        conn.close()
        with pytest.raises(FenceNotRecorded, match="database_refused"):
            await _record(db, spec)
        assert _rows(path, "SELECT 1 FROM execution_launch_artifacts WHERE kind='final_spec'") == []
    finally:
        await db.dispose()
