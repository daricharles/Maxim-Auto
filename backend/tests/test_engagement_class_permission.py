"""ADR-020 section 28: the engagement owner's opt-in for `real`, and the read-only decision list.

Temporary databases only; no host, no Docker, no network, no flag is flipped.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.execution_adapters import HTTP_PROBE_ADAPTER_VERSION, HTTP_PROBE_TOOL_ID
from app.domain.execution_classification import (
    REASON_NOT_PERMITTED_BY_ENGAGEMENT,
    ExecutionClass,
    ExecutionCreationDeniedError,
)
from app.schemas.launch_decisions import LaunchDecisionRead
from app.services.engagement_class_permission_service import (
    REAL_NETWORK_WARNING,
    EngagementClassPermissionService,
)
from app.services.execution_eligibility import load_engagement_permitted_classes
from tests.test_launch_decisions_stage3 import _claimed, _decide
from tests.test_run_lifecycle_integrity import (
    _build_run_service,
    _make_env,
    _seed_clean_assessment,
)

MISSING = "99999999-9999-4999-8999-999999999999"


async def _engagement(api: AsyncClient) -> str:
    made = await api.post("/api/v1/engagements", json={"name": "Lab"})
    assert made.status_code == 201
    return str(made.json()["id"])


def _url(eid: str) -> str:
    return f"/api/v1/engagements/{eid}/permitted-execution-classes"


# -- the API --


@pytest.mark.asyncio
async def test_the_default_is_simulation_only(api_client: AsyncClient) -> None:
    eid = await _engagement(api_client)
    got = await api_client.get(_url(eid))
    assert got.status_code == 200
    body = got.json()
    assert body["classes"] == ["simulation"] and body["real_permitted"] is False
    assert body["warning"] == REAL_NETWORK_WARNING


@pytest.mark.asyncio
async def test_permitting_real_needs_explicit_confirmation_and_is_audited(
    api_client: AsyncClient, db_session: AsyncSession
) -> None:
    eid = await _engagement(api_client)
    refused = await api_client.put(_url(eid), json={"classes": ["simulation", "real"]})
    assert refused.status_code in (400, 422)
    assert (await api_client.get(_url(eid))).json()["classes"] == ["simulation"]  # unchanged

    done = await api_client.put(
        _url(eid), json={"classes": ["simulation", "real"], "confirm_real_network_actions": True}
    )
    assert done.status_code == 200 and done.json()["real_permitted"] is True
    # idempotent: the same request again changes and audits nothing
    again = await api_client.put(
        _url(eid), json={"classes": ["simulation", "real"], "confirm_real_network_actions": True}
    )
    assert again.status_code == 200

    # withdrawing needs no confirmation
    back = await api_client.put(_url(eid), json={"classes": ["simulation"]})
    assert back.status_code == 200 and back.json()["classes"] == ["simulation"]

    rows = (
        await db_session.execute(
            text(
                "SELECT event_type, metadata_json FROM audit_events "
                "WHERE event_type LIKE 'engagement.permitted_classes%' ORDER BY rowid"
            )
        )
    ).all()
    assert [r[0] for r in rows] == [
        "engagement.permitted_classes_changed",
        "engagement.permitted_classes_changed",
    ]
    assert '"after": ["simulation", "real"]' in rows[0][1] or "real" in rows[0][1]
    assert "evidence" not in "".join(str(r[1]) for r in rows)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "classes",
    [
        ["unclassified", "simulation"],
        ["simulation", "simulation"],
        ["real"],  # simulation is always present
        ["simulation", "bogus"],
        ["simulation", "REAL"],
        ["simulation", 1],
        [],
        ["simulation", "real", "unclassified", "x", "y"],
    ],
)
async def test_only_the_closed_class_set_is_accepted(
    api_client: AsyncClient, classes: list[Any]
) -> None:
    eid = await _engagement(api_client)
    res = await api_client.put(
        _url(eid), json={"classes": classes, "confirm_real_network_actions": True}
    )
    assert res.status_code in (400, 422), res.text
    assert (await api_client.get(_url(eid))).json()["classes"] == ["simulation"]


@pytest.mark.asyncio
async def test_unknown_fields_and_unknown_engagements_are_refused(api_client: AsyncClient) -> None:
    eid = await _engagement(api_client)
    extra = await api_client.put(_url(eid), json={"classes": ["simulation"], "surprise": 1})
    assert extra.status_code == 422
    assert (await api_client.get(_url(MISSING))).status_code == 404
    assert (
        await api_client.put(_url(MISSING), json={"classes": ["simulation"]})
    ).status_code == 404


@pytest.mark.asyncio
async def test_a_launch_decision_list_for_an_unknown_execution_is_not_found(
    api_client: AsyncClient,
) -> None:
    res = await api_client.get(f"/api/v1/executions/{MISSING}/launch-decisions")
    assert res.status_code == 404


# -- the service against real execution rows --


@pytest.mark.asyncio
async def test_a_change_is_refused_and_audited_while_a_run_is_in_flight(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "perm_active.db")
    try:
        _aid, eid, _tid = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            await s.execute(
                text("UPDATE engagements SET permitted_execution_classes_json=:v"),
                {"v": '["simulation"]'},
            )
            await s.commit()
        conn = sqlite3.connect(tmp_path / "perm_active.db")
        for trigger in (
            "trg_assessment_executions_run_slot_insert",
            "trg_executions_matches_assessment_and_snap_a",
            "trg_executions_runtime_invariants_insert",
            "trg_executions_snap_b_belongs_to_context",
        ):
            conn.execute(f"DROP TRIGGER {trigger}")
        conn.execute(
            "INSERT INTO assessment_executions (execution_class, network_mode, id, assessment_id, "
            "engagement_id, target_id, attempt_number, checkpoint_a_snapshot_id, "
            "checkpoint_b_snapshot_id, checkpoint_b_outcome, checkpoint_b_reason_codes_json, "
            "tool_id, tool_version, tool_config_json, status, created_at, updated_at) VALUES "
            "('simulation', 'none', 'inflight', 'a', ?, 't', 1, 's', 's', 'allow', '[]', 'mock', "
            "'1', '{}', 'running', '2026-12-20', '2026-12-20')",
            (eid,),
        )
        conn.commit()
        conn.close()
        from app.repositories.audit_repository import SQLAlchemyAuditRepository
        from app.services.audit_service import AuditService

        async with db.session_factory() as s:
            service = EngagementClassPermissionService(
                s, AuditService(SQLAlchemyAuditRepository(s))
            )
            from app.core.exceptions import ConflictError

            with pytest.raises(ConflictError) as exc:
                await service.set(eid, ["simulation", "real"], confirm_real_network_actions=True)
            assert exc.value.code == "engagement_has_active_run"
        async with db.session_factory() as s:
            stored = (
                await s.execute(text("SELECT permitted_execution_classes_json FROM engagements"))
            ).scalar_one()
            denied = (
                await s.execute(
                    text(
                        "SELECT COUNT(*) FROM audit_events "
                        "WHERE event_type='engagement.permitted_classes_change_denied'"
                    )
                )
            ).scalar_one()
        assert stored == '["simulation"]' and denied == 1
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_withdrawal_takes_effect_before_the_next_creation_and_decision(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "perm_withdraw.db")
    try:
        aid, eid, _tid = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            await EngagementClassPermissionService(s).set(
                eid, ["simulation", "real"], confirm_real_network_actions=True
            )
        async with db.session_factory() as s:
            assert await load_engagement_permitted_classes(s, eid) == (
                ExecutionClass.SIMULATION,
                ExecutionClass.REAL,
            )
        async with db.session_factory() as s:
            await EngagementClassPermissionService(s).set(
                eid, ["simulation"], confirm_real_network_actions=False
            )
        async with db.session_factory() as s:
            # what the prelaunch and the fence read, every time
            assert await load_engagement_permitted_classes(s, eid) == (ExecutionClass.SIMULATION,)
            service = _build_run_service(s, dns)._execution_service
            with pytest.raises(ExecutionCreationDeniedError) as exc:
                await service.prepare_execution(
                    assessment_id=aid,
                    tool_id=HTTP_PROBE_TOOL_ID,
                    tool_version=HTTP_PROBE_ADAPTER_VERSION,
                )
            assert exc.value.reason_codes == (REASON_NOT_PERMITTED_BY_ENGAGEMENT,)
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_malformed_stored_value_reads_as_the_safe_default_and_still_denies(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "perm_bad.db")
    try:
        _aid, eid, _tid = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            await s.execute(
                text("UPDATE engagements SET permitted_execution_classes_json=:v"),
                {"v": '["simulation","simulation"]'},
            )
            await s.commit()
        async with db.session_factory() as s:
            assert await EngagementClassPermissionService(s).get(eid) == (
                ExecutionClass.SIMULATION,
            )
            assert await load_engagement_permitted_classes(s, eid) is None  # the launch gate denies
    finally:
        await db.dispose()


# -- the recorded decisions the UI shows --


@pytest.mark.asyncio
async def test_a_recorded_denial_is_exposed_as_reason_codes_only(tmp_path: Path) -> None:
    db, _, _, _runtime, exec_id = await _claimed(tmp_path, "perm_decisions.db")
    try:
        await _decide(db, exec_id)
        from app.db.models.launch_decision import ExecutionLaunchDecisionModel

        async with db.session_factory() as s:
            row = (await s.execute(text("SELECT id FROM execution_launch_decisions"))).scalar_one()
            model = await s.get(ExecutionLaunchDecisionModel, row)
            assert model is not None
            read = LaunchDecisionRead.from_model(model)
        assert read.stage == "prelaunch"
        assert set(read.model_dump()) == {
            "stage",
            "outcome",
            "reason_codes",
            "execution_class",
            "hostname_scope_basis",
            "decided_at",
        }
        assert all(isinstance(c, str) for c in read.reason_codes)
    finally:
        await db.dispose()
