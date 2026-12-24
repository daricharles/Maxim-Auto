"""ADR-020 Stage 2: creation eligibility, run creation, claim predicate, legacy sweep, labels.

Temporary databases only. No Docker, no network, no real adapter is enabled.
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import text

from app.db.session import DatabaseManager
from app.domain.execution_adapters import SHANNON_ADAPTER_VERSION, SHANNON_TOOL_ID
from app.domain.execution_classification import (
    CLASS_BASIS_INFERRED_LEGACY,
    CLASS_BASIS_LEGACY_UNCLASSIFIED,
    CLASS_BASIS_RECORDED,
    REASON_ADAPTER_NOT_REGISTERED,
    REASON_CLASS_NOT_ELIGIBLE,
    REASON_ENGAGEMENT_PERMISSIONS_INVALID,
    REASON_MIXED_CLASS_RUN,
    REASON_NOT_PERMITTED_BY_ENGAGEMENT,
    ExecutionClass,
    ExecutionCreationDeniedError,
    presented_class,
)
from app.domain.runs import ToolSlotPlan
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.services.execution_worker import LEGACY_CANCELLATION_REASON, LocalExecutionWorker
from tests.test_run_lifecycle_integrity import (
    _build_run_service,
    _make_env,
    _seed_clean_assessment,
)
from tests.test_scanning_engine import BASE_NOW, _FakeContainerRuntime, _seed_and_queue


def _slot(index: int, tool_id: str, version: str) -> ToolSlotPlan:
    return ToolSlotPlan(slot_index=index, tool_id=tool_id, tool_version=version, tool_config={})


async def _count(db: DatabaseManager, sql: str, **params: object) -> int:
    async with db.session_factory() as s:
        return int((await s.execute(text(sql), params)).scalar_one())


async def _denial_events(db: DatabaseManager) -> list[str]:
    async with db.session_factory() as s:
        rows = await s.execute(
            text(
                "SELECT metadata_json FROM audit_events "
                "WHERE event_type='execution.creation_denied'"
            )
        )
        return [str(r[0]) for r in rows]


@pytest.mark.asyncio
async def test_real_adapter_creation_is_denied_without_a_row_and_is_audited(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "real_denied.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        before = await _count(db, "SELECT COUNT(*) FROM assessment_executions")
        async with db.session_factory() as s:
            service = _build_run_service(s, dns)._execution_service
            with pytest.raises(ExecutionCreationDeniedError) as exc:
                await service.prepare_execution(
                    assessment_id=aid,
                    tool_id=SHANNON_TOOL_ID,
                    tool_version=SHANNON_ADAPTER_VERSION,
                )
        assert exc.value.reason_codes == (
            REASON_CLASS_NOT_ELIGIBLE,
            REASON_NOT_PERMITTED_BY_ENGAGEMENT,
        )
        assert exc.value.status_code == 409
        assert await _count(db, "SELECT COUNT(*) FROM assessment_executions") == before
        events = await _denial_events(db)
        assert len(events) == 1 and REASON_CLASS_NOT_ELIGIBLE in events[0]
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_engagement_real_permission_never_makes_real_eligible(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "real_permitted.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            await s.execute(
                text(
                    "UPDATE engagements SET permitted_execution_classes_json="
                    '\'["simulation","real"]\''
                    ""
                )
            )
            await s.commit()
        async with db.session_factory() as s:
            service = _build_run_service(s, dns)._execution_service
            with pytest.raises(ExecutionCreationDeniedError) as exc:
                await service.prepare_execution(
                    assessment_id=aid,
                    tool_id=SHANNON_TOOL_ID,
                    tool_version=SHANNON_ADAPTER_VERSION,
                )
        # Permitted by the engagement, still denied: eligibility is not configurable.
        assert exc.value.reason_codes == (REASON_CLASS_NOT_ELIGIBLE,)
    finally:
        await db.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored", "reason"),
    [
        ("[]", REASON_NOT_PERMITTED_BY_ENGAGEMENT),
        ('["simulation","simulation"]', REASON_ENGAGEMENT_PERMISSIONS_INVALID),
        ('["unclassified"]', REASON_ENGAGEMENT_PERMISSIONS_INVALID),
    ],
)
async def test_simulation_denied_when_engagement_permissions_missing_or_invalid(
    tmp_path: Path, stored: str, reason: str
) -> None:
    db, dns, _ = await _make_env(tmp_path, "perm_invalid.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            await s.execute(
                text("UPDATE engagements SET permitted_execution_classes_json=:v"), {"v": stored}
            )
            await s.commit()
        before = await _count(db, "SELECT COUNT(*) FROM assessment_executions")
        async with db.session_factory() as s:
            service = _build_run_service(s, dns)._execution_service
            with pytest.raises(ExecutionCreationDeniedError) as exc:
                await service.prepare_execution(
                    assessment_id=aid,
                    tool_id=MOCK_SCANNER_ID,
                    tool_version=MOCK_SCANNER_VERSION,
                    tool_config={"scenario": "baseline", "finding_count": 1},
                )
        assert reason in exc.value.reason_codes
        assert await _count(db, "SELECT COUNT(*) FROM assessment_executions") == before
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_unregistered_tool_or_version_is_denied(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "unregistered.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        for tool_id, version in (("nmap", "1.0.0"), (MOCK_SCANNER_ID, "9.9.9")):
            async with db.session_factory() as s:
                service = _build_run_service(s, dns)._execution_service
                with pytest.raises(ExecutionCreationDeniedError) as exc:
                    await service.prepare_execution(
                        assessment_id=aid, tool_id=tool_id, tool_version=version
                    )
            assert exc.value.reason_codes == (REASON_ADAPTER_NOT_REGISTERED,)
            assert exc.value.status_code == 422
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_simulation_creation_records_class_and_audit_labels(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "sim_ok.db")
    try:
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, dns)
        async with db.session_factory() as s:
            row = (
                await s.execute(
                    text(
                        "SELECT execution_class, network_mode, allows_execution "
                        "FROM assessment_executions WHERE id=:i"
                    ),
                    {"i": exec_id},
                )
            ).one()
            assert tuple(row) == ("simulation", "none", 0)
            meta = (
                await s.execute(
                    text(
                        "SELECT metadata_json FROM audit_events "
                        "WHERE event_type='execution.queued' AND resource_id=:i"
                    ),
                    {"i": exec_id},
                )
            ).scalar_one()
        assert '"execution_class": "simulation"' in meta or '"execution_class":"simulation"' in meta
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_run_creation_denies_real_and_mixed_runs_before_any_row(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "run_denied.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        runs_before = await _count(db, "SELECT COUNT(*) FROM assessment_runs")
        execs_before = await _count(db, "SELECT COUNT(*) FROM assessment_executions")

        async def attempt(slots: list[ToolSlotPlan]) -> ExecutionCreationDeniedError:
            async with db.session_factory() as s:
                run_svc = _build_run_service(s, dns)
                with pytest.raises(ExecutionCreationDeniedError) as exc:
                    await run_svc.create_run(assessment_id=aid, tool_slots=slots)
            return exc.value

        real_only = await attempt([_slot(0, SHANNON_TOOL_ID, SHANNON_ADAPTER_VERSION)])
        assert REASON_CLASS_NOT_ELIGIBLE in real_only.reason_codes
        mixed = await attempt(
            [
                _slot(0, MOCK_SCANNER_ID, MOCK_SCANNER_VERSION),
                _slot(1, SHANNON_TOOL_ID, SHANNON_ADAPTER_VERSION),
            ]
        )
        assert REASON_MIXED_CLASS_RUN in mixed.reason_codes
        assert REASON_CLASS_NOT_ELIGIBLE in mixed.reason_codes
        assert await _count(db, "SELECT COUNT(*) FROM assessment_runs") == runs_before
        assert await _count(db, "SELECT COUNT(*) FROM assessment_executions") == execs_before
        assert len(await _denial_events(db)) == 2
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_run_creation_of_simulation_tools_still_works(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "run_ok.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        async with db.session_factory() as s:
            detail = await _build_run_service(s, dns).create_run(
                assessment_id=aid,
                tool_slots=[_slot(0, MOCK_SCANNER_ID, MOCK_SCANNER_VERSION)],
            )
        assert detail is not None
        assert (
            await _count(
                db,
                "SELECT COUNT(*) FROM assessment_runs WHERE execution_class='simulation'",
            )
            == 1
        )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_claim_never_selects_legacy_or_real_rows_even_if_present(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "claim.db")
    try:
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, dns)
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=None,  # type: ignore[arg-type]
            dns_client=dns,
            worker_id="w-claim",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        # A queued, classified-simulation row is claimable ...
        async with db.session_factory() as s:
            queued = await s.scalar(worker._queued_for_this_runtime())
        assert queued == exec_id
        # ... a class outside the eligible set is not. The class is immutable in the database
        # (that is the point), so the predicate is shown against a temp-only trigger drop.
        async with db.session_factory() as s:
            await s.execute(text("DROP TRIGGER trg_executions_class_immutable_update"))
            for cls, net in (("real", "restricted_egress"), ("unclassified", "unrecorded")):
                await s.execute(
                    text(
                        "UPDATE assessment_executions SET execution_class=:c, network_mode=:n "
                        "WHERE id=:i"
                    ),
                    {"c": cls, "n": net, "i": exec_id},
                )
                assert await s.scalar(worker._queued_for_this_runtime()) is None
                # The whole claim path, not just the query, leaves the row queued.
                await s.commit()
                assert await worker.claim_next_queued() is None
                status = (
                    await s.execute(
                        text("SELECT status FROM assessment_executions WHERE id=:i"),
                        {"i": exec_id},
                    )
                ).scalar_one()
                assert status == "queued"
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_startup_sweep_cancels_queued_legacy_rows_only(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "sweep.db")
    try:
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, dns)
        # Make the row legacy on this temporary database only.
        async with db.session_factory() as s:
            await s.execute(text("DROP TRIGGER trg_executions_class_immutable_update"))
            await s.execute(
                text(
                    "UPDATE assessment_executions SET execution_class='unclassified', "
                    "network_mode='unrecorded' WHERE id=:i"
                ),
                {"i": exec_id},
            )
            await s.commit()
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=None,  # type: ignore[arg-type]
            dns_client=dns,
            worker_id="w-sweep",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        assert await worker._cancel_legacy_unclassified_queued() == 1
        async with db.session_factory() as s:
            row = (
                await s.execute(
                    text(
                        "SELECT status, cancellation_reason, execution_class "
                        "FROM assessment_executions WHERE id=:i"
                    ),
                    {"i": exec_id},
                )
            ).one()
            assert tuple(row) == ("cancelled", LEGACY_CANCELLATION_REASON, "unclassified")
            events = (
                await s.execute(
                    text("SELECT COUNT(*) FROM audit_events WHERE event_type='execution.cancelled'")
                )
            ).scalar_one()
            assert events == 1
        # Idempotent: nothing is left to cancel.
        assert await worker._cancel_legacy_unclassified_queued() == 0
    finally:
        await db.dispose()


def test_legacy_labelling_is_presentation_only_and_conservative() -> None:
    mock = MOCK_SCANNER_ID
    assert presented_class(
        recorded=ExecutionClass.SIMULATION,
        tool_id="x",
        mock_tool_id=mock,
        has_non_simulated_finding=True,
    ) == (ExecutionClass.SIMULATION, CLASS_BASIS_RECORDED)
    assert presented_class(
        recorded=ExecutionClass.UNCLASSIFIED,
        tool_id=mock,
        mock_tool_id=mock,
        has_non_simulated_finding=False,
    ) == (ExecutionClass.SIMULATION, CLASS_BASIS_INFERRED_LEGACY)
    # Contradicting evidence, or any other tool, stays unclassified.
    for tool_id, contradiction in ((mock, True), (SHANNON_TOOL_ID, False), (str(uuid4()), False)):
        assert presented_class(
            recorded=ExecutionClass.UNCLASSIFIED,
            tool_id=tool_id,
            mock_tool_id=mock,
            has_non_simulated_finding=contradiction,
        ) == (ExecutionClass.UNCLASSIFIED, CLASS_BASIS_LEGACY_UNCLASSIFIED)


@pytest.mark.asyncio
async def test_database_rejects_non_array_engagement_permissions(tmp_path: Path) -> None:
    from sqlalchemy.exc import IntegrityError

    db, dns, _ = await _make_env(tmp_path, "perm_check.db")
    try:
        await _seed_clean_assessment(db, dns)
        for bad in ('{"simulation": true}', "not json", '"simulation"'):
            async with db.session_factory() as s:
                with pytest.raises(IntegrityError):
                    await s.execute(
                        text("UPDATE engagements SET permitted_execution_classes_json=:v"),
                        {"v": bad},
                    )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_run_with_unregistered_tool_is_a_typed_denial_with_no_rows(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "run_unregistered.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        runs = await _count(db, "SELECT COUNT(*) FROM assessment_runs")
        async with db.session_factory() as s:
            with pytest.raises(ExecutionCreationDeniedError) as exc:
                await _build_run_service(s, dns).create_run(
                    assessment_id=aid, tool_slots=[_slot(0, "nmap", "1.0.0")]
                )
        assert exc.value.reason_codes == (REASON_ADAPTER_NOT_REGISTERED,)
        assert exc.value.status_code == 422
        assert await _count(db, "SELECT COUNT(*) FROM assessment_runs") == runs
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_http_denial_body_and_caller_cannot_supply_a_class(tmp_path: Path) -> None:
    from httpx import ASGITransport, AsyncClient

    from tests.test_run_lifecycle_integrity import HEADERS

    db, dns, app = await _make_env(tmp_path, "http.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        url = f"/api/v1/assessments/{aid}/executions"
        body = {"tool_id": MOCK_SCANNER_ID, "tool_version": MOCK_SCANNER_VERSION}
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
            # A caller-supplied class is rejected outright (extra fields are forbidden).
            for field, value in (("execution_class", "simulation"), ("network_mode", "none")):
                resp = await c.post(url, headers=HEADERS, json={**body, field: value})
                assert resp.status_code == 422
            # With the engagement permission removed, creation is denied with stable codes.
            async with db.session_factory() as s:
                await s.execute(
                    text("UPDATE engagements SET permitted_execution_classes_json='[]'")
                )
                await s.commit()
            resp = await c.post(url, headers=HEADERS, json=body)
        assert resp.status_code == 409
        text_body = resp.text
        assert "execution_creation_denied" in text_body
        assert REASON_NOT_PERMITTED_BY_ENGAGEMENT in text_body
    finally:
        await db.dispose()
