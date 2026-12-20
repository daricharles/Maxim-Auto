"""Emergency stop, the controlling session and authorisation expiry (ADR-016)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

from app.db.models.cleanup import ExecutionCleanupTaskModel
from app.db.models.control import RequestLedgerModel, UnverifiedWorkModel
from app.db.models.environment import ToolEnvironmentModel
from app.db.models.tool_profile import ToolProfileModel
from app.db.session import DatabaseManager
from app.domain.executions import ExecutionStatus
from app.domain.runs import ToolSlotPlan
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import SQLAlchemyEvidenceRepository
from app.services.authority import AuthorityClock
from app.services.control_service import (
    ControlPlane,
    SessionCredentials,
    SessionHeldError,
    SessionInvalidError,
    StopNotCompleteError,
)
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_worker import LocalExecutionWorker
from app.services.tool_library_service import ToolImportCoordinator
from app.services.work_guard import EmergencyStopActiveError, WorkRegistry, assert_work_allowed
from tests import test_multi_tool_execution_foundation as multi
from tests.test_scanning_engine import (
    BASE_NOW,
    _FakeContainerRuntime,
    _FakeDNSClient,
    _seed_and_queue,
)


class Clock:
    """Boot time and wall time, moved independently."""

    def __init__(self) -> None:
        self.boot = 1000.0
        self.wall = BASE_NOW

    def boot_fn(self) -> float:
        return self.boot

    def now_fn(self) -> Any:
        return self.wall


def _control(db: DatabaseManager, clock: Clock, *, session_required: bool = False) -> ControlPlane:
    return ControlPlane(
        db_manager=db,
        registry=WorkRegistry(),
        coordinator=ToolImportCoordinator(),
        broker=None,
        session_required=session_required,
        authority=AuthorityClock(boot_fn=clock.boot_fn),
        now_fn=clock.now_fn,
    )


def _worker(
    db: DatabaseManager,
    control: ControlPlane,
    clock: Clock,
    runtime: _FakeContainerRuntime,
    tmp_path: Path,
) -> LocalExecutionWorker:
    return LocalExecutionWorker(
        db_manager=db,
        runtime=runtime,
        evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
        dns_client=_FakeDNSClient(),
        now_fn=clock.now_fn,
        monotonic_fn=lambda: 100.0,
        claim_gate=control.claim_allowed,
        authority=control.authority,
        authority_check_interval_seconds=0.0,
        authority_failure_limit_seconds=5.0,
    )


async def _queue(db: DatabaseManager) -> tuple[str, str, str]:
    async with db.session_factory() as session:
        _assessment, engagement_id, auth_id, execution_id = await _seed_and_queue(
            session, _FakeDNSClient()
        )
    return engagement_id, auth_id, execution_id


async def _execution(db: DatabaseManager, execution_id: str) -> Any:
    async with db.session_factory() as session:
        return await SQLAlchemyExecutionRepository(session).get_by_id(execution_id)


async def _events(db: DatabaseManager) -> list[str]:
    async with db.session_factory() as session:
        items = await SQLAlchemyAuditRepository(session).list_events(limit=100, offset=0)
    return [event.event_type for event in (items[0] if isinstance(items, tuple) else items)]


# -- emergency stop -----------------------------------------------------------


async def test_stop_cancels_queued_work_and_reset_restores_nothing(
    migrated_db_manager: DatabaseManager, tmp_path: Path
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock)
    _eng, _auth, execution_id = await _queue(migrated_db_manager)

    first = await control.emergency_stop("test")
    second = await control.emergency_stop("again")

    assert first.state == second.state == "stopped"
    assert (await _execution(migrated_db_manager, execution_id)).status is ExecutionStatus.CANCELLED
    async with migrated_db_manager.session_factory() as session:
        assert not await control.claim_allowed(session)
        with pytest.raises(EmergencyStopActiveError):
            await assert_work_allowed(session)
    assert control.registry.register("environment_build", "x").is_set()
    control.registry.done("environment_build", "x")

    assert (await control.reset()).state == "idle"
    assert (await _execution(migrated_db_manager, execution_id)).status is ExecutionStatus.CANCELLED
    worker = _worker(migrated_db_manager, control, clock, _FakeContainerRuntime(), tmp_path)
    assert await worker.claim_next_queued() is None


async def test_reset_is_refused_when_idle(migrated_db_manager: DatabaseManager) -> None:
    with pytest.raises(StopNotCompleteError):
        await _control(migrated_db_manager, Clock()).reset()


async def test_stopping_becomes_unconfirmed_and_cannot_be_reset(
    migrated_db_manager: DatabaseManager,
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock)
    control.registry.register("environment_build", "build-1")

    assert (await control.emergency_stop("test")).state == "stopping"
    with pytest.raises(StopNotCompleteError):
        await control.reset()
    clock.boot += 31
    assert (await control.status()).state == "stop_unconfirmed"
    with pytest.raises(StopNotCompleteError):
        await control.reset()
    control.registry.done("environment_build", "build-1")
    assert (await control.status()).state == "stopped"


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [("failed", "stop_failed"), ("ownership_unknown", "stop_unconfirmed")],
)
async def test_unclean_resources_block_reset(
    migrated_db_manager: DatabaseManager, outcome: str, expected: str
) -> None:
    control = _control(migrated_db_manager, Clock())
    _eng, _auth, execution_id = await _queue(migrated_db_manager)
    await control.emergency_stop("test")
    async with migrated_db_manager.session_factory() as session:
        session.add(
            ExecutionCleanupTaskModel(
                execution_id=execution_id,
                runtime_kind="rootful",
                state=outcome,
                attempts=1,
                created_at=BASE_NOW,
                updated_at=BASE_NOW,
            )
        )
        await session.commit()

    assert (await control.status()).state == expected
    with pytest.raises(StopNotCompleteError):
        await control.reset()


async def test_unverified_build_keeps_stop_unconfirmed_across_restart(
    migrated_db_manager: DatabaseManager,
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock)
    await control.record_unverified("environment_build", "build-9", "killed")
    await control.emergency_stop("test")

    restarted = _control(migrated_db_manager, clock)
    await restarted.startup()

    status = await restarted.status()
    assert status.latched and status.state == "stop_unconfirmed"
    assert restarted.registry.blocked and restarted.coordinator.blocked
    with pytest.raises(StopNotCompleteError):
        await restarted.reset()


async def test_stop_cancels_a_running_execution(
    migrated_db_manager: DatabaseManager, tmp_path: Path
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock)
    _eng, _auth, execution_id = await _queue(migrated_db_manager)

    async def stop_while_running(_request: Any, cancel: asyncio.Event | None) -> None:
        assert cancel is not None
        assert (await control.emergency_stop("test")).state == "stopping"
        await asyncio.wait_for(cancel.wait(), timeout=5)

    runtime = _FakeContainerRuntime(on_run=stop_while_running)
    await _worker(migrated_db_manager, control, clock, runtime, tmp_path).process_one()

    assert (await _execution(migrated_db_manager, execution_id)).status is ExecutionStatus.CANCELLED
    assert (await control.status()).state == "stopped"


# -- authorisation expiry ------------------------------------------------------


def _expire_by_boot_time(clock: Clock, _db: DatabaseManager, _ids: tuple[str, str]) -> Any:
    async def act() -> None:
        clock.boot += timedelta(days=8).total_seconds()

    return act


def _wall_clock_rollback(clock: Clock, _db: DatabaseManager, _ids: tuple[str, str]) -> Any:
    async def act() -> None:
        # The wall clock claims it is a year earlier; real time has passed validity.
        clock.wall -= timedelta(days=0, hours=1)
        clock.boot += timedelta(days=8).total_seconds()

    return act


def _revoke(clock: Clock, db: DatabaseManager, ids: tuple[str, str]) -> Any:
    async def act() -> None:
        async with db.session_factory() as session:
            await SQLAlchemyAuthorizationRepository(session).revoke_for_engagement(
                ids[0], ids[1], revoked_at=clock.wall
            )

    return act


@pytest.mark.parametrize(
    ("trigger", "reason"),
    [
        (_expire_by_boot_time, "authorization_expired"),
        (_wall_clock_rollback, "authorization_expired"),
        (_revoke, "authorization_revoked"),
    ],
)
async def test_running_execution_stops_when_authority_ends(
    migrated_db_manager: DatabaseManager,
    tmp_path: Path,
    trigger: Callable[..., Any],
    reason: str,
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock)
    engagement_id, auth_id, execution_id = await _queue(migrated_db_manager)
    act = trigger(clock, migrated_db_manager, (engagement_id, auth_id))

    async def end_authority(_request: Any, cancel: asyncio.Event | None) -> None:
        assert cancel is not None
        await act()
        await asyncio.wait_for(cancel.wait(), timeout=5)

    class PartialOutput(_FakeContainerRuntime):
        async def run_scanner(self, request: Any, *, cancel_event: Any = None) -> Any:
            result = await super().run_scanner(request, cancel_event=cancel_event)
            return type(result)(
                container_id=result.container_id,
                exit_code=None,
                stdout=b"partial",
                stderr=b"",
                cancelled=True,
            )

    runtime = PartialOutput(on_run=end_authority)
    await _worker(migrated_db_manager, control, clock, runtime, tmp_path).process_one()

    record = await _execution(migrated_db_manager, execution_id)
    assert record.status is ExecutionStatus.CANCELLED
    assert record.cancellation_reason == reason
    async with migrated_db_manager.session_factory() as session:
        evidence, _total = await SQLAlchemyEvidenceRepository(session).list_by_execution(
            execution_id
        )
    assert [item.artifact_kind for item in evidence] == ["stdout_raw"]
    assert "execution.partial_output_preserved" in await _events(migrated_db_manager)


async def test_failing_authority_check_fails_closed(
    migrated_db_manager: DatabaseManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock)
    _eng, _auth, execution_id = await _queue(migrated_db_manager)

    async def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("database unreadable")

    async def break_checks(_request: Any, cancel: asyncio.Event | None) -> None:
        assert cancel is not None
        monkeypatch.setattr(control.authority, "for_engagement", broken)
        await asyncio.sleep(0.2)
        clock.boot += 6
        await asyncio.wait_for(cancel.wait(), timeout=5)

    runtime = _FakeContainerRuntime(on_run=break_checks)
    await _worker(migrated_db_manager, control, clock, runtime, tmp_path).process_one()

    record = await _execution(migrated_db_manager, execution_id)
    assert record.cancellation_reason == "authorization_unverifiable"


async def test_queued_work_is_cancelled_when_its_authority_ends_despite_rollback(
    migrated_db_manager: DatabaseManager,
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock)
    _eng, _auth, execution_id = await _queue(migrated_db_manager)
    await control.tick()  # deadline first derived here
    assert (await _execution(migrated_db_manager, execution_id)).status is ExecutionStatus.QUEUED

    clock.boot += timedelta(days=8).total_seconds()
    clock.wall -= timedelta(hours=1)
    await control.tick()

    record = await _execution(migrated_db_manager, execution_id)
    assert record.status is ExecutionStatus.CANCELLED
    assert record.cancellation_reason == "authorization_expired"


# -- controlling session -------------------------------------------------------


async def test_session_is_exclusive_and_needs_all_three_credentials(
    migrated_db_manager: DatabaseManager,
) -> None:
    control = _control(migrated_db_manager, Clock(), session_required=True)
    mine = await control.acquire()
    with pytest.raises(SessionHeldError):
        await control.acquire()
    for wrong in (
        SessionCredentials("other", mine.epoch, mine.secret),
        SessionCredentials(mine.session_id, mine.epoch + 1, mine.secret),
        SessionCredentials(mine.session_id, mine.epoch, "0" * 64),
    ):
        with pytest.raises(SessionInvalidError):
            await control.renew(wrong)
    await control.renew(mine)
    await control.release(mine)
    assert (await control.acquire()).epoch == mine.epoch + 1


@pytest.mark.parametrize("seconds", [61, 3600], ids=["missed-renewals", "suspend"])
async def test_lease_expiry_cancels_queued_work(
    migrated_db_manager: DatabaseManager, seconds: int
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock, session_required=True)
    async with migrated_db_manager.session_factory() as session:
        assert not await control.claim_allowed(session), "no session, no claims"
    credentials = await control.acquire()
    _eng, _auth, execution_id = await _queue(migrated_db_manager)

    clock.boot += seconds
    with pytest.raises(SessionInvalidError):
        await control.renew(credentials)

    record = await _execution(migrated_db_manager, execution_id)
    assert record.status is ExecutionStatus.CANCELLED
    assert record.cancellation_reason == "session_lease_expired"
    assert not (await control.status()).latched


async def test_session_recovers_after_restart_only_with_its_credentials(
    migrated_db_manager: DatabaseManager,
) -> None:
    clock = Clock()
    before = _control(migrated_db_manager, clock, session_required=True)
    credentials = await before.acquire()
    _eng, _auth, execution_id = await _queue(migrated_db_manager)

    after = _control(migrated_db_manager, clock, session_required=True)
    await after.startup()
    async with migrated_db_manager.session_factory() as session:
        assert not await after.claim_allowed(session), "recovering sessions claim nothing"
    with pytest.raises(SessionHeldError):
        await after.acquire()
    with pytest.raises(SessionInvalidError):
        await after.require_session(credentials)
    await after.renew(credentials)
    async with migrated_db_manager.session_factory() as session:
        assert await after.claim_allowed(session)
    assert (await _execution(migrated_db_manager, execution_id)).status is ExecutionStatus.QUEUED


async def test_unrecovered_session_expires_and_cancels_queued_work(
    migrated_db_manager: DatabaseManager,
) -> None:
    clock = Clock()
    before = _control(migrated_db_manager, clock, session_required=True)
    await before.acquire()
    _eng, _auth, execution_id = await _queue(migrated_db_manager)
    after = _control(migrated_db_manager, clock, session_required=True)
    await after.startup()

    clock.boot += 61
    await after.tick()

    assert (await _execution(migrated_db_manager, execution_id)).status is ExecutionStatus.CANCELLED
    await after.acquire()


# -- recovery -----------------------------------------------------------------


async def test_startup_settles_interrupted_builds_imports_and_requests(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.session_factory() as session:
        session.add(
            ToolProfileModel(
                id="t" * 36,
                name="tool",
                canonical_repo_url="https://example.com/o/r",
                original_repo_url="https://example.com/o/r",
                repo_host="example.com",
                repo_owner="o",
                repo_name="r",
                status="analyzing",
                created_at=BASE_NOW,
                updated_at=BASE_NOW,
            )
        )
        session.add(
            RequestLedgerModel(
                key="k" * 36,
                method="POST",
                path="/x",
                fingerprint="0" * 64,
                state="in_progress",
                created_at=BASE_NOW,
            )
        )
        await session.commit()

    await _control(migrated_db_manager, Clock()).startup()

    async with migrated_db_manager.session_factory() as session:
        tool = await session.get(ToolProfileModel, "t" * 36)
        ledger = await session.get(RequestLedgerModel, "k" * 36)
        unverified = await session.scalar(select(func.count()).select_from(UnverifiedWorkModel))
        builds = await session.scalar(select(func.count()).select_from(ToolEnvironmentModel))
    assert tool is not None and tool.status == "failed"
    assert ledger is not None and ledger.state == "outcome_unknown"
    assert (unverified, builds) == (0, 0)


async def test_recovery_is_not_starved_by_queued_executions(
    migrated_db_manager: DatabaseManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = Clock()
    control = _control(migrated_db_manager, clock)
    worker = _worker(migrated_db_manager, control, clock, _FakeContainerRuntime(), tmp_path)

    async def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("recovery must not use the queued-inclusive query")

    monkeypatch.setattr(SQLAlchemyExecutionRepository, "list_active", forbidden)
    _eng, _auth, execution_id = await _queue(migrated_db_manager)
    claimed = await worker.claim_next_queued()
    assert claimed is not None

    assert await worker.reconcile_interrupted_on_startup() == 1
    assert (await _execution(migrated_db_manager, execution_id)).status is ExecutionStatus.FAILED


async def test_expiry_covers_every_child_of_a_multi_tool_run(tmp_path: Path) -> None:
    url = await multi._run_migrations(tmp_path / "multi.db")
    db = DatabaseManager(url)
    dns = multi._FakeDNSClient()
    context = await multi._seed_verified_assessment(db, dns)
    boot = [1000.0]
    control = ControlPlane(
        db_manager=db,
        registry=WorkRegistry(),
        coordinator=ToolImportCoordinator(),
        broker=None,
        session_required=False,
        authority=AuthorityClock(boot_fn=lambda: boot[0]),
    )
    try:
        async with db.session_factory() as session:
            detail = await multi._build_run_service(session, dns).create_run(
                assessment_id=context["assessment_id"],
                tool_slots=[
                    ToolSlotPlan(
                        slot_index=index,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        tool_config={"scenario": "empty", "finding_count": 0},
                    )
                    for index in range(3)
                ],
            )

        async def expire(_request: Any, cancel: asyncio.Event | None) -> None:
            assert cancel is not None
            boot[0] += timedelta(days=400).total_seconds()
            await asyncio.wait_for(cancel.wait(), timeout=5)

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(on_run=expire),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            claim_gate=control.claim_allowed,
            authority=control.authority,
        )
        await worker.process_one()
        await control.tick()

        children = [await _execution(db, child.id) for child in detail.children]
        assert [c.status for c in children] == [ExecutionStatus.CANCELLED] * 3
        assert {c.cancellation_reason for c in children} == {"authorization_expired"}
    finally:
        await db.dispose()
