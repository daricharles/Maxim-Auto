"""Emergency stop, the controlling desktop session, and authorisation expiry (ADR-016).

One `ControlPlane` lives for the life of the process. It only ever cancels work and
refuses new work; it never grants authorisation or starts anything.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast
from uuid import uuid4

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError, ConflictError
from app.db.models.cleanup import ExecutionCleanupTaskModel
from app.db.models.control import (
    ControlSessionModel,
    ControlStateModel,
    RequestLedgerModel,
    UnverifiedWorkModel,
)
from app.db.models.environment import ToolEnvironmentModel
from app.db.models.execution import AssessmentExecutionModel
from app.db.models.tool_profile import ToolProfileModel
from app.db.session import DatabaseManager
from app.domain.audit import AuditOutcome
from app.domain.execution_classification import ExecutionClass
from app.domain.executions import TERMINAL_EXECUTION_STATUSES, ExecutionStatus
from app.domain.runtime import CleanupOutcome
from app.domain.tools import ACTIVE_IMPORT_STATUSES, ToolReadinessStatus
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.run_repository import SQLAlchemyAssessmentRunRepository
from app.services.audit_service import AuditService
from app.services.authority import AuthorityClock
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.execution_service import ExecutionService
from app.services.launch_permit import process_permit_authority
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.real_launch.stop_port import RealPaths, RealStop
from app.services.repository_analyzer.workspace import RepositoryWorkspaceManager
from app.services.run_service import AssessmentRunService
from app.services.tool_library_service import ToolImportCoordinator
from app.services.work_guard import WorkRegistry, stop_latched

logger = logging.getLogger(__name__)

LEASE_EXPIRED_REASON = "session_lease_expired"
STOP_REASON = "emergency_stop"
# How long cancellation may take before "stopping" becomes "stop_unconfirmed".
STOP_DEADLINE_SECONDS = 30.0
ENVIRONMENT_BUILD = "environment_build"
_LIVE_SESSION = ("active", "recovering")
_TERMINAL = tuple(status.value for status in TERMINAL_EXECUTION_STATUSES)
_ACTOR = "control_plane"


class SessionHeldError(ConflictError):
    code = "session_held"


class SessionInvalidError(AppError):
    status_code = 403
    code = "session_invalid"


class StopNotCompleteError(ConflictError):
    code = "stop_not_complete"


@dataclass(frozen=True, slots=True)
class SessionCredentials:
    session_id: str
    epoch: int
    secret: str


@dataclass(frozen=True, slots=True)
class StopItem:
    kind: str
    item_id: str
    state: str  # stopping | stop_unconfirmed | stop_failed
    detail: str


@dataclass(frozen=True, slots=True)
class StopStatus:
    state: str  # idle | stopped | stopping | stop_unconfirmed | stop_failed
    latched: bool
    items: tuple[StopItem, ...]
    active_work: int = 0  # queued or running executions, builds, imports and tests


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


class ControlPlane:
    def __init__(
        self,
        *,
        db_manager: DatabaseManager,
        registry: WorkRegistry,
        coordinator: ToolImportCoordinator,
        broker: ToolLLMBroker | None,
        session_required: bool,
        session_ttl_seconds: float = 60.0,
        authority: AuthorityClock | None = None,
        now_fn: Callable[[], datetime] | None = None,
        real_stop: RealStop | None = None,
        real_paths: RealPaths | None = None,
    ) -> None:
        self._db = db_manager
        self._real_stop = real_stop  # the reaper's latch, when a real launch path is configured
        self._real_paths = real_paths  # egress and model access of real runs (ADR-020 §35)
        self.registry = registry
        self.coordinator = coordinator
        self._broker = broker
        self.session_required = session_required
        self.session_ttl = session_ttl_seconds
        self.authority = authority or AuthorityClock()
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._lease_deadline: float | None = None
        self._stop_since: float | None = None
        self._lock = asyncio.Lock()

    def _boot(self) -> float:
        return self.authority.now()

    def _now(self) -> datetime:
        return self._now_fn().astimezone(UTC)

    def _block(self, blocked: bool) -> None:
        self.registry.blocked = blocked
        self.coordinator.blocked = blocked

    async def _audit(
        self,
        session: AsyncSession,
        event: str,
        resource: str,
        resource_id: str | None,
        **data: object,
    ) -> None:
        await AuditService(SQLAlchemyAuditRepository(session)).record_event(
            event_type=event,
            actor=_ACTOR,
            source=_ACTOR,
            outcome=AuditOutcome.SUCCESS,
            resource_type=resource,
            resource_id=resource_id,
            metadata=dict(data),
            commit=False,
        )

    @staticmethod
    async def _begin(session: AsyncSession) -> None:
        if session.get_bind().dialect.name == "sqlite":
            await session.execute(text("BEGIN IMMEDIATE"))

    # -- startup -------------------------------------------------------------

    async def startup(self, workspace: RepositoryWorkspaceManager | None = None) -> None:
        """Restore the latch and session, and settle what a previous process left behind."""
        now = self._now()
        async with self._db.session_factory() as session:
            await self._begin(session)
            pending = await session.scalars(
                select(RequestLedgerModel).where(RequestLedgerModel.state == "in_progress")
            )
            for row in pending:
                row.state = "outcome_unknown"
                row.completed_at = now
            record = await session.get(ControlSessionModel, 1)
            if record is not None and record.state in _LIVE_SESSION:
                record.state = "recovering"
                record.updated_at = now
                self._lease_deadline = self._boot() + self.session_ttl
            latched = await stop_latched(session)
            await session.commit()
        if latched:
            self._block(True)
            self._stop_since = self._boot()
        await self._reconcile_preparations(workspace)

    async def _reconcile_preparations(self, workspace: RepositoryWorkspaceManager | None) -> None:
        now = self._now()
        imports: list[str] = []
        async with self._db.session_factory() as session:
            await self._begin(session)
            builds = await session.scalars(
                select(ToolEnvironmentModel).where(
                    ToolEnvironmentModel.status.in_(("preparing", "validating"))
                )
            )
            for build in builds:
                build.status = "failed"
                build.error_message = "Interrupted by a backend restart."
                build.finished_at = now
                build.updated_at = now
                await self._add_unverified(
                    session, ENVIRONMENT_BUILD, build.id, "interrupted by a backend restart"
                )
                await self._audit(
                    session, "tool.environment_interrupted", "tool_environment", build.id
                )
            interrupted = {status.value for status in ACTIVE_IMPORT_STATUSES} | {
                "preparing_environment",
                "validating_environment",
            }
            tools = await session.scalars(
                select(ToolProfileModel).where(ToolProfileModel.status.in_(interrupted))
            )
            for tool in tools:
                if tool.status in {status.value for status in ACTIVE_IMPORT_STATUSES}:
                    imports.append(tool.id)
                    tool.workspace_relpath = None
                tool.status = ToolReadinessStatus.FAILED.value
                tool.error_message = "Interrupted by a backend restart."
                tool.updated_at = now
                await self._audit(session, "tool.work_interrupted", "tool_profile", tool.id)
            await session.commit()
        if workspace is not None:
            for tool_id in imports:
                try:
                    workspace.cleanup_workspace(tool_id)
                except Exception:
                    logger.warning("Workspace cleanup failed for tool %s", tool_id, exc_info=True)

    async def _add_unverified(
        self, session: AsyncSession, kind: str, item_id: str, reason: str
    ) -> None:
        if await session.get(UnverifiedWorkModel, (kind, item_id)) is None:
            session.add(
                UnverifiedWorkModel(
                    kind=kind, item_id=item_id, reason=reason, created_at=self._now()
                )
            )

    async def record_unverified(self, kind: str, item_id: str, reason: str) -> None:
        async with self._db.session_factory() as session:
            await self._begin(session)
            await self._add_unverified(session, kind, item_id, reason)
            await self._audit(session, "work.unverified", kind, item_id, reason=reason)
            await session.commit()

    # -- cancellation --------------------------------------------------------

    async def _cancel_queued(
        self,
        session: AsyncSession,
        reason: str,
        engagement_ids: Sequence[str] | None = None,
    ) -> set[str]:
        """Cancel queued executions inside the caller's transaction; returns their run IDs."""
        stmt = select(AssessmentExecutionModel.id).where(
            AssessmentExecutionModel.status == ExecutionStatus.QUEUED.value
        )
        if engagement_ids is not None:
            stmt = stmt.where(AssessmentExecutionModel.engagement_id.in_(engagement_ids))
        ids = [str(row) for row in (await session.scalars(stmt))]
        repository = SQLAlchemyExecutionRepository(session)
        runs: set[str] = set()
        for execution_id in ids:
            now = self._now()
            updated = await repository.transition_status(
                execution_id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.CANCELLED,
                updated_at=now,
                cancellation_requested_at=now,
                cancellation_reason=reason,
                finished_at=now,
                commit=False,
            )
            if updated is None:
                continue
            if updated.run_id:
                runs.add(updated.run_id)
            await self._audit(
                session,
                "execution.cancelled",
                "assessment_execution",
                execution_id,
                cancellation_reason=reason,
            )
        return runs

    async def cancel_active(self, execution_id: str, reason: str) -> None:
        """Move a preparing or running execution to CANCELLING; the worker finishes it."""
        if self._broker is not None:
            self._broker.revoke_execution_tokens(execution_id)
        async with self._db.session_factory() as session:
            service = ExecutionService(
                assessment_repository=SQLAlchemyAssessmentRepository(session),
                execution_repository=SQLAlchemyExecutionRepository(session),
                # Cancellation never evaluates policy.
                checkpoint_service=cast(PolicyCheckpointService, None),
                audit_service=AuditService(SQLAlchemyAuditRepository(session)),
                now_fn=self._now_fn,
            )
            try:
                await service.request_cancellation(
                    execution_id=execution_id, reason=reason, actor=_ACTOR, source=_ACTOR
                )
            except ConflictError:
                logger.info("Execution %s finished before it could be cancelled", execution_id)

    async def _reconcile_runs(self, run_ids: set[str]) -> None:
        for run_id in run_ids:
            async with self._db.session_factory() as session:
                executions = SQLAlchemyExecutionRepository(session)
                assessments = SQLAlchemyAssessmentRepository(session)
                service = AssessmentRunService(
                    run_repository=SQLAlchemyAssessmentRunRepository(session),
                    assessment_repository=assessments,
                    execution_repository=executions,
                    execution_service=ExecutionService(
                        assessment_repository=assessments,
                        execution_repository=executions,
                        checkpoint_service=cast(PolicyCheckpointService, None),
                        now_fn=self._now_fn,
                    ),
                    now_fn=self._now_fn,
                )
                await service.reconcile_run(run_id)

    async def _active_executions(
        self, statuses: Sequence[ExecutionStatus]
    ) -> list[tuple[str, str, str | None]]:
        async with self._db.session_factory() as session:
            rows = await session.execute(
                select(
                    AssessmentExecutionModel.id,
                    AssessmentExecutionModel.engagement_id,
                    AssessmentExecutionModel.run_id,
                ).where(AssessmentExecutionModel.status.in_([s.value for s in statuses]))
            )
            return [(str(row[0]), str(row[1]), row[2]) for row in rows]

    async def _real_execution_ids(self) -> list[str]:
        async with self._db.session_factory() as session:
            rows = await session.scalars(
                select(AssessmentExecutionModel.id).where(
                    AssessmentExecutionModel.execution_class == ExecutionClass.REAL.value,
                    AssessmentExecutionModel.status.in_(
                        [ExecutionStatus.PREPARING.value, ExecutionStatus.RUNNING.value]
                    ),
                )
            )
            return [str(row) for row in rows]

    async def _cancel_all_work(self, reason: str) -> None:
        async with self._db.session_factory() as session:
            await self._begin(session)
            runs = await self._cancel_queued(session, reason)
            await session.commit()
        for execution_id, _engagement, run_id in await self._active_executions(
            (ExecutionStatus.PREPARING, ExecutionStatus.RUNNING)
        ):
            await self.cancel_active(execution_id, reason)
            if run_id:
                runs.add(run_id)
        self.registry.cancel_all()
        self.coordinator.cancel_all()
        await self._reconcile_runs(runs)

    # -- emergency stop ------------------------------------------------------

    async def emergency_stop(self, reason: str) -> StopStatus:
        """Latch first, then cancel. Safe to repeat."""
        async with self._db.session_factory() as session:
            await self._begin(session)
            state = await session.get(ControlStateModel, 1)
            if state is None:
                state = ControlStateModel(id=1, stop_latched=False)
                session.add(state)
            if not state.stop_latched:
                state.stop_latched = True
                state.stop_requested_at = self._now()
                state.stop_reason = reason[:512]
                await self._audit(
                    session, "emergency_stop.requested", "control", None, reason=reason[:512]
                )
            await session.commit()
        if self._stop_since is None:
            self._stop_since = self._boot()
        self._block(True)
        # ADR-020 6.7: every launch permit issued before the stop becomes unusable at once.
        process_permit_authority().revoke_all()
        if self._real_paths is not None:
            # Network and model access of every in-flight real run ends first: nothing may reach
            # out while the reaper is still killing the containers (ADR-020 §35).
            for execution_id in await self._real_execution_ids():
                await self._real_paths.revoke(execution_id)
        if self._real_stop is not None:
            # The reaper kills and removes what it knows; it does not wait for local cancellation.
            # A refusal or an unreachable reaper never stops the backend's own stop: `status`
            # asks again and shows anything that is not confirmed.
            await self._real_stop.request_stop(reason[:128] or STOP_REASON)
        await self._cancel_all_work(STOP_REASON)
        if self._real_stop is not None:
            # Permits are revoked and the backend's work is cancelled: now it is true that the
            # backend holds nothing for the executions the reaper is stopping. Without this the
            # reaper keeps waiting for the statement and the stop ends ``stop_failed``.
            await self._real_stop.revoke_credentials()
        return await self.status()

    async def status(self) -> StopStatus:
        async with self._db.session_factory() as session:
            latched = await stop_latched(session)
            unfinished = await session.scalar(
                select(func.count())
                .select_from(AssessmentExecutionModel)
                .where(AssessmentExecutionModel.status.not_in(_TERMINAL))
            )
            active_work = (
                int(unfinished or 0) + len(self.registry.active()) + len(self.coordinator.active())
            )
            if not latched:
                return StopStatus("idle", False, (), active_work)
            overdue = (
                self._stop_since is None or self._boot() - self._stop_since > STOP_DEADLINE_SECONDS
            )
            waiting = "stop_unconfirmed" if overdue else "stopping"
            items = [
                StopItem("execution", str(row[0]), waiting, f"status is {row[1]}")
                for row in await session.execute(
                    select(AssessmentExecutionModel.id, AssessmentExecutionModel.status).where(
                        AssessmentExecutionModel.status.not_in(_TERMINAL)
                    )
                )
            ]
            cleanups = await session.execute(
                select(ExecutionCleanupTaskModel.execution_id, ExecutionCleanupTaskModel.state)
                .join(
                    AssessmentExecutionModel,
                    AssessmentExecutionModel.id == ExecutionCleanupTaskModel.execution_id,
                )
                .where(
                    ExecutionCleanupTaskModel.state != CleanupOutcome.VERIFIED.value,
                    AssessmentExecutionModel.status.in_(_TERMINAL),
                )
            )
            for execution_id, outcome in cleanups:
                state = {
                    CleanupOutcome.FAILED.value: "stop_failed",
                    CleanupOutcome.OWNERSHIP_UNKNOWN.value: "stop_unconfirmed",
                }.get(outcome, waiting)
                items.append(StopItem("cleanup", str(execution_id), state, f"cleanup is {outcome}"))
            unverified = await session.scalars(
                select(UnverifiedWorkModel).where(UnverifiedWorkModel.resolved_at.is_(None))
            )
            items += [
                StopItem(row.kind, row.item_id, "stop_unconfirmed", row.reason)
                for row in unverified
            ]
        if self._real_stop is not None:
            real = await self._real_stop.state()
            if real.state != "stopped":
                state = waiting if real.state == "stopping" else real.state
                items.append(
                    StopItem("reaper", "reaper", state, real.detail or f"reaper is {real.state}")
                )
            items += [
                StopItem(
                    "cleanup",
                    eid,
                    "stop_unconfirmed",
                    "failed before this stop; needs operator_retry",
                )
                for eid in real.older_failed
            ]
        items += [
            StopItem(kind, item_id, waiting, "still running")
            for kind, item_id in self.registry.active()
        ]
        items += [
            StopItem("repository_import", tool_id, waiting, "still running")
            for tool_id in self.coordinator.active()
        ]
        states = {item.state for item in items}
        overall = next(
            (s for s in ("stop_failed", "stop_unconfirmed", "stopping") if s in states), "stopped"
        )
        return StopStatus(overall, True, tuple(items), active_work)

    async def reset(self) -> StopStatus:
        """Only from `stopped`. There is no override, and nothing cancelled is restored."""
        current = await self.status()
        if current.state != "stopped":
            raise StopNotCompleteError(
                f"Emergency stop cannot be reset from '{current.state}'.",
                details={
                    "state": current.state,
                    "items": [f"{i.kind}:{i.item_id}:{i.state}" for i in current.items][:50],
                },
            )
        if self._real_stop is not None and not await self._real_stop.reset():
            raise StopNotCompleteError(
                "Emergency stop cannot be reset: the reaper did not release its latch.",
                details={"state": "stop_unconfirmed", "items": ["reaper:reaper:stop_unconfirmed"]},
            )
        async with self._db.session_factory() as session:
            await self._begin(session)
            state = await session.get(ControlStateModel, 1)
            assert state is not None  # noqa: S101 - `stopped` implies the latch row exists
            state.stop_latched = False
            await self._audit(session, "emergency_stop.reset", "control", None)
            await session.commit()
        self._stop_since = None
        self._block(False)
        return await self.status()

    # -- controlling session -------------------------------------------------

    def _lease_live(self) -> bool:
        return self._lease_deadline is not None and self._boot() < self._lease_deadline

    async def _matching_session(
        self, session: AsyncSession, credentials: SessionCredentials
    ) -> ControlSessionModel:
        """All of ID, epoch and secret must match a live, unexpired session."""
        record = await session.get(ControlSessionModel, 1)
        if (
            record is None
            or record.state not in _LIVE_SESSION
            or not self._lease_live()
            or record.session_id != credentials.session_id
            or record.epoch != credentials.epoch
            or not hmac.compare_digest(record.secret_sha256, _digest(credentials.secret))
        ):
            raise SessionInvalidError("The controlling session is not valid.")
        return record

    async def acquire(self) -> SessionCredentials:
        async with self._lock:
            await self._expire_if_due()
            secret = secrets.token_hex(32)
            session_id = str(uuid4())
            async with self._db.session_factory() as session:
                await self._begin(session)
                now = self._now()
                record = await session.get(ControlSessionModel, 1)
                if record is not None and record.state in _LIVE_SESSION and self._lease_live():
                    raise SessionHeldError("Another desktop session controls this backend.")
                if record is None:
                    record = ControlSessionModel(id=1, epoch=0, created_at=now)
                    session.add(record)
                record.session_id = session_id
                record.epoch = record.epoch + 1
                record.secret_sha256 = _digest(secret)
                record.state = "active"
                record.created_at = now
                record.updated_at = now
                epoch = record.epoch
                await self._audit(session, "session.acquired", "control_session", session_id)
                await session.commit()
            self._lease_deadline = self._boot() + self.session_ttl
            return SessionCredentials(session_id, epoch, secret)

    async def renew(self, credentials: SessionCredentials) -> None:
        """Also how a `recovering` session is restored after a backend restart."""
        async with self._lock:
            await self._expire_if_due()
            async with self._db.session_factory() as session:
                await self._begin(session)
                record = await self._matching_session(session, credentials)
                if record.state != "active":
                    await self._audit(
                        session, "session.recovered", "control_session", record.session_id
                    )
                record.state = "active"
                record.updated_at = self._now()
                await session.commit()
            self._lease_deadline = self._boot() + self.session_ttl

    async def require_session(self, credentials: SessionCredentials | None) -> None:
        if credentials is None:
            raise SessionInvalidError("This request needs the controlling session.")
        async with self._db.session_factory() as session:
            record = await self._matching_session(session, credentials)
            if record.state != "active":
                raise SessionInvalidError("The controlling session is still recovering.")

    async def release(self, credentials: SessionCredentials) -> None:
        async with self._lock:
            async with self._db.session_factory() as session:
                await self._matching_session(session, credentials)
            await self._end_session("released")

    async def _expire_if_due(self) -> None:
        if self._lease_deadline is not None and not self._lease_live():
            await self._end_session("expired")

    async def _end_session(self, final_state: str) -> None:
        """Mark the session over and cancel queued work atomically, then the rest."""
        async with self._db.session_factory() as session:
            await self._begin(session)
            record = await session.get(ControlSessionModel, 1)
            if record is None or record.state not in _LIVE_SESSION:
                self._lease_deadline = None
                return
            record.state = final_state
            record.updated_at = self._now()
            await self._audit(
                session, f"session.{final_state}", "control_session", record.session_id
            )
            runs = await self._cancel_queued(session, LEASE_EXPIRED_REASON)
            await session.commit()
        self._lease_deadline = None
        for execution_id, _engagement, run_id in await self._active_executions(
            (ExecutionStatus.PREPARING, ExecutionStatus.RUNNING)
        ):
            await self.cancel_active(execution_id, LEASE_EXPIRED_REASON)
            if run_id:
                runs.add(run_id)
        self.registry.cancel_all()
        self.coordinator.cancel_all()
        await self._reconcile_runs(runs)

    async def claim_allowed(self, session: AsyncSession) -> bool:
        """Checked inside the worker's claim transaction."""
        if await stop_latched(session):
            return False
        if not self.session_required:
            return True
        record = await session.get(ControlSessionModel, 1)
        return record is not None and record.state == "active" and self._lease_live()

    # -- supervision ---------------------------------------------------------

    async def _expire_queued_authorisations(self) -> None:
        queued = await self._active_executions((ExecutionStatus.QUEUED,))
        runs: set[str] = set()
        for engagement_id in {row[1] for row in queued}:
            async with self._db.session_factory() as session:
                authority = await self.authority.for_engagement(
                    session, engagement_id, wall=self._now()
                )
            if authority.deadline is not None:
                continue
            assert authority.reason is not None  # noqa: S101 - a refusal always has a reason
            async with self._db.session_factory() as session:
                await self._begin(session)
                runs |= await self._cancel_queued(session, authority.reason, [engagement_id])
                await session.commit()
        await self._reconcile_runs(runs)

    async def tick(self) -> None:
        async with self._lock:
            await self._expire_if_due()
        async with self._db.session_factory() as session:
            latched = await stop_latched(session)
        if latched:
            # Catches work committed concurrently with the stop.
            await self._cancel_all_work(STOP_REASON)
        await self._expire_queued_authorisations()

    async def run(self, stop: asyncio.Event, *, interval: float = 1.0) -> None:
        while not stop.is_set():
            try:
                await self.tick()
            except Exception:
                logger.exception("Control plane tick failed")
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                continue
