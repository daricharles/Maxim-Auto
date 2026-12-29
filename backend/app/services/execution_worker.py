"""Single-concurrency local asynchronous Execution Worker (Gates B, C, D).

Responsibilities:
- Claims durable `QUEUED` executions atomically (`BEGIN IMMEDIATE` + conditional
  `QUEUED -> PREPARING`) so concurrent workers cannot execute the same record.
- Resolves approved scanners exclusively through `ClosedScannerRegistry`.
- Enforces `PrelaunchAuthorizationGate.verify_before_launch()` immediately before
  any container launch; never trusts cached Checkpoint A/B results.
- Releases all SQLite write transactions before invoking `ContainerRuntime`.
- Enforces bounded output parsing, atomic hashed evidence persistence, structured
  finding persistence, and authoritative `DockerCleanupVerifier` verification before
  recording `COMPLETED` (or `CANCELLED` on cancellation).
- Never retries failed executions automatically.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from sqlalchemy import Select, and_, or_, select, text, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ValidationAppError
from app.db.models.assessment import AssessmentModel
from app.db.models.execution import AssessmentExecutionModel
from app.db.models.run import AssessmentRunModel
from app.db.session import DatabaseManager
from app.domain.audit import AuditOutcome
from app.domain.execution_adapters import ExecutionAdapterRegistry, MockExecutionAdapter
from app.domain.execution_classification import ELIGIBLE_EXECUTION_CLASSES, ExecutionClass
from app.domain.executions import (
    ACTIVE_EXECUTION_STATUSES,
    AssessmentExecutionRecord,
    CleanupStatus,
    ExecutionStatus,
)
from app.domain.runs import RunPreparationState, RunStatus
from app.domain.runtime import CleanupOutcome, RuntimeKind
from app.domain.scanners import ClosedScannerRegistry, ParsedScannerOutput, ScannerAdapter
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.run_repository import SQLAlchemyAssessmentRunRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services import authority as authority_reasons
from app.services.audit_service import AuditService
from app.services.authority import AuthorityClock
from app.services.cleanup_ledger import (
    RoutedCleanupVerifier,
    outstanding_cleanup_ids,
    record_cleanup_state,
)
from app.services.docker_runtime import (
    ContainerExecutionRequest,
    ContainerRuntime,
    RuntimeUnavailableError,
)
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.engagement_policy.dns_resolver import AsyncDNSClient
from app.services.evidence_normalizer import (
    EvidenceIngestionResult,
    EvidenceNormalizationPipeline,
)
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_service import ExecutionService
from app.services.launch_fence import FenceResult, LaunchFenceService
from app.services.launch_permission import (
    LaunchDecisionResult,
    LaunchPermissionService,
    deployment_fingerprint,
)
from app.services.launch_permit import PermitError, process_permit_authority
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.prelaunch_authorization import (
    PrelaunchAuthorizationGate,
    PrelaunchAuthorizationResult,
)
from app.services.run_service import AssessmentRunService

logger = logging.getLogger(__name__)

LEGACY_CANCELLATION_REASON = "legacy_unclassified_execution"


@dataclass(frozen=True, slots=True)
class AuthorizedLaunch:
    """What the shared prelaunch steps established for one execution."""

    prelaunch: PrelaunchAuthorizationResult
    target_value: str  # the authorized target (never None here)
    deadline: float  # suspend-aware authority deadline (boot seconds)
    decision: LaunchDecisionResult


class LocalExecutionWorker:
    """Single-concurrency local worker executing queued assessments in isolated containers."""

    def __init__(
        self,
        *,
        db_manager: DatabaseManager,
        runtime: ContainerRuntime,
        evidence_store: LocalEvidenceStore,
        dns_client: AsyncDNSClient,
        registry: ClosedScannerRegistry | None = None,
        adapter_registry: ExecutionAdapterRegistry | None = None,
        broker: ToolLLMBroker | None = None,
        work_dir: Path | None = None,
        worker_id: str | None = None,
        now_fn: Callable[[], datetime] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        runtime_kind: RuntimeKind = RuntimeKind.ROOTFUL,
        recovery_runtime_for: Callable[[RuntimeKind], ContainerRuntime | None] | None = None,
        cleanup_retry_interval_seconds: float = 30.0,
        claim_gate: Callable[[AsyncSession], Awaitable[bool]] | None = None,
        real_daemon_identity: Callable[[], Awaitable[str]] | None = None,
        authority: AuthorityClock | None = None,
        authority_check_interval_seconds: float = 1.0,
        authority_failure_limit_seconds: float = 5.0,
    ) -> None:
        self._db_manager = db_manager
        self._runtime = runtime
        self._evidence_store = evidence_store
        self._evidence_pipeline = EvidenceNormalizationPipeline(evidence_store)
        self._dns_client = dns_client
        self._registry = registry
        self._adapter_registry = adapter_registry or ExecutionAdapterRegistry.default()
        self._broker = broker
        self._work_dir = work_dir
        self._worker_id = worker_id or f"local-worker-{uuid4().hex[:8]}"
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._monotonic_fn = monotonic_fn or time.monotonic
        # New work runs on `runtime_kind`; recovery asks whichever daemon owns the record.
        # Without a resolver, the other kind is unreachable and its cleanup stays pending.
        self._runtime_kind = runtime_kind
        self._cleanup_retry_interval = cleanup_retry_interval_seconds
        self._cleanup_verifier = RoutedCleanupVerifier(
            runtime_for=recovery_runtime_for
            or (lambda kind: runtime if kind is runtime_kind else None),
            db_manager=db_manager,
            broker=self._broker,
            work_dir=self._work_dir,
            now_fn=self._now_fn,
        )
        self._stop_event = asyncio.Event()
        self._daemon_down = False
        # Emergency stop and the session lease; None allows claiming (tests).
        self._claim_gate = claim_gate
        self._real_daemon_identity = (
            real_daemon_identity  # ADR-020 §36; only a `real` claim uses it
        )
        self._authority = authority or AuthorityClock()
        self._authority_check_interval = authority_check_interval_seconds
        self._authority_failure_limit = authority_failure_limit_seconds

    def _resolve_scanner_adapter(self, *, tool_id: str, tool_version: str) -> ScannerAdapter:
        """Resolve an approved adapter through `ExecutionAdapterRegistry` (closed, no plugins)."""
        if self._registry is not None:
            return self._registry.resolve(tool_id=tool_id, tool_version=tool_version)
        exec_adapter = self._adapter_registry.resolve(tool_id=tool_id, tool_version=tool_version)
        if isinstance(exec_adapter, MockExecutionAdapter):
            return exec_adapter.inner_scanner
        # `claim_next_queued` verified the selected daemon, so its kind answers this.
        readiness = exec_adapter.verify_readiness(
            image_present=False,
            rootless_available=self._runtime_kind is RuntimeKind.ROOTLESS,
        )
        raise ValidationAppError(
            f"Adapter '{tool_id}' is not ready for runtime execution ({readiness.reason_code}): "
            f"{readiness.detail}"
        )

    def ingest_normalized_output(
        self,
        *,
        execution: AssessmentExecutionRecord,
        target_value: str,
        raw_bytes: bytes,
        output_format: str = "json",
        is_simulated: bool = False,
    ) -> EvidenceIngestionResult:
        """Persist raw bytes verbatim and normalize SARIF 2.1.0 or JSON via the common pipeline."""
        if output_format == "sarif":
            return self._evidence_pipeline.ingest_sarif(
                execution_id=execution.id,
                run_id=execution.run_id,
                tool_id=execution.tool_id,
                tool_version=execution.tool_version,
                tool_commit_sha=execution.tool_commit_sha,
                target_value=target_value,
                raw_bytes=raw_bytes,
                is_simulated=is_simulated,
            )
        return self._evidence_pipeline.ingest_json_findings(
            execution_id=execution.id,
            run_id=execution.run_id,
            tool_id=execution.tool_id,
            tool_version=execution.tool_version,
            tool_commit_sha=execution.tool_commit_sha,
            target_value=target_value,
            raw_bytes=raw_bytes,
            is_simulated=is_simulated,
        )

    @property
    def worker_id(self) -> str:
        return self._worker_id

    def stop(self) -> None:
        self._stop_event.set()

    async def reconcile_interrupted_on_startup(self) -> int:
        """Safely reconcile active executions left interrupted by a prior process restart.

        - `QUEUED` executions are preserved untouched so the worker loop can claim them.
        - `PREPARING` / `RUNNING` executions are never retried or marked `COMPLETED`:
          their container (if any) is verified/stopped and they transition to `FAILED`.
        - `CANCELLING` executions are finalized via `complete_cancellation()` using the
          authoritative `DockerCleanupVerifier`.
        """
        reconciled_count = 0
        seen: set[str] = set()
        while batch := await self._interrupted_batch(seen):
            for rec in batch:
                seen.add(rec.id)
                reconciled_count += await self._reconcile_interrupted(rec)
        reconciled_count += await self._reconcile_interrupted_runs()
        reconciled_count += await self._cancel_legacy_unclassified_queued()
        await self._report_orphaned_launch_decisions()
        return reconciled_count

    async def _report_orphaned_launch_decisions(self) -> int:
        """Report permitting fence decisions that no execution row points at (ADR-020 6.3).

        The fence writes the decision and the binding in one transaction, so an orphan means a
        bug or direct SQL. It authorizes nothing (authority is the execution row pointing at
        the decision); this only makes it visible, once per decision. Failures are logged and
        never block startup.
        """
        reported = 0
        try:
            async with self._db_manager.session_factory() as session:
                orphans = (
                    await session.execute(
                        text(
                            "SELECT d.id, d.execution_id, d.assessment_id, d.engagement_id "
                            "FROM execution_launch_decisions d "
                            "WHERE d.stage = 'fence' AND d.outcome = 'launch_permitted' "
                            "AND NOT EXISTS (SELECT 1 FROM assessment_executions e "
                            "WHERE e.launch_decision_id = d.id) "
                            "AND NOT EXISTS (SELECT 1 FROM audit_events a WHERE a.event_type = "
                            "'execution.launch_decision_orphaned' "
                            "AND a.resource_id = d.execution_id "
                            "AND json_extract(a.metadata_json, '$.decision_id') = d.id) "
                            "LIMIT 100"
                        )
                    )
                ).all()
                audit = AuditService(SQLAlchemyAuditRepository(session))
                for decision_id, execution_id, assessment_id, engagement_id in orphans:
                    await audit.record_event(
                        event_type="execution.launch_decision_orphaned",
                        actor=self._worker_id,
                        source="execution_worker",
                        outcome=AuditOutcome.FAILURE,
                        resource_type="assessment_execution",
                        resource_id=execution_id,
                        metadata={
                            "decision_id": decision_id,
                            "assessment_id": assessment_id,
                            "engagement_id": engagement_id,
                            "allows_execution": False,
                        },
                        commit=False,
                    )
                    reported += 1
                await session.commit()
        except Exception:
            logger.exception("Orphaned launch decision check failed")
        return reported

    async def _cancel_legacy_unclassified_queued(self) -> int:
        """Cancel every QUEUED legacy (`unclassified`) execution (ADR-020 D11, decision O-4).

        Uses the ordinary queued-cancellation path with an audit event, so nothing is
        deleted. A failure on one row is logged and does not stop the rest; the claim
        predicate separately keeps such rows from ever being claimed.
        """
        cancelled = 0
        seen: set[str] = set()
        while True:
            async with self._db_manager.session_factory() as session:
                rows = (
                    await session.execute(
                        select(AssessmentExecutionModel.id, AssessmentExecutionModel.run_id)
                        .where(
                            AssessmentExecutionModel.status == ExecutionStatus.QUEUED.value,
                            AssessmentExecutionModel.execution_class
                            == ExecutionClass.UNCLASSIFIED.value,
                            AssessmentExecutionModel.id.not_in(seen) if seen else true(),
                        )
                        .order_by(AssessmentExecutionModel.created_at.asc())
                        .limit(100)
                    )
                ).all()
            if not rows:
                return cancelled
            for execution_id, run_id in rows:
                seen.add(execution_id)
                try:
                    async with self._db_manager.session_factory() as session:
                        service = ExecutionService(
                            assessment_repository=SQLAlchemyAssessmentRepository(session),
                            execution_repository=SQLAlchemyExecutionRepository(session),
                            checkpoint_service=self._build_checkpoint_service(session),
                            audit_service=AuditService(SQLAlchemyAuditRepository(session)),
                            now_fn=self._now_fn,
                        )
                        await service.request_cancellation(
                            execution_id=execution_id,
                            reason=LEGACY_CANCELLATION_REASON,
                            actor="system",
                            source="legacy_classification_sweep",
                        )
                    cancelled += 1
                    await self._reconcile_parent_run(run_id)
                except Exception:
                    logger.exception(
                        "Could not cancel legacy unclassified execution %s",
                        execution_id,
                        extra={"execution_id": execution_id},
                    )

    async def _reconcile_interrupted_runs(self) -> int:
        """Finalize multi-tool runs left in `preparation_state='preparing'` after a crash.

        Supported deployment assumption (ADR-016):
        - Relies on the single-process one-backend-per-SQLite-database lock and executes
          during FastAPI `lifespan` before HTTP requests are served. Split API and worker
          processes sharing one SQLite database are NOT supported.

        Safety guarantees:
        - Each run is recovered inside its own isolated transaction and exception boundary
          so a failure on one run is logged and does not abort recovery of other runs.
        - Queued children are cancelled (`QUEUED -> CANCELLED`) without deleting records or
          discarding cleanup obligations; active children keep the parent non-terminal until
          termination is confirmed.
        """
        reconciled_count = 0
        seen: set[str] = set()
        while True:
            async with self._db_manager.session_factory() as session:
                run_repo = SQLAlchemyAssessmentRunRepository(session)
                ids = await run_repo.list_preparing_ids(exclude_ids=seen, limit=100)
            if not ids:
                break
            for run_id in ids:
                seen.add(run_id)
                try:
                    recovered = await self._recover_single_interrupted_run(run_id)
                except Exception:
                    logger.exception(
                        "Failed to recover interrupted preparing run %s",
                        run_id,
                        extra={"run_id": run_id},
                    )
                    continue
                if recovered:
                    reconciled_count += 1
        return reconciled_count

    async def _recover_single_interrupted_run(self, run_id: str) -> bool:
        """Atomically recover one run left in `preparation_state='preparing'`."""
        async with self._db_manager.session_factory() as session:
            try:
                if session.get_bind().dialect.name == "sqlite":
                    await session.execute(text("BEGIN IMMEDIATE"))
                run_repo = SQLAlchemyAssessmentRunRepository(session)
                exec_repo = SQLAlchemyExecutionRepository(session)
                audit_svc = AuditService(SQLAlchemyAuditRepository(session))
                run = await run_repo.get_by_id(run_id)
                if run is None or run.preparation_state is not RunPreparationState.PREPARING:
                    await session.rollback()
                    return False
                now = self._now_fn().astimezone(UTC)
                children = await exec_repo.list_by_run(run.id)
                reason = "Parent run preparation interrupted by backend restart."
                cancelled_queued = 0
                for child in children:
                    if child.status is not ExecutionStatus.QUEUED:
                        continue
                    updated_child = await exec_repo.transition_status(
                        child.id,
                        expected_status=ExecutionStatus.QUEUED,
                        target_status=ExecutionStatus.CANCELLED,
                        updated_at=now,
                        cancellation_requested_at=now,
                        cancellation_reason=reason,
                        finished_at=now,
                        cleanup_status=CleanupStatus.NOT_STARTED,
                        commit=False,
                    )
                    if updated_child is not None:
                        cancelled_queued += 1
                        await audit_svc.record_event(
                            event_type="execution.cancelled",
                            actor=self._worker_id,
                            source="execution_worker",
                            outcome=AuditOutcome.SUCCESS,
                            resource_type="assessment_execution",
                            resource_id=updated_child.id,
                            metadata={
                                "assessment_id": updated_child.assessment_id,
                                "engagement_id": updated_child.engagement_id,
                                "target_id": updated_child.target_id,
                                "run_id": run.id,
                                "previous_status": ExecutionStatus.QUEUED.value,
                                "new_status": ExecutionStatus.CANCELLED.value,
                                "cleanup_status": updated_child.cleanup_status.value,
                                "cancellation_reason": reason,
                                "allows_execution": False,
                            },
                            commit=False,
                        )
                refreshed = await exec_repo.list_by_run(run.id)
                completed = sum(1 for c in refreshed if c.status is ExecutionStatus.COMPLETED)
                failed = sum(
                    1
                    for c in refreshed
                    if c.status in (ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT)
                )
                cancelled = sum(1 for c in refreshed if c.status is ExecutionStatus.CANCELLED)
                blocked = sum(1 for c in refreshed if c.status is ExecutionStatus.POLICY_BLOCKED)
                outstanding_active = [c for c in refreshed if c.status in ACTIVE_EXECUTION_STATUSES]
                was_cancelled = (
                    run.cancellation_requested_at is not None or run.status is RunStatus.CANCELLING
                )
                next_prep = (
                    RunPreparationState.CANCELLED if was_cancelled else RunPreparationState.FAILED
                )
                if outstanding_active:
                    next_status = (
                        RunStatus.CANCELLING
                        if (
                            was_cancelled
                            or any(c.status is ExecutionStatus.CANCELLING for c in refreshed)
                        )
                        else RunStatus.RUNNING
                    )
                    finished_at = None
                else:
                    next_status = RunStatus.CANCELLED if was_cancelled else RunStatus.FAILED
                    finished_at = run.finished_at or now
                updated_run = await run_repo.update_aggregate(
                    run_id=run.id,
                    status=next_status,
                    completed_children=completed,
                    failed_children=failed,
                    cancelled_children=cancelled,
                    blocked_children=blocked,
                    preparation_state=next_prep,
                    finished_at=finished_at,
                    now=now,
                    expected_preparation_state=RunPreparationState.PREPARING,
                    commit=False,
                )
                if updated_run is None:
                    await session.rollback()
                    return False
                await audit_svc.record_event(
                    event_type="assessment_run.preparation_interrupted",
                    actor=self._worker_id,
                    source="execution_worker",
                    outcome=AuditOutcome.FAILURE,
                    resource_type="assessment_run",
                    resource_id=run.id,
                    metadata={
                        "run_id": run.id,
                        "assessment_id": run.assessment_id,
                        "status": next_status.value,
                        "preparation_state": next_prep.value,
                        "prepared_children": len(refreshed),
                        "cancelled_queued_children": cancelled_queued,
                        "active_children": len(outstanding_active),
                        "total_children": run.total_children,
                        "reason": "Run preparation interrupted by backend restart.",
                    },
                    commit=False,
                )
                await session.commit()
                return True
            except Exception:
                await session.rollback()
                raise

    async def _interrupted_batch(self, seen: set[str]) -> list[AssessmentExecutionRecord]:
        async with self._db_manager.session_factory() as session:
            stmt = select(AssessmentExecutionModel.id).where(
                AssessmentExecutionModel.status.in_(
                    (
                        ExecutionStatus.PREPARING.value,
                        ExecutionStatus.RUNNING.value,
                        ExecutionStatus.CANCELLING.value,
                    )
                ),
                AssessmentExecutionModel.id.not_in(seen),
            )
            ids = (await session.execute(stmt.limit(100))).scalars().all()
            repository = SQLAlchemyExecutionRepository(session)
            records = [await repository.get_by_id(str(item)) for item in ids]
        return [record for record in records if record is not None]

    async def _reconcile_interrupted(self, rec: AssessmentExecutionRecord) -> int:
        if rec.status is ExecutionStatus.CANCELLING:
            await self._finalize_if_cancelling_or_fetch(rec.id)
            await self._reconcile_parent_run(rec.run_id)
            return 1
        elif rec.status in (ExecutionStatus.PREPARING, ExecutionStatus.RUNNING):
            cleanup_receipt = await self._cleanup_verifier.verify_cleanup(rec)
            await self._fail_execution(
                execution_id=rec.id,
                expected_status=rec.status,
                reason="Execution interrupted by backend restart; automatic retry disabled.",
                cleanup_status=cleanup_receipt.cleanup_status,
                event_type="execution.failed",
            )
            await self._reconcile_parent_run(rec.run_id)
            return 1
        return 0

    async def retry_outstanding_cleanups(self, *, limit: int = 20) -> int:
        """Re-run cleanup for finished executions not yet verified; returns how many now are.

        Terminal execution rows stay immutable; progress is recorded on the cleanup task.
        """
        async with self._db_manager.session_factory() as session:
            ids = await outstanding_cleanup_ids(session, limit=limit)
        verified = 0
        for execution_id in ids:
            async with self._db_manager.session_factory() as session:
                record = await SQLAlchemyExecutionRepository(session).get_by_id(execution_id)
            if record is None:
                continue
            receipt = await self._cleanup_verifier.verify_cleanup(record)
            if receipt.cleanup_status is not CleanupStatus.VERIFIED:
                continue
            verified += 1
            async with self._db_manager.session_factory() as session:
                await AuditService(SQLAlchemyAuditRepository(session)).record_event(
                    event_type="execution.cleanup_verified",
                    actor=self._worker_id,
                    source="execution_worker",
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="assessment_execution",
                    resource_id=record.id,
                    metadata={"runtime_kind": record.runtime_kind or "rootful"},
                    commit=True,
                )
        return verified

    async def run_forever(self, *, poll_interval_seconds: float = 0.5) -> None:
        """Poll and process queued executions one at a time until `stop()` is called."""
        next_cleanup_retry = 0.0
        while not self._stop_event.is_set():
            if time.monotonic() >= next_cleanup_retry:
                try:
                    await self.retry_outstanding_cleanups()
                except Exception:
                    logger.exception("Outstanding cleanup retry failed")
                next_cleanup_retry = time.monotonic() + self._cleanup_retry_interval
            try:
                processed = await self.process_one()
            except Exception:
                logger.exception("Unhandled error in LocalExecutionWorker loop")
                processed = None
            if processed is None:
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=poll_interval_seconds)
                except TimeoutError:
                    continue

    def _queued_for_this_runtime(
        self,
        classes: frozenset[ExecutionClass] = ELIGIBLE_EXECUTION_CLASSES,
        only_id: str | None = None,
    ) -> Select[str]:
        """Oldest-first queued work frozen to the selected kind; NULL (legacy) is rootful.

        ``classes`` and ``only_id`` narrow the selection for a launch that names one execution
        (the real hand-off); the default is the worker loop's own selection, unchanged.
        """
        kind = AssessmentExecutionModel.runtime_kind == self._runtime_kind.value
        if self._runtime_kind is RuntimeKind.ROOTFUL:
            kind = or_(kind, AssessmentExecutionModel.runtime_kind.is_(None))
        return (
            select(AssessmentExecutionModel.id)
            .join(
                AssessmentModel,
                AssessmentModel.id == AssessmentExecutionModel.assessment_id,
            )
            .outerjoin(
                AssessmentRunModel,
                AssessmentRunModel.id == AssessmentExecutionModel.run_id,
            )
            .where(
                AssessmentExecutionModel.status == ExecutionStatus.QUEUED.value,
                # ADR-020 stage 3: only an eligible recorded class is ever claimed. Legacy
                # `unclassified` and `real` rows stay QUEUED (the class is immutable).
                AssessmentExecutionModel.execution_class.in_(sorted(c.value for c in classes)),
                *([AssessmentExecutionModel.id == only_id] if only_id is not None else []),
                AssessmentModel.deleted_at.is_(None),
                or_(
                    AssessmentExecutionModel.run_id.is_(None),
                    and_(
                        AssessmentRunModel.id.is_not(None),
                        AssessmentRunModel.status.in_(
                            (RunStatus.QUEUED.value, RunStatus.RUNNING.value)
                        ),
                        AssessmentRunModel.cancellation_requested_at.is_(None),
                        AssessmentRunModel.preparation_state == RunPreparationState.READY.value,
                    ),
                ),
                kind,
            )
            .order_by(AssessmentExecutionModel.created_at.asc(), AssessmentExecutionModel.id.asc())
            .limit(1)
        )

    async def _claimable_daemon(
        self,
        classes: frozenset[ExecutionClass] = ELIGIBLE_EXECUTION_CLASSES,
        only_id: str | None = None,
    ) -> str | None:
        """Engine ID to claim with, when matching work is queued and the daemon answers.

        Otherwise the work stays QUEUED: it is never failed for a daemon outage and
        never sent to another daemon. The daemon is only probed when work is waiting.
        """
        async with self._db_manager.session_factory() as session:
            queued = await session.scalar(self._queued_for_this_runtime(classes, only_id))
        if queued is None:
            return None
        real_only = classes == frozenset({ExecutionClass.REAL})
        if real_only and self._real_daemon_identity is None:
            # No fallback to the backend's own daemon socket for `real` (ADR-020 §36).
            logger.warning("real execution queued but no verified daemon identity is configured")
            return None
        verify = self._real_daemon_identity if real_only else self._runtime.verify_daemon
        assert verify is not None  # noqa: S101 - narrowed above
        try:
            daemon_id = await verify()
        except RuntimeUnavailableError as exc:
            if not self._daemon_down:
                logger.warning(
                    "%s runtime unavailable; queued executions are waiting: %s",
                    self._runtime_kind.value,
                    exc,
                )
            self._daemon_down = True
            return None
        self._daemon_down = False
        return daemon_id

    async def claim_next_queued(
        self,
        *,
        classes: frozenset[ExecutionClass] = ELIGIBLE_EXECUTION_CLASSES,
        only_id: str | None = None,
    ) -> AssessmentExecutionRecord | None:
        """Atomically claim the oldest QUEUED execution (`QUEUED -> PREPARING`)."""
        daemon_id = await self._claimable_daemon(classes, only_id)
        if daemon_id is None:
            return None
        async with self._db_manager.session_factory() as session:
            try:
                if session.get_bind().dialect.name == "sqlite":
                    await session.execute(text("BEGIN IMMEDIATE"))
                if self._claim_gate is not None and not await self._claim_gate(session):
                    await session.rollback()
                    return None
                # NULL identity means the row predates it; nothing exists for it yet.
                stmt = self._queued_for_this_runtime(classes, only_id).where(
                    or_(
                        AssessmentExecutionModel.daemon_id.is_(None),
                        AssessmentExecutionModel.daemon_id == daemon_id,
                    )
                )
                row_id = (await session.execute(stmt)).scalar_one_or_none()
                if row_id is None:
                    await session.rollback()
                    return None

                exec_repo = SQLAlchemyExecutionRepository(session)
                audit_svc = AuditService(SQLAlchemyAuditRepository(session))
                now = self._now_fn().astimezone(UTC)
                claimed = await exec_repo.transition_status(
                    str(row_id),
                    expected_status=ExecutionStatus.QUEUED,
                    target_status=ExecutionStatus.PREPARING,
                    updated_at=now,
                    worker_id=self._worker_id,
                    runtime_kind=self._runtime_kind.value,
                    daemon_id=daemon_id,
                    commit=False,
                )
                if claimed is None:
                    await session.rollback()
                    return None
                # Committed with the claim, so ownership is durable before any resource.
                await record_cleanup_state(
                    session,
                    execution_id=claimed.id,
                    runtime_kind=self._runtime_kind,
                    state=CleanupOutcome.PENDING,
                    now=now,
                    attempted=False,
                )

                await audit_svc.record_event(
                    event_type="execution.claimed",
                    actor=self._worker_id,
                    source="execution_worker",
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="assessment_execution",
                    resource_id=claimed.id,
                    metadata={
                        "assessment_id": claimed.assessment_id,
                        "engagement_id": claimed.engagement_id,
                        "worker_id": self._worker_id,
                        "runtime_kind": claimed.runtime_kind,
                        "daemon_id": claimed.daemon_id,
                        "previous_status": ExecutionStatus.QUEUED.value,
                        "new_status": claimed.status.value,
                        "allows_execution": False,
                    },
                    commit=False,
                )
                await session.commit()
                return claimed
            except Exception:
                await session.rollback()
                raise

    async def _reconcile_parent_run(self, run_id: str | None) -> None:
        """Recompute parent AssessmentRun aggregate status when a child changes state."""
        if run_id is None:
            return
        async with self._db_manager.session_factory() as session:
            exec_repo = SQLAlchemyExecutionRepository(session)
            assess_repo = SQLAlchemyAssessmentRepository(session)
            exec_svc = ExecutionService(
                execution_repository=exec_repo,
                assessment_repository=assess_repo,
                checkpoint_service=self._build_checkpoint_service(session),
                audit_service=AuditService(SQLAlchemyAuditRepository(session)),
                now_fn=self._now_fn,
            )
            run_svc = AssessmentRunService(
                run_repository=SQLAlchemyAssessmentRunRepository(session),
                assessment_repository=assess_repo,
                execution_repository=exec_repo,
                execution_service=exec_svc,
                now_fn=self._now_fn,
            )
            await run_svc.reconcile_run(run_id)

    async def process_one(
        self,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> AssessmentExecutionRecord | None:
        """Claim and execute at most one queued execution end-to-end."""
        claimed = await self.claim_next_queued()
        if claimed is None:
            return None
        await self._reconcile_parent_run(claimed.run_id)
        try:
            result = await self.execute_claimed(claimed.id, cancel_event=cancel_event)
        finally:
            await self._reconcile_parent_run(claimed.run_id)
        return result

    async def execute_claimed(
        self,
        execution_id: str,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> AssessmentExecutionRecord:
        """Run prelaunch gate, isolated Docker scanner, cleanup, and evidence persistence."""
        # Step 1: Load execution & validate against closed scanner registry
        async with self._db_manager.session_factory() as session:
            exec_repo = SQLAlchemyExecutionRepository(session)
            execution = await exec_repo.get_by_id(execution_id)
            if execution is None:
                raise ValidationAppError(f"Execution '{execution_id}' not found.")
        if execution.runtime_kind != self._runtime_kind.value:
            # Left untouched for reconciliation, which asks the daemon that owns it.
            owner = self._runtime_kind.value
            raise ValidationAppError(
                f"Execution '{execution_id}' is not owned by the {owner} runtime."
            )

        try:
            adapter: ScannerAdapter = self._resolve_scanner_adapter(
                tool_id=execution.tool_id,
                tool_version=execution.tool_version,
            )
            validated_config = adapter.validate_config(execution.tool_config)
        except Exception as exc:
            return await self._fail_execution(
                execution_id=execution_id,
                expected_status=ExecutionStatus.PREPARING,
                reason=f"Scanner registry/config validation failed: {exc}",
                cleanup_status=CleanupStatus.NOT_STARTED,
                event_type="execution.failed",
            )

        # Steps 2-3: fresh prelaunch gate, authority deadline and the recorded prelaunch decision
        # (shared with the real hand-off; any denial has already failed the execution).
        authorized = await self.authorize_launch(execution)
        if isinstance(authorized, AssessmentExecutionRecord):
            return authorized
        deadline, target_value = authorized.deadline, authorized.target_value
        revoked_authority: list[str] = []

        # Step 3: the final launch fence (ADR-020): live authorization is repeated in full and
        # PREPARING -> RUNNING happens in the same transaction as the permitting decision.
        container_name = f"cs-exec-{execution.id}"
        fence = await self._run_fence(execution.id)
        if fence.not_preparing:
            return await self._finalize_if_cancelling_or_fetch(execution.id)
        if fence.record_failed:
            return await self._fail_execution(
                execution_id=execution_id,
                expected_status=ExecutionStatus.PREPARING,
                reason="Launch fence could not be established or recorded.",
                cleanup_status=CleanupStatus.NOT_STARTED,
                event_type="execution.failed",
                reason_codes=list(fence.evaluation.evaluation.reason_codes),
            )
        if fence.failed is not None:
            return fence.failed
        running_exec = fence.running
        final_spec = fence.evaluation.final_spec
        if running_exec is None or final_spec is None or fence.decision_id is None:
            return await self._finalize_if_cancelling_or_fetch(execution.id)

        # Step 4: Execute inside isolated Docker container (NO open SQLite transaction!)
        env_vars = adapter.build_container_env(
            validated_config=validated_config,
            target_value=target_value,
            execution_id=execution.id,
        )
        try:
            permit = process_permit_authority().issue(
                execution_id=execution.id,
                fence_decision_id=fence.decision_id,
                final_spec_hash=final_spec.final_spec_hash,
                execution_class=final_spec.execution_class.value,
                adapter_id=final_spec.adapter_id,
                adapter_version=final_spec.adapter_version,
                runtime_kind=final_spec.runtime_kind,
                daemon_id=final_spec.daemon_id,
                deployment_fingerprint=deployment_fingerprint(),
                timeout_seconds=final_spec.timeout_seconds,
            )
        except PermitError as exc:
            cleanup_receipt = await self._cleanup_verifier.verify_cleanup(running_exec)
            return await self._fail_execution(
                execution_id=execution.id,
                expected_status=ExecutionStatus.RUNNING,
                reason=f"Launch permit refused: {exc}",
                cleanup_status=cleanup_receipt.cleanup_status,
                event_type="execution.failed",
            )
        request = ContainerExecutionRequest(
            execution_id=execution.id,
            container_name=container_name,
            profile=adapter.profile,
            env_vars=env_vars,
            timeout_seconds=final_spec.timeout_seconds,
            expected_image_digest=execution.tool_image_digest,
            expected_daemon_id=execution.daemon_id,
            permit=permit,
        )

        effective_cancel_event = cancel_event or asyncio.Event()
        watcher_stop = asyncio.Event()
        watcher_task = asyncio.create_task(
            self._watch_cancellation(execution.id, effective_cancel_event, watcher_stop)
        )
        authority_task = asyncio.create_task(
            self._watch_authority(
                execution, deadline, effective_cancel_event, watcher_stop, revoked_authority
            )
        )
        try:
            run_result = await self._runtime.run_scanner(
                request,
                cancel_event=effective_cancel_event,
            )
        except RuntimeUnavailableError as exc:
            watcher_stop.set()
            await watcher_task
            cleanup_receipt = await self._cleanup_verifier.verify_cleanup(running_exec)
            return await self._fail_execution(
                execution_id=execution.id,
                expected_status=ExecutionStatus.RUNNING,
                reason=f"Container runtime unavailable: {exc}",
                cleanup_status=cleanup_receipt.cleanup_status,
                event_type="execution.failed",
            )
        except Exception as exc:
            watcher_stop.set()
            await watcher_task
            cleanup_receipt = await self._cleanup_verifier.verify_cleanup(running_exec)
            return await self._fail_execution(
                execution_id=execution.id,
                expected_status=ExecutionStatus.RUNNING,
                reason=f"Unexpected runtime error: {exc}",
                cleanup_status=cleanup_receipt.cleanup_status,
                event_type="execution.failed",
            )
        finally:
            watcher_stop.set()
            if not watcher_task.done():
                await watcher_task
            await authority_task

        # Step 5: Handle cancellation, timeout, runtime failure, or output parsing
        if run_result.cancelled or effective_cancel_event.is_set():
            if revoked_authority:
                await self._preserve_partial_output(
                    running_exec, run_result.stdout, run_result.stderr, revoked_authority[0]
                )
            return await self._handle_runtime_cancellation(execution.id)

        cleanup_receipt = await self._cleanup_verifier.verify_cleanup(running_exec)

        if run_result.timed_out:
            return await self._timeout_execution(
                execution_id=execution.id,
                cleanup_status=cleanup_receipt.cleanup_status,
            )

        if run_result.output_limit_exceeded:
            return await self._fail_execution(
                execution_id=execution.id,
                expected_status=ExecutionStatus.RUNNING,
                reason="Scanner output exceeded maximum permitted size limit.",
                cleanup_status=cleanup_receipt.cleanup_status,
                exit_code=run_result.exit_code,
                event_type="execution.failed",
            )

        if run_result.exit_code != 0:
            return await self._fail_execution(
                execution_id=execution.id,
                expected_status=ExecutionStatus.RUNNING,
                reason=f"Scanner exited with non-zero exit code {run_result.exit_code}.",
                cleanup_status=cleanup_receipt.cleanup_status,
                exit_code=run_result.exit_code,
                event_type="execution.failed",
            )

        if cleanup_receipt.cleanup_status is not CleanupStatus.VERIFIED:
            return await self._fail_execution(
                execution_id=execution.id,
                expected_status=ExecutionStatus.RUNNING,
                reason=f"Container cleanup verification failed: {cleanup_receipt.summary}",
                cleanup_status=cleanup_receipt.cleanup_status,
                exit_code=run_result.exit_code,
                event_type="execution.failed",
            )

        try:
            parsed: ParsedScannerOutput = adapter.parse_output(
                stdout=run_result.stdout,
                stderr=run_result.stderr,
                target_value=target_value,
            )
        except Exception as exc:
            return await self._fail_execution(
                execution_id=execution.id,
                expected_status=ExecutionStatus.RUNNING,
                reason=f"Scanner output validation failed: {exc}",
                cleanup_status=cleanup_receipt.cleanup_status,
                exit_code=run_result.exit_code,
                event_type="execution.failed",
            )

        # Step 6: Persist hashed evidence + structured findings + COMPLETED atomically
        return await self._persist_results_and_complete(
            execution=running_exec,
            parsed=parsed,
            stdout=run_result.stdout,
            stderr=run_result.stderr,
        )

    async def authorize_launch(
        self, execution: AssessmentExecutionRecord
    ) -> AuthorizedLaunch | AssessmentExecutionRecord:
        """Prelaunch gate, authority deadline and the recorded prelaunch decision.

        Returns the authorization, or the execution after it was failed (denied or not
        authorized). This is the one implementation both the simulation worker and the real
        hand-off use; it decides nothing new and widens nothing.
        """
        execution_id = execution.id
        # Step 2: Mandatory fresh prelaunch authorization gate (never trusts cached checkpoints)
        async with self._db_manager.session_factory() as session:
            cp_svc = self._build_checkpoint_service(session)
            gate = PrelaunchAuthorizationGate(
                execution_repository=SQLAlchemyExecutionRepository(session),
                assessment_repository=SQLAlchemyAssessmentRepository(session),
                target_repository=SQLAlchemyTargetRepository(session),
                checkpoint_service=cp_svc,
                now_fn=self._now_fn,
            )
            prelaunch = await gate.verify_before_launch(
                execution_id,
                actor=self._worker_id,
                source="execution_worker",
            )

        if not prelaunch.authorized or prelaunch.target_value is None:
            return await self._fail_execution(
                execution_id=execution_id,
                expected_status=ExecutionStatus.PREPARING,
                reason=prelaunch.explanation,
                cleanup_status=CleanupStatus.NOT_STARTED,
                event_type="execution.prelaunch_denied",
                reason_codes=[c.value for c in prelaunch.reason_codes],
            )

        # Authority is converted to a suspend-aware deadline once, here, at launch.
        async with self._db_manager.session_factory() as session:
            authority = await self._authority.for_engagement(
                session, execution.engagement_id, wall=self._now_fn().astimezone(UTC)
            )
        if authority.deadline is None:
            return await self._fail_execution(
                execution_id=execution_id,
                expected_status=ExecutionStatus.PREPARING,
                reason=f"Launch refused: {authority.reason}.",
                cleanup_status=CleanupStatus.NOT_STARTED,
                event_type="execution.prelaunch_denied",
            )
        deadline = authority.deadline

        # ADR-020 stage 4 (prelaunch): one append-only decision, recorded before anything
        # starts. A denial, or any failure to record, fails the execution. This verdict is
        # not permission to start by itself; the fence stage adds that later.
        async with self._db_manager.session_factory() as session:
            decision = await LaunchPermissionService(
                session,
                adapter_registry=self._adapter_registry,
                now_boot_fn=self._authority.now,
                now_fn=self._now_fn,
            ).decide_prelaunch(
                execution_id=execution.id,
                policy_snapshot_id=(
                    prelaunch.checkpoint_result.snapshot_id
                    if prelaunch.checkpoint_result is not None
                    else None
                ),
                checkpoint_allowed=prelaunch.authorized,
                authority_deadline_boot_s=deadline,
                actor=self._worker_id,
                source="execution_worker",
            )
        if not decision.allowed:
            return await self._fail_execution(
                execution_id=execution_id,
                expected_status=ExecutionStatus.PREPARING,
                reason="Launch denied: " + ", ".join(decision.evaluation.reason_codes),
                cleanup_status=CleanupStatus.NOT_STARTED,
                event_type="execution.failed",
                reason_codes=list(decision.evaluation.reason_codes),
            )
        assert prelaunch.target_value is not None  # noqa: S101 (checked above)
        return AuthorizedLaunch(
            prelaunch=prelaunch,
            target_value=prelaunch.target_value,
            deadline=deadline,
            decision=decision,
        )

    # -- the real hand-off's view of the worker (no logic of its own) -----------------------------

    @property
    def runtime_kind(self) -> RuntimeKind:
        return self._runtime_kind

    async def claim_real(self, execution_id: str) -> AssessmentExecutionRecord | None:
        """Claim exactly this QUEUED ``real`` execution (``QUEUED -> PREPARING``), or ``None``."""
        return await self.claim_next_queued(
            classes=frozenset({ExecutionClass.REAL}), only_id=execution_id
        )

    async def fail_launch(
        self, execution_id: str, *, reason: str, reason_codes: list[str], provisioned: bool
    ) -> AssessmentExecutionRecord:
        """Fail a ``PREPARING`` execution. With ``provisioned`` objects may exist: the cleanup stays
        ``pending`` (the reaper owns it) instead of being recorded as verified."""
        return await self._fail_execution(
            execution_id=execution_id,
            expected_status=ExecutionStatus.PREPARING,
            reason=reason,
            cleanup_status=CleanupStatus.PENDING if provisioned else CleanupStatus.NOT_STARTED,
            event_type="execution.failed",
            reason_codes=reason_codes,
        )

    async def mark_real_started(
        self, execution_id: str, *, decision_id: str, container_ids: tuple[str, ...]
    ) -> AssessmentExecutionRecord | None:
        """``PREPARING -> RUNNING`` after the broker started the containers, bound to the recorded
        fence decision. ``None`` when the row is no longer PREPARING (cancelled meanwhile)."""
        async with self._db_manager.session_factory() as session:
            try:
                if session.get_bind().dialect.name == "sqlite":
                    await session.execute(text("BEGIN IMMEDIATE"))
                now = self._now_fn().astimezone(UTC)
                running = await SQLAlchemyExecutionRepository(session).transition_status(
                    execution_id,
                    expected_status=ExecutionStatus.PREPARING,
                    target_status=ExecutionStatus.RUNNING,
                    updated_at=now,
                    started_at=now,
                    container_id=container_ids[0] if container_ids else None,
                    cleanup_status=CleanupStatus.PENDING,
                    launch_decision_id=decision_id,
                    commit=False,
                )
                if running is None:
                    await session.rollback()
                    return None
                await AuditService(SQLAlchemyAuditRepository(session)).record_event(
                    event_type="execution.started",
                    actor=self._worker_id,
                    source="real_launch",
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="assessment_execution",
                    resource_id=execution_id,
                    metadata={"decision_id": decision_id, "container_ids": list(container_ids)},
                    commit=False,
                )
                await session.commit()
                return running
            except Exception:
                await session.rollback()
                raise

    async def complete_real_run(
        self, execution_id: str, *, parsed: ParsedScannerOutput, raw: bytes
    ) -> AssessmentExecutionRecord | None:
        """``RUNNING -> COMPLETED`` with the harvested raw output as evidence and its findings.

        The cleanup stays ``pending``: the reaper owns it and this worker has not seen its
        attestation. ``None`` when the row is not (or no longer) RUNNING, for example cancelled.
        """
        async with self._db_manager.session_factory() as session:
            rec = await SQLAlchemyExecutionRepository(session).get_by_id(execution_id)
        if rec is None or rec.status is not ExecutionStatus.RUNNING:
            return None
        return await self._persist_results_and_complete(
            execution=rec,
            parsed=parsed,
            stdout=raw,
            stderr=b"",
            cleanup_status=CleanupStatus.PENDING,
        )

    async def fail_real_run(
        self, execution_id: str, *, reason: str, reason_codes: list[str]
    ) -> AssessmentExecutionRecord:
        """``RUNNING -> FAILED`` for a started ``real`` run; the cleanup stays ``pending``."""
        return await self._fail_execution(
            execution_id=execution_id,
            expected_status=ExecutionStatus.RUNNING,
            reason=reason,
            cleanup_status=CleanupStatus.PENDING,
            event_type="execution.failed",
            reason_codes=reason_codes,
        )

    def _build_checkpoint_service(self, session: AsyncSession) -> PolicyCheckpointService:
        audit_svc = AuditService(SQLAlchemyAuditRepository(session))
        return PolicyCheckpointService(
            engagement_repository=SQLAlchemyEngagementRepository(session),
            target_repository=SQLAlchemyTargetRepository(session),
            authorization_repository=SQLAlchemyAuthorizationRepository(session),
            exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
            snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
            dns_client=self._dns_client,
            audit_service=audit_svc,
            now_fn=self._now_fn,
            monotonic_fn=self._monotonic_fn,
        )

    async def _watch_cancellation(
        self,
        execution_id: str,
        cancel_event: asyncio.Event,
        stop_event: asyncio.Event,
    ) -> None:
        while not stop_event.is_set() and not cancel_event.is_set():
            try:
                async with self._db_manager.session_factory() as session:
                    rec = await SQLAlchemyExecutionRepository(session).get_by_id(execution_id)
                    if rec is not None and rec.status is ExecutionStatus.CANCELLING:
                        cancel_event.set()
                        return
            except Exception:
                logger.debug(
                    "Cancellation watcher poll error for execution %s",
                    execution_id,
                    exc_info=True,
                )
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=0.05)
            except TimeoutError:
                continue

    async def _watch_authority(
        self,
        execution: AssessmentExecutionRecord,
        deadline: float,
        cancel_event: asyncio.Event,
        stop_event: asyncio.Event,
        revoked: list[str],
    ) -> None:
        """Cancel when authorisation ends. Re-checks can only bring the deadline forward."""
        next_check = self._authority.now() + self._authority_check_interval
        failing_since: float | None = None
        reason: str | None = None
        while not stop_event.is_set() and not cancel_event.is_set():
            now = self._authority.now()
            if now >= deadline:
                reason = authority_reasons.EXPIRED
                break
            if now >= next_check:
                next_check = now + self._authority_check_interval
                try:
                    async with self._db_manager.session_factory() as session:
                        current = await self._authority.for_engagement(
                            session,
                            execution.engagement_id,
                            wall=self._now_fn().astimezone(UTC),
                        )
                except Exception:
                    logger.warning("Authorisation re-check failed", exc_info=True)
                    failing_since = now if failing_since is None else failing_since
                    if now - failing_since >= self._authority_failure_limit:
                        reason = authority_reasons.UNVERIFIABLE
                        break
                else:
                    failing_since = None
                    if current.deadline is None:
                        reason = current.reason
                        break
                    deadline = min(deadline, current.deadline)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=0.05)
            except TimeoutError:
                continue
        if reason is None:
            return
        revoked.append(reason)
        if self._broker is not None:
            self._broker.revoke_execution_tokens(execution.id)
        try:
            async with self._db_manager.session_factory() as session:
                service = ExecutionService(
                    assessment_repository=SQLAlchemyAssessmentRepository(session),
                    execution_repository=SQLAlchemyExecutionRepository(session),
                    checkpoint_service=self._build_checkpoint_service(session),
                    audit_service=AuditService(SQLAlchemyAuditRepository(session)),
                    now_fn=self._now_fn,
                )
                await service.request_cancellation(
                    execution_id=execution.id,
                    reason=reason,
                    actor=self._worker_id,
                    source="authorization_enforcement",
                )
        except Exception:
            logger.exception("Could not record the authorisation cancellation")
        finally:
            cancel_event.set()  # the container stops even if recording failed

    async def _preserve_partial_output(
        self,
        execution: AssessmentExecutionRecord,
        stdout: bytes,
        stderr: bytes,
        reason: str,
    ) -> None:
        """Keep bounded raw output as evidence; it is never parsed into findings."""
        try:
            async with self._db_manager.session_factory() as session:
                repository = SQLAlchemyEvidenceRepository(session)
                evidence_ids: list[str] = []
                for kind, data in (("stdout_raw", stdout), ("stderr_raw", stderr)):
                    if not data:
                        continue
                    evidence_id = str(uuid4())
                    stored = self._evidence_store.write_bytes(
                        execution_id=execution.id,
                        evidence_id=evidence_id,
                        extension="log",
                        data=data,
                    )
                    await repository.create(
                        evidence_id=evidence_id,
                        execution_id=execution.id,
                        assessment_id=execution.assessment_id,
                        engagement_id=execution.engagement_id,
                        artifact_kind=kind,
                        content_type="text/plain",
                        size_bytes=stored.size_bytes,
                        sha256_digest=stored.sha256_digest,
                        storage_relpath=stored.storage_relpath,
                        created_at=self._now_fn().astimezone(UTC),
                        commit=False,
                    )
                    evidence_ids.append(evidence_id)
                await AuditService(SQLAlchemyAuditRepository(session)).record_event(
                    event_type="execution.partial_output_preserved",
                    actor=self._worker_id,
                    source="execution_worker",
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="assessment_execution",
                    resource_id=execution.id,
                    metadata={"reason": reason, "partial": True, "evidence_ids": evidence_ids},
                    commit=False,
                )
                await session.commit()
        except Exception:
            logger.exception("Partial output could not be stored")

    async def _run_fence(self, execution_id: str) -> FenceResult:
        """One `BEGIN IMMEDIATE` transaction: repeat live checks, record, then RUNNING."""

        async def live_authority(session: AsyncSession, engagement_id: str) -> float | None:
            authority = await self._authority.for_engagement(
                session, engagement_id, wall=self._now_fn().astimezone(UTC)
            )
            return authority.deadline

        async with self._db_manager.session_factory() as session:
            try:
                if session.get_bind().dialect.name == "sqlite":
                    await session.execute(text("BEGIN IMMEDIATE"))
                return await LaunchFenceService(
                    session,
                    adapter_registry=self._adapter_registry,
                    now_boot_fn=self._authority.now,
                    now_fn=self._now_fn,
                    authority_live_fn=live_authority,
                ).fence_and_start(
                    execution_id=execution_id, actor=self._worker_id, source="execution_worker"
                )
            except Exception:
                await session.rollback()
                raise

    async def _handle_runtime_cancellation(self, execution_id: str) -> AssessmentExecutionRecord:
        async with self._db_manager.session_factory() as session:
            exec_svc = ExecutionService(
                assessment_repository=SQLAlchemyAssessmentRepository(session),
                execution_repository=SQLAlchemyExecutionRepository(session),
                checkpoint_service=self._build_checkpoint_service(session),
                audit_service=AuditService(SQLAlchemyAuditRepository(session)),
                cleanup_verifier=self._cleanup_verifier,
                now_fn=self._now_fn,
            )
            cur = await SQLAlchemyExecutionRepository(session).get_by_id(execution_id)
            if cur is None:
                raise ValidationAppError(f"Execution '{execution_id}' not found.")
            if cur.status in (ExecutionStatus.PREPARING, ExecutionStatus.RUNNING):
                await exec_svc.request_cancellation(
                    execution_id=execution_id,
                    reason="Runtime cancellation signal received",
                    actor=self._worker_id,
                    source="execution_worker",
                )
            return await exec_svc.complete_cancellation(
                execution_id=execution_id,
                actor=self._worker_id,
                source="execution_worker",
            )

    async def _finalize_if_cancelling_or_fetch(
        self, execution_id: str
    ) -> AssessmentExecutionRecord:
        async with self._db_manager.session_factory() as session:
            rec = await SQLAlchemyExecutionRepository(session).get_by_id(execution_id)
            if rec is None:
                raise ValidationAppError(f"Execution '{execution_id}' not found.")
            if rec.status is ExecutionStatus.CANCELLING:
                exec_svc = ExecutionService(
                    assessment_repository=SQLAlchemyAssessmentRepository(session),
                    execution_repository=SQLAlchemyExecutionRepository(session),
                    checkpoint_service=self._build_checkpoint_service(session),
                    audit_service=AuditService(SQLAlchemyAuditRepository(session)),
                    cleanup_verifier=self._cleanup_verifier,
                    now_fn=self._now_fn,
                )
                return await exec_svc.complete_cancellation(
                    execution_id=execution_id,
                    actor=self._worker_id,
                    source="execution_worker",
                )
            return rec

    async def _persist_results_and_complete(
        self,
        *,
        execution: AssessmentExecutionRecord,
        parsed: ParsedScannerOutput,
        stdout: bytes,
        stderr: bytes,
        cleanup_status: CleanupStatus = CleanupStatus.VERIFIED,
    ) -> AssessmentExecutionRecord:
        stdout_evidence_id = str(uuid4())
        stderr_evidence_id = str(uuid4()) if stderr else None
        try:
            stored_stdout = self._evidence_store.write_bytes(
                execution_id=execution.id,
                evidence_id=stdout_evidence_id,
                extension="json",
                data=stdout,
            )
            stored_stderr = (
                self._evidence_store.write_bytes(
                    execution_id=execution.id,
                    evidence_id=stderr_evidence_id,
                    extension="log",
                    data=stderr,
                )
                if stderr_evidence_id is not None
                else None
            )
        except Exception as exc:
            return await self._fail_execution(
                execution_id=execution.id,
                expected_status=ExecutionStatus.RUNNING,
                reason=f"Evidence file persistence failed: {exc}",
                cleanup_status=cleanup_status,
                exit_code=0,
                event_type="execution.failed",
            )

        async with self._db_manager.session_factory() as session:
            try:
                if session.get_bind().dialect.name == "sqlite":
                    await session.execute(text("BEGIN IMMEDIATE"))
                now = self._now_fn().astimezone(UTC)
                ev_repo = SQLAlchemyEvidenceRepository(session)
                finding_repo = SQLAlchemyFindingRepository(session)
                exec_repo = SQLAlchemyExecutionRepository(session)
                audit_svc = AuditService(SQLAlchemyAuditRepository(session))

                await ev_repo.create(
                    evidence_id=stdout_evidence_id,
                    execution_id=execution.id,
                    assessment_id=execution.assessment_id,
                    engagement_id=execution.engagement_id,
                    artifact_kind="structured_output",
                    content_type="application/json",
                    size_bytes=stored_stdout.size_bytes,
                    sha256_digest=stored_stdout.sha256_digest,
                    storage_relpath=stored_stdout.storage_relpath,
                    created_at=now,
                    commit=False,
                )
                if stored_stderr is not None and stderr_evidence_id is not None:
                    await ev_repo.create(
                        evidence_id=stderr_evidence_id,
                        execution_id=execution.id,
                        assessment_id=execution.assessment_id,
                        engagement_id=execution.engagement_id,
                        artifact_kind="stderr_raw",
                        content_type="text/plain",
                        size_bytes=stored_stderr.size_bytes,
                        sha256_digest=stored_stderr.sha256_digest,
                        storage_relpath=stored_stderr.storage_relpath,
                        created_at=now,
                        commit=False,
                    )

                for f in parsed.findings:
                    await finding_repo.create(
                        finding_id=str(uuid4()),
                        stable_key=f.stable_key,
                        execution_id=execution.id,
                        assessment_id=execution.assessment_id,
                        engagement_id=execution.engagement_id,
                        target_id=execution.target_id,
                        scanner_id=parsed.scanner_id,
                        scanner_version=parsed.scanner_version,
                        title=f.title,
                        description=f.description,
                        severity=f.severity,
                        affected_asset=f.affected_asset,
                        is_simulated=f.is_simulated,
                        evidence_id=stdout_evidence_id,
                        metadata=f.metadata,
                        created_at=now,
                        commit=False,
                    )

                completed = await exec_repo.transition_status(
                    execution.id,
                    expected_status=ExecutionStatus.RUNNING,
                    target_status=ExecutionStatus.COMPLETED,
                    updated_at=now,
                    finished_at=now,
                    exit_code=0,
                    cleanup_status=cleanup_status,
                    commit=False,
                )
                if completed is None:
                    # Concurrent cancellation raced with completion -> roll back completion
                    await session.rollback()
                    return await self._finalize_if_cancelling_or_fetch(execution.id)

                await audit_svc.record_event(
                    event_type="execution.completed",
                    actor=self._worker_id,
                    source="execution_worker",
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="assessment_execution",
                    resource_id=completed.id,
                    metadata={
                        "assessment_id": completed.assessment_id,
                        "engagement_id": completed.engagement_id,
                        "scanner_id": parsed.scanner_id,
                        "scanner_version": parsed.scanner_version,
                        "findings_count": len(parsed.findings),
                        "is_simulated": parsed.is_simulated,
                        "evidence_id": stdout_evidence_id,
                        "evidence_sha256": stored_stdout.sha256_digest,
                        "cleanup_status": cleanup_status.value,
                        "allows_execution": False,
                    },
                    commit=False,
                )
                await session.commit()
                return completed
            except Exception as exc:
                await session.rollback()
                return await self._fail_execution(
                    execution_id=execution.id,
                    expected_status=ExecutionStatus.RUNNING,
                    reason=f"Failed to persist execution evidence/findings: {exc}",
                    cleanup_status=cleanup_status,
                    exit_code=0,
                    event_type="execution.failed",
                )

    async def _timeout_execution(
        self,
        *,
        execution_id: str,
        cleanup_status: CleanupStatus,
    ) -> AssessmentExecutionRecord:
        async with self._db_manager.session_factory() as session:
            try:
                if session.get_bind().dialect.name == "sqlite":
                    await session.execute(text("BEGIN IMMEDIATE"))
                exec_repo = SQLAlchemyExecutionRepository(session)
                audit_svc = AuditService(SQLAlchemyAuditRepository(session))
                now = self._now_fn().astimezone(UTC)
                updated = await exec_repo.transition_status(
                    execution_id,
                    expected_status=ExecutionStatus.RUNNING,
                    target_status=ExecutionStatus.TIMED_OUT,
                    updated_at=now,
                    finished_at=now,
                    cleanup_status=cleanup_status,
                    commit=False,
                )
                if updated is None:
                    await session.rollback()
                    return await self._finalize_if_cancelling_or_fetch(execution_id)

                await audit_svc.record_event(
                    event_type="execution.timed_out",
                    actor=self._worker_id,
                    source="execution_worker",
                    outcome=AuditOutcome.FAILURE,
                    resource_type="assessment_execution",
                    resource_id=updated.id,
                    metadata={
                        "assessment_id": updated.assessment_id,
                        "engagement_id": updated.engagement_id,
                        "cleanup_status": cleanup_status.value,
                        "allows_execution": False,
                    },
                    commit=False,
                )
                await session.commit()
                return updated
            except Exception:
                await session.rollback()
                raise

    async def _fail_execution(
        self,
        *,
        execution_id: str,
        expected_status: ExecutionStatus,
        reason: str,
        cleanup_status: CleanupStatus,
        event_type: str,
        exit_code: int | None = None,
        reason_codes: list[str] | None = None,
    ) -> AssessmentExecutionRecord:
        async with self._db_manager.session_factory() as session:
            try:
                if session.get_bind().dialect.name == "sqlite":
                    await session.execute(text("BEGIN IMMEDIATE"))
                exec_repo = SQLAlchemyExecutionRepository(session)
                audit_svc = AuditService(SQLAlchemyAuditRepository(session))
                now = self._now_fn().astimezone(UTC)
                updated = await exec_repo.transition_status(
                    execution_id,
                    expected_status=expected_status,
                    target_status=ExecutionStatus.FAILED,
                    updated_at=now,
                    finished_at=now,
                    exit_code=exit_code,
                    cleanup_status=cleanup_status,
                    commit=False,
                )
                if updated is None:
                    await session.rollback()
                    return await self._finalize_if_cancelling_or_fetch(execution_id)

                if cleanup_status is CleanupStatus.NOT_STARTED and updated.runtime_kind:
                    await record_cleanup_state(
                        session,
                        execution_id=updated.id,
                        runtime_kind=RuntimeKind(updated.runtime_kind),
                        state=CleanupOutcome.VERIFIED,
                        now=now,
                        attempted=False,
                    )

                await audit_svc.record_event(
                    event_type=event_type,
                    actor=self._worker_id,
                    source="execution_worker",
                    outcome=AuditOutcome.DENIED
                    if event_type == "execution.prelaunch_denied"
                    else AuditOutcome.FAILURE,
                    resource_type="assessment_execution",
                    resource_id=updated.id,
                    metadata={
                        "assessment_id": updated.assessment_id,
                        "engagement_id": updated.engagement_id,
                        "previous_status": expected_status.value,
                        "new_status": updated.status.value,
                        "cleanup_status": cleanup_status.value,
                        "reason": reason,
                        "reason_codes": reason_codes or [],
                        "allows_execution": False,
                    },
                    commit=False,
                )
                await session.commit()
                return updated
            except Exception:
                await session.rollback()
                raise
