"""The final launch fence (ADR-020 section 6.3, simulation only).

One `BEGIN IMMEDIATE` transaction that repeats live authorization in full, derives the final
launch specification, appends the `fence` decision and performs `PREPARING -> RUNNING` with
`launch_decision_id` set in the same UPDATE. A denial appends a `denied` fence decision and
fails the execution in that same transaction, so no row is left `PREPARING` without a recorded
reason. Authority comes from the execution row pointing at the decision, never from the
decision merely existing.

The fence can only narrow what the prelaunch decision granted. It never mints a permit while
the transaction is open: the caller mints one only after the commit succeeded.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError
from app.db.models.execution import AssessmentExecutionModel
from app.db.models.launch_decision import (
    ExecutionLaunchArtifactModel,
    ExecutionLaunchDecisionModel,
)
from app.domain.audit import AuditOutcome
from app.domain.controls_manifest import controls_manifest_hash
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.executions import AssessmentExecutionRecord, CleanupStatus, ExecutionStatus
from app.domain.launch_decision import (
    ArtifactKind,
    FenceEvaluation,
    FenceFacts,
    LaunchEvaluation,
    LaunchOutcome,
    LaunchStage,
    PrelaunchRecord,
    ProvisionRequest,
    evaluate_fence,
)
from app.domain.runtime import CleanupOutcome, RuntimeKind
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.services.audit_service import AuditService
from app.services.cleanup_ledger import record_cleanup_state
from app.services.execution_eligibility import load_engagement_permitted_classes
from app.services.launch_permission import (
    R_FACTS_UNAVAILABLE,
    R_RECORD_FAILED,
    boot_seconds_to_ns,
    deployment_fingerprint,
    read_boot_id,
    run_binding_ok,
)
from app.services.work_guard import stop_latched

logger = logging.getLogger(__name__)

AuthorityLiveFn = Callable[[AsyncSession, str], Awaitable[float | None]]


@dataclass(frozen=True, slots=True)
class FenceResult:
    """Outcome of the fence. `running` is set only when the commit made the row RUNNING."""

    evaluation: FenceEvaluation
    decision_id: str | None
    running: AssessmentExecutionRecord | None = None
    failed: AssessmentExecutionRecord | None = None
    not_preparing: bool = False
    record_failed: bool = False

    @property
    def permitted(self) -> bool:
        return self.running is not None


def _denied(reason: str) -> FenceEvaluation:
    return FenceEvaluation(LaunchEvaluation(LaunchStage.FENCE, LaunchOutcome.DENIED, (reason,)))


class LaunchFenceService:
    def __init__(
        self,
        session: AsyncSession,
        *,
        adapter_registry: ExecutionAdapterRegistry | None = None,
        now_boot_fn: Callable[[], float],
        now_fn: Callable[[], datetime] | None = None,
        boot_id_fn: Callable[[], str] = read_boot_id,
        authority_live_fn: AuthorityLiveFn,
    ) -> None:
        self._session = session
        self._registry = adapter_registry or ExecutionAdapterRegistry.default()
        self._now_boot = now_boot_fn
        self._now = now_fn or (lambda: datetime.now(UTC))
        self._boot_id = boot_id_fn
        self._authority_live = authority_live_fn
        self._audit = AuditService(SQLAlchemyAuditRepository(session))
        self._repo = SQLAlchemyExecutionRepository(session)

    async def fence_and_start(
        self, *, execution_id: str, actor: str, source: str = "launch_fence"
    ) -> FenceResult:
        """Run the fence. Never raises for a denial; commits or rolls back exactly once."""
        execution = await self._session.get(AssessmentExecutionModel, execution_id)
        if execution is None:
            raise NotFoundError(f"Execution '{execution_id}' not found.")
        try:
            facts, prior_model = await self._gather(execution)
        except (OSError, ValueError, NotFoundError, SQLAlchemyError):
            logger.warning("Fence facts unavailable for %s", execution_id, exc_info=True)
            await self._session.rollback()
            return FenceResult(_denied(R_FACTS_UNAVAILABLE), None, record_failed=True)
        evaluation = evaluate_fence(facts)
        if execution.status != ExecutionStatus.PREPARING.value:
            await self._session.rollback()
            return FenceResult(evaluation, None, not_preparing=True)
        if prior_model is None:
            # No authorizing prelaunch row: nothing can be recorded against it (a fence row
            # requires one). Fail the execution with an audit event only.
            return await self._fail_without_decision(execution, evaluation, actor, source)
        try:
            if evaluation.evaluation.allowed:
                return await self._permit(execution, prior_model, facts, evaluation, actor, source)
            return await self._deny(execution, prior_model, evaluation, actor, source)
        except (SQLAlchemyError, ConflictError):
            # ConflictError: the repository wraps a database trigger refusal in it.
            await self._session.rollback()
            logger.exception("Fence decision could not be recorded for %s", execution_id)
            return FenceResult(_denied(R_RECORD_FAILED), None, record_failed=True)

    # --- facts -------------------------------------------------------------------------

    async def gather_for(self, execution_id: str) -> FenceFacts:
        """The live fence facts for one execution, read now (the real pipeline's base facts)."""
        execution = await self._session.get(AssessmentExecutionModel, execution_id)
        if execution is None:
            raise NotFoundError("execution not found")
        facts, _prior = await self._gather(execution)
        return facts

    async def _gather(
        self, execution: AssessmentExecutionModel
    ) -> tuple[FenceFacts, ExecutionLaunchDecisionModel | None]:
        prior_model = (
            await self._session.execute(
                select(ExecutionLaunchDecisionModel).where(
                    ExecutionLaunchDecisionModel.execution_id == execution.id,
                    ExecutionLaunchDecisionModel.stage == LaunchStage.PRELAUNCH.value,
                    ExecutionLaunchDecisionModel.outcome
                    == LaunchOutcome.PROVISION_AUTHORIZED.value,
                )
            )
        ).scalar_one_or_none()
        artifacts = {
            a.kind: a
            for a in (
                await self._session.execute(
                    select(ExecutionLaunchArtifactModel).where(
                        ExecutionLaunchArtifactModel.execution_id == execution.id
                    )
                )
            ).scalars()
        }
        request_artifact = artifacts.get(ArtifactKind.PROVISION_REQUEST.value)
        stored_request = (
            ProvisionRequest.from_canonical(request_artifact.canonical_json)
            if request_artifact is not None
            else None
        )
        registry_class = self._registry.classify(
            tool_id=execution.tool_id, tool_version=execution.tool_version
        ).execution_class
        permitted = await load_engagement_permitted_classes(self._session, execution.engagement_id)
        authority_s = await self._authority_live(self._session, execution.engagement_id)
        facts = FenceFacts(
            prelaunch=_prior_record(prior_model) if prior_model is not None else None,
            stored_request_sha256=request_artifact.sha256 if request_artifact else None,
            stored_request=stored_request,
            execution_status=execution.status,
            persisted_class=ExecutionClass(execution.execution_class),
            registry_class=registry_class,
            execution_network_mode=RecordedNetworkMode(execution.network_mode),
            execution_adapter_id=execution.tool_id,
            execution_adapter_version=execution.tool_version,
            execution_runtime_kind=execution.runtime_kind,
            execution_daemon_id=execution.daemon_id,
            execution_run_id=execution.run_id,
            engagement_permitted_classes=permitted,
            authority_live_boot_ns=(
                boot_seconds_to_ns(authority_s) if authority_s is not None else None
            ),
            stop_latched=await stop_latched(self._session),
            cancellation_requested=execution.cancellation_requested_at is not None,
            run_binding_ok=await run_binding_ok(self._session, execution),
            snapshot_valid=await self._snapshot_valid(execution, prior_model),
            current_deployment_fingerprint=deployment_fingerprint(),
            current_controls_manifest_hash=controls_manifest_hash(),
            current_boot_id=self._boot_id(),
            receipt_present=ArtifactKind.PROVISION_RECEIPT.value in artifacts,
            now_boot_ns=boot_seconds_to_ns(self._now_boot()),
        )
        return facts, prior_model

    async def _snapshot_valid(
        self, execution: AssessmentExecutionModel, prior: ExecutionLaunchDecisionModel | None
    ) -> bool:
        if prior is None or not prior.policy_snapshot_id:
            return False
        params = {
            "s": prior.policy_snapshot_id,
            "e": execution.engagement_id,
            "t": execution.target_id,
        }
        belongs = (
            await self._session.execute(
                text(
                    "SELECT 1 FROM policy_snapshots WHERE id = :s AND engagement_id = :e "
                    "AND target_id = :t AND checkpoint = 'pre_execution' "
                    "AND decision_outcome != 'deny'"
                ),
                params,
            )
        ).first()
        if belongs is None:
            return False
        expired = (
            await self._session.execute(
                text(
                    "SELECT 1 FROM audit_events WHERE event_type = "
                    "'policy.checkpoint_pin_expired_post_commit' AND (resource_id = :s "
                    "OR json_extract(metadata_json, '$.snapshot_id') = :s)"
                ),
                {"s": prior.policy_snapshot_id},
            )
        ).first()
        return expired is None

    # --- outcomes ----------------------------------------------------------------------

    def _decision_row(
        self,
        execution: AssessmentExecutionModel,
        prior: ExecutionLaunchDecisionModel,
        evaluation: FenceEvaluation,
        *,
        decision_id: str,
        final_spec_hash: str | None,
        now: datetime,
    ) -> ExecutionLaunchDecisionModel:
        classes = evaluation.permitted_classes or ()
        return ExecutionLaunchDecisionModel(
            id=decision_id,
            execution_id=execution.id,
            assessment_id=execution.assessment_id,
            engagement_id=execution.engagement_id,
            target_id=execution.target_id,
            run_id=prior.run_id,
            stage=LaunchStage.FENCE.value,
            outcome=evaluation.evaluation.outcome.value,
            reason_codes_json=list(evaluation.evaluation.reason_codes),
            execution_class=prior.execution_class,
            adapter_id=prior.adapter_id,
            adapter_version=prior.adapter_version,
            network_mode=prior.network_mode,
            runtime_kind=prior.runtime_kind,
            daemon_id=prior.daemon_id,
            deployment_fingerprint=prior.deployment_fingerprint,
            controls_manifest_hash=prior.controls_manifest_hash,
            boot_id=prior.boot_id,
            engagement_permitted_classes_json=[c.value for c in classes],
            policy_snapshot_id=prior.policy_snapshot_id,
            pinned_target_set_hash=prior.pinned_target_set_hash,
            pins_valid_until_boot_ns=prior.pins_valid_until_boot_ns,
            lifetime_deadline_boot_ns=prior.lifetime_deadline_boot_ns,
            authority_valid_until_boot_ns=(
                evaluation.authority_valid_until_boot_ns
                if evaluation.authority_valid_until_boot_ns is not None
                else prior.authority_valid_until_boot_ns
            ),
            hostname_scope_basis=prior.hostname_scope_basis,
            provision_request_hash=prior.provision_request_hash,
            envelope_hash=prior.envelope_hash,
            resource_requirements_hash=prior.resource_requirements_hash,
            provision_decision_id=prior.id,
            provision_receipt_hash=None,
            final_spec_hash=final_spec_hash,
            reaper_intent_ack_id=None,
            decided_at=now,
        )

    @staticmethod
    def _metadata(
        execution: AssessmentExecutionModel,
        decision_id: str | None,
        evaluation: FenceEvaluation,
    ) -> dict[str, object]:
        spec = evaluation.final_spec
        return {
            "assessment_id": execution.assessment_id,
            "engagement_id": execution.engagement_id,
            "target_id": execution.target_id,
            "run_id": execution.run_id,
            "stage": LaunchStage.FENCE.value,
            "decision_id": decision_id,
            "execution_class": execution.execution_class,
            "network_mode": execution.network_mode,
            "reason_codes": list(evaluation.evaluation.reason_codes),
            "final_spec_hash": spec.final_spec_hash if spec else None,
            "effective_deadline_boot_ns": evaluation.effective_deadline_boot_ns,
            "container_timeout_seconds": evaluation.container_timeout_seconds,
            "allows_execution": False,
        }

    async def _permit(
        self,
        execution: AssessmentExecutionModel,
        prior: ExecutionLaunchDecisionModel,
        facts: FenceFacts,
        evaluation: FenceEvaluation,
        actor: str,
        source: str,
    ) -> FenceResult:
        spec = evaluation.final_spec
        assert spec is not None  # noqa: S101 - a permit always carries its derived spec
        now = self._now().astimezone(UTC)
        decision_id = str(uuid4())
        execution_id = execution.id
        metadata = self._metadata(execution, decision_id, evaluation)
        self._session.add(
            ExecutionLaunchArtifactModel(
                id=str(uuid4()),
                execution_id=execution_id,
                assessment_id=execution.assessment_id,
                engagement_id=execution.engagement_id,
                target_id=execution.target_id,
                kind=ArtifactKind.FINAL_SPEC.value,
                canonical_json=spec.canonical(),
                sha256=spec.final_spec_hash,
                boot_id=spec.boot_id,
                created_at=now,
            )
        )
        await self._session.flush()
        self._session.add(
            self._decision_row(
                execution,
                prior,
                evaluation,
                decision_id=decision_id,
                final_spec_hash=spec.final_spec_hash,
                now=now,
            )
        )
        await self._session.flush()
        running = await self._repo.transition_status(
            execution_id,
            expected_status=ExecutionStatus.PREPARING,
            target_status=ExecutionStatus.RUNNING,
            updated_at=now,
            started_at=now,
            container_id=spec.container_name,
            cleanup_status=CleanupStatus.PENDING,
            launch_decision_id=decision_id,
            commit=False,
        )
        if running is None:
            # Lost the race to a cancellation: the conditional UPDATE did not apply.
            await self._session.rollback()
            return FenceResult(evaluation, None, not_preparing=True)
        bound = (
            await self._session.execute(
                text("SELECT status, launch_decision_id FROM assessment_executions WHERE id = :i"),
                {"i": execution_id},
            )
        ).one()
        if tuple(bound) != (ExecutionStatus.RUNNING.value, decision_id):
            await self._session.rollback()
            return FenceResult(_denied(R_RECORD_FAILED), None, record_failed=True)
        await self._audit.record_event(
            event_type="execution.launch_permitted",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="assessment_execution",
            resource_id=execution_id,
            metadata=metadata,
            commit=False,
        )
        await self._audit.record_event(
            event_type="execution.started",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="assessment_execution",
            resource_id=execution_id,
            metadata={**metadata, "container_id": spec.container_name, "worker_id": actor},
            commit=False,
        )
        await self._session.commit()
        return FenceResult(evaluation, decision_id, running=running)

    async def _deny(
        self,
        execution: AssessmentExecutionModel,
        prior: ExecutionLaunchDecisionModel,
        evaluation: FenceEvaluation,
        actor: str,
        source: str,
    ) -> FenceResult:
        now = self._now().astimezone(UTC)
        decision_id = str(uuid4())
        self._session.add(
            self._decision_row(
                execution, prior, evaluation, decision_id=decision_id, final_spec_hash=None, now=now
            )
        )
        await self._session.flush()
        metadata = self._metadata(execution, decision_id, evaluation)
        return await self._fail(execution, evaluation, metadata, decision_id, actor, source, now)

    async def _fail_without_decision(
        self,
        execution: AssessmentExecutionModel,
        evaluation: FenceEvaluation,
        actor: str,
        source: str,
    ) -> FenceResult:
        now = self._now().astimezone(UTC)
        metadata = self._metadata(execution, None, evaluation)
        metadata["decision_recorded"] = False
        try:
            return await self._fail(execution, evaluation, metadata, None, actor, source, now)
        except (SQLAlchemyError, ConflictError):
            await self._session.rollback()
            logger.exception("Fence denial could not be recorded for %s", execution.id)
            return FenceResult(_denied(R_RECORD_FAILED), None, record_failed=True)

    async def _fail(
        self,
        execution: AssessmentExecutionModel,
        evaluation: FenceEvaluation,
        metadata: dict[str, object],
        decision_id: str | None,
        actor: str,
        source: str,
        now: datetime,
    ) -> FenceResult:
        execution_id = execution.id
        runtime_kind = execution.runtime_kind
        failed = await self._repo.transition_status(
            execution_id,
            expected_status=ExecutionStatus.PREPARING,
            target_status=ExecutionStatus.FAILED,
            updated_at=now,
            finished_at=now,
            cleanup_status=CleanupStatus.NOT_STARTED,
            commit=False,
        )
        if failed is None:
            await self._session.rollback()
            return FenceResult(evaluation, None, not_preparing=True)
        if runtime_kind:
            await record_cleanup_state(
                self._session,
                execution_id=execution_id,
                runtime_kind=RuntimeKind(runtime_kind),
                state=CleanupOutcome.VERIFIED,
                now=now,
                attempted=False,
            )
        reasons = ", ".join(evaluation.evaluation.reason_codes)
        for event_type, outcome in (
            ("execution.launch_denied", AuditOutcome.DENIED),
            ("execution.failed", AuditOutcome.FAILURE),
        ):
            await self._audit.record_event(
                event_type=event_type,
                actor=actor,
                source=source,
                outcome=outcome,
                resource_type="assessment_execution",
                resource_id=execution_id,
                metadata={
                    **metadata,
                    "previous_status": ExecutionStatus.PREPARING.value,
                    "new_status": ExecutionStatus.FAILED.value,
                    "cleanup_status": CleanupStatus.NOT_STARTED.value,
                    "reason": f"Launch denied at the fence: {reasons}",
                },
                commit=False,
            )
        await self._session.commit()
        return FenceResult(evaluation, decision_id, failed=failed)


def _prior_record(row: ExecutionLaunchDecisionModel) -> PrelaunchRecord:
    return PrelaunchRecord(
        decision_id=row.id,
        stage=row.stage,
        outcome=row.outcome,
        execution_class=ExecutionClass(row.execution_class),
        adapter_id=row.adapter_id,
        adapter_version=row.adapter_version,
        network_mode=RecordedNetworkMode(row.network_mode),
        runtime_kind=row.runtime_kind,
        daemon_id=row.daemon_id,
        deployment_fingerprint=row.deployment_fingerprint,
        controls_manifest_hash=row.controls_manifest_hash,
        boot_id=row.boot_id,
        permitted_classes=tuple(ExecutionClass(v) for v in row.engagement_permitted_classes_json),
        policy_snapshot_id=row.policy_snapshot_id,
        pinned_target_set_hash=row.pinned_target_set_hash,
        pins_valid_until_boot_ns=row.pins_valid_until_boot_ns,
        lifetime_deadline_boot_ns=row.lifetime_deadline_boot_ns,
        authority_valid_until_boot_ns=row.authority_valid_until_boot_ns,
        hostname_scope_basis=row.hostname_scope_basis,
        request_hash=row.provision_request_hash or "",
        envelope_hash=row.envelope_hash,
        resource_requirements_hash=row.resource_requirements_hash,
        run_id=row.run_id,
    )
