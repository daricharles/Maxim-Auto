"""The durable, append-only fence recorder and the lab-flag reader (ADR-020 §8.2, §20).

``SqlFenceRecorder`` persists a *permitted* real fence decision in one transaction: the
``final_spec`` artifact first (the decision trigger requires it), then the ``fence`` decision row,
then an audit event. The database triggers of migrations 0022 and 0023 are the integrity layer:
append-only rows, no widening of the prelaunch decision, a spec bound by hash, and a receipt hash
plus reaper intent ack id for any non-simulation class. A trigger abort or any other database
error becomes ``FenceNotRecorded``; nothing is retried or repaired here.

``UNIQUE(execution_id, stage)`` makes the fence decision a one-shot: a denied fence row consumes
the slot, so a denied execution cannot be retried into a permit. That is deliberate (fail closed).

This recorder does not evaluate policy. It re-checks only that what it is asked to store agrees
with the stored prelaunch decision and with the owner-set engagement lab flag, so a spec that
disagrees with the database is refused instead of recorded.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.engagement import EngagementModel
from app.db.models.execution import AssessmentExecutionModel
from app.db.models.launch_decision import (
    ExecutionLaunchArtifactModel,
    ExecutionLaunchDecisionModel,
)
from app.domain.audit import AuditOutcome
from app.domain.launch_decision import ArtifactKind, LaunchOutcome, LaunchStage
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.services.audit_service import AuditService
from app.services.real_launch.final_spec import RealFinalLaunchSpec
from app.services.real_launch.launch_record import FenceDecisionRef, FenceNotRecorded

log = logging.getLogger(__name__)

REAL = "real"


class SqlLabFlagReader:
    """Reads the owner-set engagement lab flag. ``None`` when it cannot be read: that denies."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = session_factory

    async def read(self, engagement_id: str) -> bool | None:
        try:
            async with self._factory() as session:
                row = (
                    await session.execute(
                        select(EngagementModel.lab_host_attested).where(
                            EngagementModel.id == engagement_id
                        )
                    )
                ).one_or_none()
        except SQLAlchemyError:
            log.exception("lab_flag_read_failed")
            return None
        return None if row is None else bool(row[0])


class SqlFenceRecorder:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        actor: str = "real_launch_pipeline",
    ) -> None:
        self._factory, self._now, self._actor = session_factory, now, actor

    async def record_permitted(
        self,
        spec: RealFinalLaunchSpec,
        *,
        provision_request_hash: str,
        provision_receipt_hash: str,
        reaper_intent_ack_id: str,
    ) -> FenceDecisionRef:
        if not reaper_intent_ack_id or not provision_receipt_hash:
            raise FenceNotRecorded("receipt_or_ack_missing")
        if provision_receipt_hash != spec.provision_receipt_hash:
            raise FenceNotRecorded("receipt_hash_mismatch")
        async with self._factory() as session:
            try:
                ref = await self._record(
                    session,
                    spec,
                    provision_request_hash,
                    provision_receipt_hash,
                    reaper_intent_ack_id,
                )
                await session.commit()
            except FenceNotRecorded:
                await session.rollback()
                raise
            except SQLAlchemyError as exc:  # includes trigger aborts (append-only, not-wider, ...)
                await session.rollback()
                log.warning("fence_record_refused", extra={"error": type(exc).__name__})
                raise FenceNotRecorded("database_refused") from exc
        return ref

    async def _record(
        self,
        session: AsyncSession,
        spec: RealFinalLaunchSpec,
        provision_request_hash: str,
        provision_receipt_hash: str,
        ack_id: str,
    ) -> FenceDecisionRef:
        execution = await session.get(AssessmentExecutionModel, spec.execution_id)
        if execution is None or execution.execution_class != REAL:
            raise FenceNotRecorded("execution_not_real")
        prior = (
            await session.execute(
                select(ExecutionLaunchDecisionModel).where(
                    ExecutionLaunchDecisionModel.execution_id == spec.execution_id,
                    ExecutionLaunchDecisionModel.stage == LaunchStage.PRELAUNCH.value,
                    ExecutionLaunchDecisionModel.outcome
                    == LaunchOutcome.PROVISION_AUTHORIZED.value,
                )
            )
        ).scalar_one_or_none()
        if prior is None:
            raise FenceNotRecorded("prelaunch_decision_missing")
        if not (
            prior.execution_class == REAL
            and prior.provision_request_hash == spec.request_hash
            and prior.envelope_hash == spec.envelope_hash
            and prior.adapter_id == spec.adapter_id
            and prior.adapter_version == spec.adapter_version
            and prior.network_mode == spec.network_mode.value
            and prior.runtime_kind == spec.runtime_kind
            and prior.daemon_id == spec.daemon_id
            and prior.boot_id == spec.boot_id
        ):
            raise FenceNotRecorded("prelaunch_decision_disagrees")
        flag = (
            await session.execute(
                select(EngagementModel.lab_host_attested).where(
                    EngagementModel.id == prior.engagement_id
                )
            )
        ).scalar_one_or_none()
        if flag is not True or spec.host.lab_flag is not True:
            raise FenceNotRecorded("lab_flag_not_set")

        now = self._now().astimezone(UTC)
        decision_id = str(uuid4())
        session.add(
            ExecutionLaunchArtifactModel(
                id=str(uuid4()),
                execution_id=spec.execution_id,
                assessment_id=prior.assessment_id,
                engagement_id=prior.engagement_id,
                target_id=prior.target_id,
                kind=ArtifactKind.FINAL_SPEC.value,
                canonical_json=spec.canonical(),
                sha256=spec.final_spec_hash,
                boot_id=spec.boot_id,
                created_at=now,
            )
        )
        await session.flush()  # the decision trigger requires the artifact to exist
        session.add(
            ExecutionLaunchDecisionModel(
                id=decision_id,
                execution_id=spec.execution_id,
                assessment_id=prior.assessment_id,
                engagement_id=prior.engagement_id,
                target_id=prior.target_id,
                run_id=prior.run_id,
                stage=LaunchStage.FENCE.value,
                outcome=LaunchOutcome.LAUNCH_PERMITTED.value,
                reason_codes_json=[],
                execution_class=prior.execution_class,
                adapter_id=prior.adapter_id,
                adapter_version=prior.adapter_version,
                network_mode=prior.network_mode,
                runtime_kind=prior.runtime_kind,
                daemon_id=prior.daemon_id,
                deployment_fingerprint=prior.deployment_fingerprint,
                controls_manifest_hash=prior.controls_manifest_hash,
                boot_id=prior.boot_id,
                engagement_permitted_classes_json=list(prior.engagement_permitted_classes_json),
                policy_snapshot_id=prior.policy_snapshot_id,
                pinned_target_set_hash=prior.pinned_target_set_hash,
                pins_valid_until_boot_ns=prior.pins_valid_until_boot_ns,
                lifetime_deadline_boot_ns=prior.lifetime_deadline_boot_ns,
                authority_valid_until_boot_ns=prior.authority_valid_until_boot_ns,
                hostname_scope_basis=prior.hostname_scope_basis,
                provision_request_hash=prior.provision_request_hash,
                envelope_hash=prior.envelope_hash,
                resource_requirements_hash=prior.resource_requirements_hash,
                provision_decision_id=prior.id,
                provision_receipt_hash=provision_receipt_hash,
                final_spec_hash=spec.final_spec_hash,
                reaper_intent_ack_id=ack_id,
                decided_at=now,
            )
        )
        await session.flush()
        await AuditService(SQLAlchemyAuditRepository(session)).record_event(
            event_type="execution.fence_recorded",
            actor=self._actor,
            source="real_launch",
            outcome=AuditOutcome.SUCCESS,
            resource_type="assessment_execution",
            resource_id=spec.execution_id,
            metadata={
                "decision_id": decision_id,
                "final_spec_hash": spec.final_spec_hash,
                "host_boundary": "operator_attested_lab (unverified)",
                "host_class_digest": spec.host.record_digest,
                "allows_execution": False,
            },
            commit=False,
        )
        return FenceDecisionRef(
            decision_id=decision_id,
            execution_id=spec.execution_id,
            provision_request_hash=provision_request_hash,
            provision_receipt_hash=provision_receipt_hash,
            final_spec_hash=spec.final_spec_hash,
        )
