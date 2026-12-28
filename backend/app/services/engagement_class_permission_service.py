"""The engagement owner's explicit opt-in for execution classes (ADR-020 section 28).

`permitted_execution_classes` is the *only* place an engagement says it allows `real`. This
service reads and changes it for one engagement, deterministically:

* only the closed set (`simulation`, `real`) in a list that always contains `simulation`;
  `unclassified`, unknown values, non-strings and duplicates are refused;
* adding `real` needs an explicit confirmation flag from the caller (the UI states that `real`
  runs act on the network within the authorized scope); withdrawing never does;
* refused while the engagement has a run in flight (preparing, running or cancelling), so the
  permission cannot change under a live launch;
* every change is audited with the before and after lists and nothing else.

The prelaunch and the fence read the stored list again every time, so a withdrawal takes effect
before the next decision. Nothing here grants launch authority and nothing an LLM or a tool
produces can reach it: it is an owner-facing API route only.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.db.models.engagement import EngagementModel
from app.db.models.execution import AssessmentExecutionModel
from app.domain.audit import AuditOutcome
from app.domain.execution_classification import (
    DEFAULT_PERMITTED_EXECUTION_CLASSES,
    ExecutionClass,
    parse_permitted_classes,
)
from app.domain.executions import ExecutionStatus
from app.services.audit_service import AuditService

IN_FLIGHT = (
    ExecutionStatus.PREPARING.value,
    ExecutionStatus.RUNNING.value,
    ExecutionStatus.CANCELLING.value,
)

REAL_NETWORK_WARNING = (
    "Real runs act on the network within the authorized scope. Permit them only for an "
    "engagement whose targets you are authorized to test."
)


class EngagementClassPermissionService:
    def __init__(self, session: AsyncSession, audit: AuditService | None = None) -> None:
        self._session, self._audit = session, audit

    async def _engagement(self, engagement_id: str) -> EngagementModel:
        engagement = await self._session.get(EngagementModel, engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")
        return engagement

    @staticmethod
    def _stored(engagement: EngagementModel) -> tuple[ExecutionClass, ...]:
        raw = engagement.permitted_execution_classes_json
        try:
            return parse_permitted_classes(raw if isinstance(raw, list) else [])
        except ValidationAppError:
            # A malformed stored value is shown as the safe default and denies at launch.
            return DEFAULT_PERMITTED_EXECUTION_CLASSES

    async def get(self, engagement_id: str) -> tuple[ExecutionClass, ...]:
        return self._stored(await self._engagement(engagement_id))

    async def set(
        self,
        engagement_id: str,
        classes: Sequence[object],
        *,
        confirm_real_network_actions: bool,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> tuple[ExecutionClass, ...]:
        engagement = await self._engagement(engagement_id)
        requested = parse_permitted_classes(classes)  # closed set; refuses duplicates
        if ExecutionClass.SIMULATION not in requested:
            raise ValidationAppError("The permitted classes must include 'simulation'.")
        before = self._stored(engagement)
        if requested == before:
            return before
        adds_real = ExecutionClass.REAL in requested and ExecutionClass.REAL not in before
        if adds_real and confirm_real_network_actions is not True:
            raise ValidationAppError(
                "Permitting 'real' needs explicit confirmation. " + REAL_NETWORK_WARNING
            )
        active = (
            await self._session.execute(
                select(func.count())
                .select_from(AssessmentExecutionModel)
                .where(
                    AssessmentExecutionModel.engagement_id == engagement_id,
                    AssessmentExecutionModel.status.in_(IN_FLIGHT),
                )
            )
        ).scalar_one()
        if active:
            await self._record(engagement_id, before, requested, actor, source, denied=True)
            raise ConflictError(
                "The permitted classes cannot change while a run of this engagement is in flight.",
                code="engagement_has_active_run",
            )
        engagement.permitted_execution_classes_json = [c.value for c in requested]
        engagement.updated_at = datetime.now(UTC)
        await self._session.flush()
        await self._record(engagement_id, before, requested, actor, source, denied=False)
        await self._session.commit()
        return requested

    async def _record(
        self,
        engagement_id: str,
        before: tuple[ExecutionClass, ...],
        after: tuple[ExecutionClass, ...],
        actor: str,
        source: str,
        *,
        denied: bool,
    ) -> None:
        if self._audit is None:
            return
        await self._audit.record_event(
            event_type=(
                "engagement.permitted_classes_change_denied"
                if denied
                else "engagement.permitted_classes_changed"
            ),
            actor=actor,
            source=source,
            outcome=AuditOutcome.DENIED if denied else AuditOutcome.SUCCESS,
            resource_type="engagement",
            resource_id=engagement_id,
            metadata={
                "engagement_id": engagement_id,
                "before": [c.value for c in before],
                "after": [c.value for c in after],
                **({"reason": "engagement_has_active_run"} if denied else {}),
            },
        )
