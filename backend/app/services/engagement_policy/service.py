"""Application service orchestrating deterministic policy evaluation and audit logging."""

from __future__ import annotations

from datetime import UTC, datetime

from app.domain.audit import AuditOutcome
from app.domain.policy import (
    PolicyCheckpoint,
    PolicyDecision,
    PolicyOutcome,
    PolicyReasonCode,
)
from app.repositories.authorization_repository import AuthorizationRepository
from app.repositories.engagement_repository import EngagementRepository
from app.repositories.scope_exclusion_repository import ScopeExclusionRepository
from app.repositories.target_repository import TargetRepository
from app.services.audit_service import AuditService
from app.services.engagement_policy.evaluator import EngagementPolicyEvaluator

_AUTH_DENIAL_REASONS: frozenset[PolicyReasonCode] = frozenset(
    {
        PolicyReasonCode.AUTHORIZATION_MISSING,
        PolicyReasonCode.AUTHORIZATION_INCOMPLETE,
        PolicyReasonCode.AUTHORIZATION_NOT_YET_VALID,
        PolicyReasonCode.AUTHORIZATION_EXPIRED,
        PolicyReasonCode.AUTHORIZATION_REVOKED,
        PolicyReasonCode.AUTHORIZATION_INVALID_DATES,
    }
)

_SCOPE_DENIAL_REASONS: frozenset[PolicyReasonCode] = frozenset(
    {
        PolicyReasonCode.TARGET_NOT_FOUND,
        PolicyReasonCode.TARGET_OWNERSHIP_MISMATCH,
        PolicyReasonCode.TARGET_NOT_REGISTERED,
        PolicyReasonCode.SCOPE_NOT_INCLUDED,
        PolicyReasonCode.EXCLUSION_MATCHED,
        PolicyReasonCode.DESTINATION_TIER1_PROHIBITED,
        PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED,
    }
)


class EngagementPolicyService:
    """Loads persisted engagement policy inputs, runs deterministic evaluation, and audits."""

    def __init__(
        self,
        engagement_repository: EngagementRepository,
        target_repository: TargetRepository,
        authorization_repository: AuthorizationRepository,
        exclusion_repository: ScopeExclusionRepository,
        audit_service: AuditService | None = None,
        evaluator: EngagementPolicyEvaluator | None = None,
    ) -> None:
        self._engagement_repository = engagement_repository
        self._target_repository = target_repository
        self._authorization_repository = authorization_repository
        self._exclusion_repository = exclusion_repository
        self._audit_service = audit_service
        self._evaluator = evaluator or EngagementPolicyEvaluator()

    async def evaluate_engagement_policy(
        self,
        *,
        engagement_id: str,
        target_id: str | None = None,
        checkpoint: PolicyCheckpoint = PolicyCheckpoint.ASSESSMENT_CREATE,
        now: datetime | None = None,
        require_target: bool = True,
        assessment_id: str | None = None,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> PolicyDecision:
        """Evaluate persisted engagement/target/authorization policy inputs and record audit."""
        eval_now = now if now is not None else datetime.now(UTC)

        engagement = await self._engagement_repository.get_by_id(engagement_id)
        target = None
        registered_target_ids: set[str] | None = None
        targets = []
        authorizations = []
        exclusions = []

        if engagement is not None:
            authorizations = await self._authorization_repository.list_all_for_engagement(
                engagement.id
            )
            exclusions = await self._exclusion_repository.list_all_for_engagement(engagement.id)
            targets = await self._target_repository.list_all_for_engagement(engagement.id)
            if target_id is not None:
                target = await self._target_repository.get_by_id_for_engagement(
                    engagement.id,
                    target_id,
                )
                if target is not None:
                    registered_target_ids = {t.id for t in targets}

        decision = self._evaluator.evaluate(
            engagement_id=engagement_id,
            engagement=engagement,
            authorizations=authorizations,
            target=target,
            exclusions=exclusions,
            targets=targets,
            checkpoint=checkpoint,
            now=eval_now,
            require_target=require_target,
            target_id=target_id,
            registered_target_ids=registered_target_ids,
            assessment_id=assessment_id,
        )

        if self._audit_service is not None:
            await self._record_decision_audit(decision, actor=actor, source=source)

        return decision

    async def _record_decision_audit(
        self,
        decision: PolicyDecision,
        *,
        actor: str,
        source: str,
    ) -> None:
        if self._audit_service is None:
            return

        audit_outcome = (
            AuditOutcome.SUCCESS if decision.outcome is PolicyOutcome.ALLOW else AuditOutcome.DENIED
        )
        base_metadata: dict[str, object] = {
            "decision_id": decision.decision_id,
            "engagement_id": decision.engagement_id,
            "target_id": decision.target_id,
            "checkpoint": decision.checkpoint.value,
            "outcome": decision.outcome.value,
            "policy_version": decision.policy_version,
            "reason_codes": [code.value for code in decision.reason_codes],
            "matched_authorization_count": len(decision.matched_authorization_ids),
            "scope_status": decision.scope_status,
            "address_tier": decision.address_tier,
            "address_category": decision.address_category,
            "dns_verified": decision.dns_verified,
            "matcher_version": decision.matcher_version,
            "classifier_version": decision.classifier_version,
        }

        try:
            await self._audit_service.record_event(
                event_type="policy.evaluated",
                actor=actor,
                source=source,
                outcome=audit_outcome,
                resource_type="engagement",
                resource_id=decision.engagement_id,
                metadata=base_metadata,
                commit=False,
            )

            reason_set = set(decision.reason_codes)
            if decision.outcome is PolicyOutcome.DENY:
                if reason_set & _AUTH_DENIAL_REASONS:
                    await self._audit_service.record_event(
                        event_type="policy.authorization_denied",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.DENIED,
                        resource_type="engagement",
                        resource_id=decision.engagement_id,
                        metadata=base_metadata,
                        commit=False,
                    )
                elif reason_set & _SCOPE_DENIAL_REASONS:
                    await self._audit_service.record_event(
                        event_type="policy.scope_denied",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.DENIED,
                        resource_type="engagement",
                        resource_id=decision.engagement_id,
                        metadata=base_metadata,
                        commit=False,
                    )

            await self._engagement_repository.commit()
        except Exception:
            await self._engagement_repository.rollback()
            raise
