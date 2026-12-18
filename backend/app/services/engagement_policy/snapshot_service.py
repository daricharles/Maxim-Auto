"""Internal application service for creating and verifying immutable policy snapshots.

Phase 3B.4:
- Explicitly invoked internal service only (no public API endpoint, no DNS/network I/O).
- Loads persisted engagement, targets, authorizations, and exclusions in a single
  database session and authoritatively evaluates the `PolicyDecision` via
  `EngagementPolicyEvaluator` against that exact state.
- Any caller-supplied `PolicyDecision` is treated strictly as an assertion and rejected
  fail-closed if it contradicts the authoritative evaluation.
- Any caller-supplied `DNSValidationResult` is verified offline for engagement/target/
  hostname context, policy/classifier versions, and monotonic expiry (never live DNS).
- Persists snapshot and `policy.snapshot_created` audit event atomically in one
  SQLAlchemy transaction (rolling back on audit failure).
- Preserves `allows_execution=False` throughout Phase 3B.4.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

from app.core.exceptions import NotFoundError, ValidationAppError
from app.db.session import assert_shared_sqlalchemy_session
from app.domain.address_policy import ADDRESS_CLASSIFIER_VERSION
from app.domain.audit import AuditOutcome
from app.domain.dns_policy import (
    DNS_POLICY_VERSION,
    DNSValidationResult,
    DNSValidationStatus,
    verify_dns_result_for_context,
)
from app.domain.policy import PolicyCheckpoint, PolicyDecision, PolicyReasonCode
from app.domain.policy_snapshot import (
    SNAPSHOT_SCHEMA_VERSION_CURRENT,
    SnapshotVerificationResult,
    StoredPolicySnapshot,
    build_snapshot_payload,
    canonicalize_snapshot_payload,
    compute_snapshot_sha256,
    verify_policy_snapshot,
)
from app.domain.scope_matcher import SCOPE_MATCHER_VERSION
from app.repositories.authorization_repository import AuthorizationRepository
from app.repositories.engagement_repository import EngagementRepository
from app.repositories.policy_snapshot_repository import PolicySnapshotRepository
from app.repositories.scope_exclusion_repository import ScopeExclusionRepository
from app.repositories.target_repository import TargetRepository
from app.services.audit_service import AuditService
from app.services.engagement_policy.dns_validator import _extract_authorized_hostname
from app.services.engagement_policy.evaluator import EngagementPolicyEvaluator

logger = logging.getLogger(__name__)


class PolicySnapshotService:
    """Creates, retrieves, and verifies append-only policy snapshots."""

    def __init__(
        self,
        snapshot_repository: PolicySnapshotRepository,
        engagement_repository: EngagementRepository,
        target_repository: TargetRepository,
        authorization_repository: AuthorizationRepository,
        exclusion_repository: ScopeExclusionRepository,
        audit_service: AuditService | None = None,
        *,
        evaluator: EngagementPolicyEvaluator | None = None,
        now_fn: Callable[[], datetime] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
    ) -> None:
        """Initialize `PolicySnapshotService`.

        Shared-session invariant: all SQLAlchemy-backed repositories (`snapshot_repository`,
        `engagement_repository`, `target_repository`, `authorization_repository`,
        `exclusion_repository`) and `audit_service` MUST share the same `AsyncSession`
        for consistent reads and atomic commit/rollback.
        """
        assert_shared_sqlalchemy_session(
            snapshot_repository,
            engagement_repository,
            target_repository,
            authorization_repository,
            exclusion_repository,
            audit_service,
            owner="PolicySnapshotService",
        )

        self._snapshot_repository = snapshot_repository
        self._engagement_repository = engagement_repository
        self._target_repository = target_repository
        self._authorization_repository = authorization_repository
        self._exclusion_repository = exclusion_repository
        self._audit_service = audit_service
        self._evaluator = evaluator or EngagementPolicyEvaluator()
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._monotonic_fn = monotonic_fn or time.monotonic

    async def create_snapshot(
        self,
        *,
        engagement_id: str,
        target_id: str,
        decision: PolicyDecision | None = None,
        dns_validation: DNSValidationResult | None = None,
        expected_resolver_version: str | None = None,
        checkpoint: PolicyCheckpoint | None = None,
        snapshot_id: str | None = None,
        captured_at: datetime | None = None,
        actor: str = "local_user",
        source: str = "policy_service",
        commit: bool = True,
    ) -> StoredPolicySnapshot:
        """Authoritatively evaluate policy and persist an immutable snapshot.

        Schema v1.0 semantics:
        - `policy_snapshots.decision_outcome` records the deterministic offline
          `EngagementPolicyEvaluator` outcome (never the combined checkpoint outcome
          and never `allows_execution=True`).

        Transaction ownership:
        - `commit=True` (default): `PolicySnapshotService` owns the transaction; it commits
          snapshot + audit event atomically and rolls back on any error.
        - `commit=False`: the caller (e.g., an enclosing checkpoint orchestrator) owns the
          shared `AsyncSession` transaction; this method flushes snapshot and audit rows
          without committing implicitly and propagates exceptions to the caller for rollback.
        """
        if captured_at is not None:
            if (
                not isinstance(captured_at, datetime)
                or captured_at.tzinfo is None
                or captured_at.utcoffset() is None
            ):
                raise ValidationAppError(
                    "captured_at must be a timezone-aware datetime when explicitly supplied."
                )
            resolved_captured_at = captured_at.astimezone(UTC)
        else:
            resolved_captured_at = self._now_fn().astimezone(UTC)
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")

        targets = await self._target_repository.list_all_for_engagement(engagement.id)
        target = next((t for t in targets if t.id == target_id), None)
        if target is None or target.engagement_id != engagement.id:
            raise NotFoundError("Target not found.")

        authorizations = await self._authorization_repository.list_all_for_engagement(engagement.id)
        exclusions = await self._exclusion_repository.list_all_for_engagement(engagement.id)

        resolved_snapshot_id = snapshot_id or str(uuid4())
        effective_checkpoint = checkpoint or (
            decision.checkpoint if decision is not None else PolicyCheckpoint.ASSESSMENT_CREATE
        )

        # Authoritatively evaluate policy against the exact persisted state loaded above.
        authoritative_decision = self._evaluator.evaluate(
            engagement_id=engagement.id,
            engagement=engagement,
            authorizations=authorizations,
            target=target,
            targets=targets,
            exclusions=exclusions,
            checkpoint=effective_checkpoint,
            now=resolved_captured_at,
            registered_target_ids={t.id for t in targets},
        )
        if authoritative_decision.allows_execution:
            raise ValidationAppError(
                "Phase 3B.4 snapshots cannot record an execution-allowing decision."
            )

        # If a caller supplied a PolicyDecision, treat it strictly as an assertion and
        # fail closed on any disagreement with the authoritative evaluation.
        if decision is not None:
            if decision.allows_execution:
                raise ValidationAppError(
                    "Phase 3B.4 snapshots cannot record an execution-allowing decision."
                )
            if (
                decision.engagement_id != engagement.id
                or decision.target_id != target.id
                or decision.checkpoint is not effective_checkpoint
                or decision.outcome is not authoritative_decision.outcome
                or decision.reason_codes != authoritative_decision.reason_codes
                or tuple(sorted(decision.matched_authorization_ids))
                != tuple(sorted(authoritative_decision.matched_authorization_ids))
                or decision.policy_version != authoritative_decision.policy_version
            ):
                raise ValidationAppError(
                    "Caller-supplied policy decision does not match authoritative evaluation "
                    "against current persisted engagement state."
                )

        # If a DNSValidationResult is provided, verify context, versions, and monotonic expiry
        # offline (never performing live DNS resolution).
        verified_dns: DNSValidationResult | None = None
        if dns_validation is not None:
            expected_hostname = _extract_authorized_hostname(target)
            verified_dns = verify_dns_result_for_context(
                dns_validation,
                engagement_id=engagement.id,
                target_id=target.id,
                authorized_hostname=expected_hostname,
                monotonic_now=self._monotonic_fn(),
                expected_dns_policy_version=DNS_POLICY_VERSION,
                expected_classifier_version=ADDRESS_CLASSIFIER_VERSION,
                expected_resolver_version=expected_resolver_version,
            )
            if PolicyReasonCode.DNS_CONTEXT_MISMATCH in verified_dns.reason_codes:
                raise ValidationAppError(
                    "DNS validation result failed engagement, target, hostname, or version binding."
                )
            if verified_dns.status is DNSValidationStatus.EXPIRED:
                raise ValidationAppError(
                    "DNS validation result has expired and cannot be captured as an active pin."
                )

        payload = build_snapshot_payload(
            snapshot_id=resolved_snapshot_id,
            engagement=engagement,
            target=target,
            authorizations=authorizations,
            inclusion_targets=targets,
            exclusions=exclusions,
            decision=authoritative_decision,
            dns_validation=verified_dns,
            captured_at=resolved_captured_at,
            checkpoint=effective_checkpoint,
        )
        canonical_bytes = canonicalize_snapshot_payload(payload)
        digest = compute_snapshot_sha256(canonical_bytes)
        canonical_text = canonical_bytes.decode("utf-8")

        try:
            stored = await self._snapshot_repository.create(
                snapshot_id=resolved_snapshot_id,
                engagement_id=engagement.id,
                target_id=target.id,
                checkpoint=effective_checkpoint,
                schema_version=SNAPSHOT_SCHEMA_VERSION_CURRENT,
                policy_engine_version=authoritative_decision.policy_version,
                scope_matcher_version=(
                    authoritative_decision.matcher_version or SCOPE_MATCHER_VERSION
                ),
                address_classifier_version=(
                    authoritative_decision.classifier_version or ADDRESS_CLASSIFIER_VERSION
                ),
                dns_policy_version=(
                    verified_dns.dns_policy_version if verified_dns is not None else None
                ),
                resolver_version=(
                    verified_dns.resolver_version if verified_dns is not None else None
                ),
                decision_outcome=authoritative_decision.outcome,
                allows_execution=False,
                canonical_json=canonical_text,
                sha256_digest=digest,
                captured_at=resolved_captured_at,
                commit=False,
            )

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="policy.snapshot_created",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="policy_snapshot",
                    resource_id=stored.id,
                    metadata={
                        "snapshot_id": stored.id,
                        "engagement_id": stored.engagement_id,
                        "target_id": stored.target_id,
                        "checkpoint": stored.checkpoint.value,
                        "schema_version": stored.schema_version,
                        "policy_engine_version": stored.policy_engine_version,
                        "decision_outcome": stored.decision_outcome.value,
                        "allows_execution": stored.allows_execution,
                        "sha256_digest": stored.sha256_digest,
                    },
                    commit=False,
                )

            if commit:
                await self._snapshot_repository.commit()
        except Exception:
            if commit:
                await self._snapshot_repository.rollback()
            raise

        logger.info(
            "Policy snapshot persisted",
            extra={
                "snapshot_id": stored.id,
                "engagement_id": stored.engagement_id,
                "target_id": stored.target_id,
            },
        )
        return stored

    async def get_and_verify_snapshot(
        self,
        engagement_id: str,
        snapshot_id: str,
    ) -> tuple[StoredPolicySnapshot, SnapshotVerificationResult]:
        """Retrieve a persisted snapshot within its engagement and verify its integrity."""
        stored = await self._snapshot_repository.get_by_id_for_engagement(
            engagement_id,
            snapshot_id,
        )
        if stored is None:
            raise NotFoundError("Policy snapshot not found.")

        verification = verify_policy_snapshot(
            stored.canonical_json,
            stored.sha256_digest,
        )
        return stored, verification
