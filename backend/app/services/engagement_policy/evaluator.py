"""Pure, deterministic, default-deny engagement policy evaluator (Phases 3B.1-3B.2).

Responsibilities in Phases 3B.1-3B.2:
1. Validate policy inputs (engagement ID and timezone-aware UTC evaluation timestamp).
2. Validate engagement existence and `active` lifecycle status.
3. Validate target existence (when required), ownership, registration, and canonical integrity.
4. Validate authorization sufficiency (all four fields required, timezone-aware UTC
   `valid_from <= now < valid_until`, non-revoked `revoked_at is None`, independent
   per-record evaluation).
5. Evaluate offline scope inclusion and exclusions via `ScopeMatcher` (exclusions ALWAYS
   override inclusions).
6. Evaluate special-purpose IP/CIDR classification via `address_policy` (Tier 1 always
   denied; Tier 2 denied unless `allow_private_targets=True` AND explicitly included;
   Tier 3 public global requires explicit inclusion).
7. Fail closed: NEVER return `PolicyOutcome.ALLOW` in Phase 3B.2. Hostname and URL
   evaluations remain explicitly DNS-unverified (`dns_verified=False`), and all
   successful offline evaluations return `PolicyOutcome.INDETERMINATE` with
   `allows_execution == False` until DNS pinning, immutable snapshots, and execution
   checkpoints are implemented in later Phase 3B subphases.

Never reads the system clock internally, never performs DNS or network I/O,
and never calls an LLM.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from datetime import UTC, datetime
from uuid import uuid4

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import (
    ADDRESS_CLASSIFIER_VERSION,
    AddressClassification,
    AddressPolicyTier,
    classify_ip_address,
    classify_ip_network,
)
from app.domain.engagements import (
    AuthorizationRecord,
    EngagementRecord,
    EngagementStatus,
    TargetRecord,
    TargetType,
)
from app.domain.policy import (
    POLICY_ENGINE_VERSION,
    PolicyCheckpoint,
    PolicyDecision,
    PolicyOutcome,
    PolicyReasonCode,
    ScopeExclusionRecord,
)
from app.domain.scope_matcher import (
    SCOPE_MATCHER_VERSION,
    ScopeCandidate,
    ScopeMatcher,
    ScopeMatchStatus,
)
from app.domain.target_canonicalizer import canonicalize_target_value


def _to_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


def _is_non_empty_text(value: str | None) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _dedupe_preserve_order(codes: list[PolicyReasonCode]) -> tuple[PolicyReasonCode, ...]:
    seen: set[PolicyReasonCode] = set()
    ordered: list[PolicyReasonCode] = []
    for code in codes:
        if code not in seen:
            seen.add(code)
            ordered.append(code)
    return tuple(ordered)


class EngagementPolicyEvaluator:
    """Stateless, deterministic evaluator for Phase 3B.1-3B.2 offline policy enforcement."""

    def __init__(self, scope_matcher: ScopeMatcher | None = None) -> None:
        self._scope_matcher = scope_matcher or ScopeMatcher()

    def evaluate(
        self,
        *,
        engagement_id: str,
        engagement: EngagementRecord | None,
        authorizations: Sequence[AuthorizationRecord],
        target: TargetRecord | None,
        exclusions: Sequence[ScopeExclusionRecord] = (),
        targets: Sequence[TargetRecord] | None = None,
        candidate: ScopeCandidate | None = None,
        checkpoint: PolicyCheckpoint = PolicyCheckpoint.ASSESSMENT_CREATE,
        now: datetime,
        require_target: bool = True,
        target_id: str | None = None,
        registered_target_ids: Collection[str] | None = None,
        assessment_id: str | None = None,
        decision_id: str | None = None,
    ) -> PolicyDecision:
        """Deterministically evaluate engagement, authorization, scope, and address policy."""
        resolved_decision_id = decision_id or str(uuid4())
        resolved_target_id = target_id or (target.id if target is not None else None)

        try:
            return self._evaluate_inner(
                decision_id=resolved_decision_id,
                engagement_id=engagement_id,
                engagement=engagement,
                authorizations=authorizations,
                target=target,
                exclusions=exclusions,
                targets=targets,
                candidate=candidate,
                checkpoint=checkpoint,
                now=now,
                require_target=require_target,
                target_id=resolved_target_id,
                registered_target_ids=registered_target_ids,
                assessment_id=assessment_id,
            )
        except Exception:
            safe_now = _to_utc(now) if isinstance(now, datetime) else datetime.now(UTC)
            return PolicyDecision(
                decision_id=resolved_decision_id,
                outcome=PolicyOutcome.DENY,
                engagement_id=engagement_id if isinstance(engagement_id, str) else "",
                target_id=resolved_target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=safe_now,
                policy_version=POLICY_ENGINE_VERSION,
                reason_codes=(PolicyReasonCode.POLICY_EVALUATION_ERROR,),
                explanation="Policy evaluation failed closed due to an unexpected internal error.",
                matched_authorization_ids=(),
                retryable=False,
                dns_verified=False,
            )

    def _evaluate_inner(
        self,
        *,
        decision_id: str,
        engagement_id: str,
        engagement: EngagementRecord | None,
        authorizations: Sequence[AuthorizationRecord],
        target: TargetRecord | None,
        exclusions: Sequence[ScopeExclusionRecord],
        targets: Sequence[TargetRecord] | None,
        candidate: ScopeCandidate | None,
        checkpoint: PolicyCheckpoint,
        now: datetime,
        require_target: bool,
        target_id: str | None,
        registered_target_ids: Collection[str] | None,
        assessment_id: str | None,
    ) -> PolicyDecision:
        # 0. Validate explicit evaluation inputs
        if (
            not isinstance(engagement_id, str)
            or not engagement_id.strip()
            or not isinstance(now, datetime)
            or now.tzinfo is None
        ):
            safe_now = _to_utc(now) if isinstance(now, datetime) else datetime.now(UTC)
            return self._deny(
                decision_id=decision_id,
                engagement_id=engagement_id if isinstance(engagement_id, str) else "",
                target_id=target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=safe_now,
                reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                explanation=(
                    "Policy evaluation requires a valid engagement identifier and a "
                    "timezone-aware UTC evaluation timestamp."
                ),
            )

        now_utc = now.astimezone(UTC)

        # 1. Engagement exists
        if engagement is None or engagement.id != engagement_id:
            return self._deny(
                decision_id=decision_id,
                engagement_id=engagement_id,
                target_id=target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=now_utc,
                reason_codes=(PolicyReasonCode.ENGAGEMENT_NOT_FOUND,),
                explanation="Engagement does not exist.",
            )

        # 2. Engagement must be active
        if engagement.status is not EngagementStatus.ACTIVE:
            return self._deny(
                decision_id=decision_id,
                engagement_id=engagement.id,
                target_id=target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=now_utc,
                reason_codes=(PolicyReasonCode.ENGAGEMENT_NOT_ACTIVE,),
                explanation=(
                    f"Engagement status '{engagement.status.value}' is not eligible; "
                    "only active engagements may be evaluated for execution."
                ),
            )

        # 3. Target existence (when required), plus ownership, registration, and canonical
        # integrity whenever any target is supplied (even if `require_target=False`).
        if require_target and target is None and candidate is None:
            return self._deny(
                decision_id=decision_id,
                engagement_id=engagement.id,
                target_id=target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=now_utc,
                reason_codes=(PolicyReasonCode.TARGET_NOT_FOUND,),
                explanation="Target does not exist.",
            )

        if target is not None:
            if target.engagement_id != engagement.id:
                return self._deny(
                    decision_id=decision_id,
                    engagement_id=engagement.id,
                    target_id=target.id,
                    assessment_id=assessment_id,
                    checkpoint=checkpoint,
                    evaluated_at=now_utc,
                    reason_codes=(PolicyReasonCode.TARGET_OWNERSHIP_MISMATCH,),
                    explanation="Target does not belong to the specified engagement.",
                )

            if registered_target_ids is not None and target.id not in registered_target_ids:
                return self._deny(
                    decision_id=decision_id,
                    engagement_id=engagement.id,
                    target_id=target.id,
                    assessment_id=assessment_id,
                    checkpoint=checkpoint,
                    evaluated_at=now_utc,
                    reason_codes=(PolicyReasonCode.TARGET_NOT_REGISTERED,),
                    explanation="Target is not registered under the specified engagement.",
                )

            try:
                canonical = canonicalize_target_value(target.target_type, target.value)
            except ValidationAppError:
                return self._deny(
                    decision_id=decision_id,
                    engagement_id=engagement.id,
                    target_id=target.id,
                    assessment_id=assessment_id,
                    checkpoint=checkpoint,
                    evaluated_at=now_utc,
                    reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                    explanation="Target value failed canonical validation.",
                )
            if canonical != target.value:
                return self._deny(
                    decision_id=decision_id,
                    engagement_id=engagement.id,
                    target_id=target.id,
                    assessment_id=assessment_id,
                    checkpoint=checkpoint,
                    evaluated_at=now_utc,
                    reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                    explanation="Target value is not in canonical form.",
                )

            if candidate is not None:
                try:
                    candidate_canonical = canonicalize_target_value(
                        candidate.candidate_type,
                        candidate.value,
                    )
                except ValidationAppError:
                    return self._deny(
                        decision_id=decision_id,
                        engagement_id=engagement.id,
                        target_id=target.id,
                        assessment_id=assessment_id,
                        checkpoint=checkpoint,
                        evaluated_at=now_utc,
                        reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                        explanation="Supplied candidate destination failed canonical validation.",
                    )
                if candidate.candidate_type is not target.target_type or (
                    candidate_canonical != target.value
                ):
                    return self._deny(
                        decision_id=decision_id,
                        engagement_id=engagement.id,
                        target_id=target.id,
                        assessment_id=assessment_id,
                        checkpoint=checkpoint,
                        evaluated_at=now_utc,
                        reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                        explanation="Supplied target and candidate destination do not match.",
                    )

        # 4. Authorization sufficiency (each record evaluated independently)
        owned_auths = [auth for auth in authorizations if auth.engagement_id == engagement.id]
        if not owned_auths:
            return self._deny(
                decision_id=decision_id,
                engagement_id=engagement.id,
                target_id=target.id if target is not None else target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=now_utc,
                reason_codes=(PolicyReasonCode.AUTHORIZATION_MISSING,),
                explanation="No authorization records are registered for this engagement.",
            )

        matched_ids: list[str] = []
        failure_reasons: list[PolicyReasonCode] = []

        for auth in owned_auths:
            reason = _evaluate_single_authorization(auth, now_utc)
            if reason is None:
                matched_ids.append(auth.id)
            else:
                failure_reasons.append(reason)

        if not matched_ids:
            deduped = _dedupe_preserve_order(failure_reasons)
            return self._deny(
                decision_id=decision_id,
                engagement_id=engagement.id,
                target_id=target.id if target is not None else target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=now_utc,
                reason_codes=deduped,
                explanation=(
                    "No currently valid, complete, non-revoked authorization record satisfies "
                    "policy requirements."
                ),
            )

        matched_auth_tuple = tuple(sorted(matched_ids))
        effective_target_id = target.id if target is not None else target_id

        # Determine the candidate destination to scope-match and classify
        effective_candidate: ScopeCandidate | None = candidate
        if effective_candidate is None and target is not None:
            effective_candidate = ScopeCandidate(
                candidate_type=target.target_type,
                value=target.value,
            )

        if effective_candidate is None:
            # Engagement + authorization prerequisites passed without a specific target.
            # Still fail closed: never return ALLOW.
            return PolicyDecision(
                decision_id=decision_id,
                outcome=PolicyOutcome.INDETERMINATE,
                engagement_id=engagement.id,
                target_id=effective_target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=now_utc,
                policy_version=POLICY_ENGINE_VERSION,
                reason_codes=(PolicyReasonCode.EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED,),
                explanation=(
                    "Engagement and authorization prerequisites passed, but no target destination "
                    "was supplied and execution checkpoints are not yet implemented."
                ),
                matched_authorization_ids=matched_auth_tuple,
                retryable=False,
                dns_verified=False,
            )

        # 5. Offline scope inclusion & exclusion matching (exclusions ALWAYS override inclusions)
        scope_targets: Sequence[TargetRecord]
        if targets is not None:
            scope_targets = targets
        elif target is not None:
            scope_targets = (target,)
        else:
            scope_targets = ()

        match_result = self._scope_matcher.match(
            engagement_id=engagement.id,
            candidate=effective_candidate,
            targets=scope_targets,
            exclusions=exclusions,
        )

        if match_result.status is not ScopeMatchStatus.INCLUDED:
            return self._deny(
                decision_id=decision_id,
                engagement_id=engagement.id,
                target_id=effective_target_id,
                assessment_id=assessment_id,
                checkpoint=checkpoint,
                evaluated_at=now_utc,
                reason_codes=(match_result.reason_code,),
                explanation=match_result.explanation,
                matched_authorization_ids=matched_auth_tuple,
                scope_status=match_result.status.value,
                matcher_version=match_result.matcher_version,
            )

        # 6. Special-purpose IP / CIDR destination classification when an IP or CIDR is known
        classification: AddressClassification | None = None
        if effective_candidate.candidate_type is TargetType.IP:
            classification = classify_ip_address(effective_candidate.value)
        elif effective_candidate.candidate_type is TargetType.CIDR:
            classification = classify_ip_network(effective_candidate.value)
        elif (
            effective_candidate.candidate_type is TargetType.URL
            and match_result.url_host_ip is not None
        ):
            classification = classify_ip_address(match_result.url_host_ip)

        if classification is not None:
            if classification.tier is AddressPolicyTier.TIER_1_PROHIBITED:
                return self._deny(
                    decision_id=decision_id,
                    engagement_id=engagement.id,
                    target_id=effective_target_id,
                    assessment_id=assessment_id,
                    checkpoint=checkpoint,
                    evaluated_at=now_utc,
                    reason_codes=(PolicyReasonCode.DESTINATION_TIER1_PROHIBITED,),
                    explanation=(
                        "Destination falls within a prohibited special-purpose address range "
                        "and is always denied regardless of engagement settings."
                    ),
                    matched_authorization_ids=matched_auth_tuple,
                    scope_status=match_result.status.value,
                    address_tier=classification.tier.value,
                    address_category=classification.category.value,
                    matcher_version=match_result.matcher_version,
                    classifier_version=classification.classifier_version,
                )

            if (
                classification.tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN
                and not engagement.allow_private_targets
            ):
                return self._deny(
                    decision_id=decision_id,
                    engagement_id=engagement.id,
                    target_id=effective_target_id,
                    assessment_id=assessment_id,
                    checkpoint=checkpoint,
                    evaluated_at=now_utc,
                    reason_codes=(PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED,),
                    explanation=(
                        "Destination falls within private or shared address space and is denied "
                        "because engagement private-target opt-in is disabled."
                    ),
                    matched_authorization_ids=matched_auth_tuple,
                    scope_status=match_result.status.value,
                    address_tier=classification.tier.value,
                    address_category=classification.category.value,
                    matcher_version=match_result.matcher_version,
                    classifier_version=classification.classifier_version,
                )

        # 7. Phase 3B.2 Fail-Closed Execution Boundary:
        # Offline scope matching and (where applicable) IP classification passed, but DNS
        # resolution/pinning (3B.3), immutable policy snapshots (3B.4), and execution
        # checkpoints (3B.5) are not yet implemented. NEVER return ALLOW here.
        reason_codes: list[PolicyReasonCode] = [PolicyReasonCode.SCOPE_MATCHED_OFFLINE]
        if classification is not None:
            if classification.tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN:
                reason_codes.append(PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_PERMITTED)
            else:
                reason_codes.append(PolicyReasonCode.DESTINATION_PUBLIC_GLOBAL)

        if match_result.requires_dns_validation:
            reason_codes.append(PolicyReasonCode.DNS_VALIDATION_REQUIRED)
            explanation = (
                "Offline scope matching passed, but hostname/URL destinations have not been "
                "DNS-validated or connection-verified; execution remains blocked."
            )
        else:
            explanation = (
                "Offline scope matching and address classification passed, but immutable "
                "policy snapshots and execution checkpoints are not yet implemented; "
                "execution remains blocked."
            )

        reason_codes.append(PolicyReasonCode.EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED)

        return PolicyDecision(
            decision_id=decision_id,
            outcome=PolicyOutcome.INDETERMINATE,
            engagement_id=engagement.id,
            target_id=effective_target_id,
            assessment_id=assessment_id,
            checkpoint=checkpoint,
            evaluated_at=now_utc,
            policy_version=POLICY_ENGINE_VERSION,
            reason_codes=tuple(reason_codes),
            explanation=explanation,
            matched_authorization_ids=matched_auth_tuple,
            retryable=False,
            scope_status=match_result.status.value,
            address_tier=classification.tier.value if classification is not None else None,
            address_category=classification.category.value if classification is not None else None,
            dns_verified=False,
            matcher_version=SCOPE_MATCHER_VERSION,
            classifier_version=(ADDRESS_CLASSIFIER_VERSION if classification is not None else None),
        )

    @staticmethod
    def _deny(
        *,
        decision_id: str,
        engagement_id: str,
        target_id: str | None,
        assessment_id: str | None,
        checkpoint: PolicyCheckpoint,
        evaluated_at: datetime,
        reason_codes: tuple[PolicyReasonCode, ...],
        explanation: str,
        matched_authorization_ids: tuple[str, ...] = (),
        scope_status: str | None = None,
        address_tier: str | None = None,
        address_category: str | None = None,
        matcher_version: str | None = None,
        classifier_version: str | None = None,
    ) -> PolicyDecision:
        return PolicyDecision(
            decision_id=decision_id,
            outcome=PolicyOutcome.DENY,
            engagement_id=engagement_id,
            target_id=target_id,
            assessment_id=assessment_id,
            checkpoint=checkpoint,
            evaluated_at=evaluated_at,
            policy_version=POLICY_ENGINE_VERSION,
            reason_codes=reason_codes,
            explanation=explanation,
            matched_authorization_ids=matched_authorization_ids,
            retryable=False,
            scope_status=scope_status,
            address_tier=address_tier,
            address_category=address_category,
            dns_verified=False,
            matcher_version=matcher_version,
            classifier_version=classifier_version,
        )


def _evaluate_single_authorization(
    auth: AuthorizationRecord,
    now_utc: datetime,
) -> PolicyReasonCode | None:
    """Return `None` if this authorization satisfies policy at `now_utc`, else a reason code."""
    if auth.revoked_at is not None:
        return PolicyReasonCode.AUTHORIZATION_REVOKED

    if (
        not _is_non_empty_text(auth.authorization_reference)
        or not _is_non_empty_text(auth.authorized_by)
        or auth.valid_from is None
        or auth.valid_until is None
    ):
        return PolicyReasonCode.AUTHORIZATION_INCOMPLETE

    valid_from = _to_utc(auth.valid_from)
    valid_until = _to_utc(auth.valid_until)

    if valid_until <= valid_from:
        return PolicyReasonCode.AUTHORIZATION_INVALID_DATES

    if now_utc < valid_from:
        return PolicyReasonCode.AUTHORIZATION_NOT_YET_VALID

    if now_utc >= valid_until:
        return PolicyReasonCode.AUTHORIZATION_EXPIRED

    return None
