"""Unit tests for the deterministic Phase 3B.1 engagement policy evaluator."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.domain.engagements import (
    AuthorizationRecord,
    EngagementRecord,
    EngagementStatus,
    RedirectPolicy,
    TargetRecord,
    TargetType,
)
from app.domain.policy import (
    POLICY_ENGINE_VERSION,
    PolicyCheckpoint,
    PolicyOutcome,
    PolicyReasonCode,
    ScopeExclusionRecord,
)
from app.domain.scope_matcher import ScopeCandidate
from app.services.engagement_policy.evaluator import EngagementPolicyEvaluator

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
ENG_ID = str(uuid4())
OTHER_ENG_ID = str(uuid4())
TARGET_ID = str(uuid4())


def _make_engagement(
    *,
    engagement_id: str = ENG_ID,
    status: EngagementStatus = EngagementStatus.ACTIVE,
    allow_private_targets: bool = False,
    redirect_policy: RedirectPolicy = RedirectPolicy.DENY,
) -> EngagementRecord:
    return EngagementRecord(
        id=engagement_id,
        name="Staging Review",
        description="Test engagement",
        status=status,
        created_at=NOW - timedelta(days=5),
        updated_at=NOW - timedelta(days=1),
        allow_private_targets=allow_private_targets,
        redirect_policy=redirect_policy,
    )


def _make_target(
    *,
    target_id: str = TARGET_ID,
    engagement_id: str = ENG_ID,
    target_type: TargetType = TargetType.HOSTNAME,
    value: str = "app.example.com",
) -> TargetRecord:
    return TargetRecord(
        id=target_id,
        engagement_id=engagement_id,
        name="Primary Host",
        target_type=target_type,
        value=value,
        description=None,
        created_at=NOW - timedelta(days=2),
        updated_at=NOW - timedelta(days=2),
    )


def _make_auth(
    *,
    auth_id: str | None = None,
    engagement_id: str = ENG_ID,
    authorization_reference: str | None = "SOW-2026-001",
    authorized_by: str | None = "CISO Office",
    valid_from: datetime | None = NOW - timedelta(days=1),
    valid_until: datetime | None = NOW + timedelta(days=5),
    revoked_at: datetime | None = None,
) -> AuthorizationRecord:
    return AuthorizationRecord(
        id=auth_id or str(uuid4()),
        engagement_id=engagement_id,
        authorization_reference=authorization_reference,
        authorized_by=authorized_by,
        valid_from=valid_from,
        valid_until=valid_until,
        notes="Confidential note",
        created_at=NOW - timedelta(days=3),
        updated_at=NOW - timedelta(days=3),
        revoked_at=revoked_at,
    )


def test_engagement_missing_and_non_active_statuses_are_denied() -> None:
    evaluator = EngagementPolicyEvaluator()
    target = _make_target()
    auth = _make_auth()

    missing = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=None,
        authorizations=[auth],
        target=target,
        now=NOW,
    )
    assert missing.outcome is PolicyOutcome.DENY
    assert missing.allows_execution is False
    assert missing.reason_codes == (PolicyReasonCode.ENGAGEMENT_NOT_FOUND,)

    for status in (EngagementStatus.DRAFT, EngagementStatus.COMPLETED, EngagementStatus.ARCHIVED):
        decision = evaluator.evaluate(
            engagement_id=ENG_ID,
            engagement=_make_engagement(status=status),
            authorizations=[auth],
            target=target,
            now=NOW,
        )
        assert decision.outcome is PolicyOutcome.DENY
        assert decision.allows_execution is False
        assert decision.reason_codes == (PolicyReasonCode.ENGAGEMENT_NOT_ACTIVE,)


def test_target_ownership_registration_and_canonical_integrity_checks() -> None:
    evaluator = EngagementPolicyEvaluator()
    eng = _make_engagement()
    auth = _make_auth()

    missing_target = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=None,
        now=NOW,
    )
    assert missing_target.outcome is PolicyOutcome.DENY
    assert missing_target.reason_codes == (PolicyReasonCode.TARGET_NOT_FOUND,)

    wrong_owner = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=_make_target(engagement_id=OTHER_ENG_ID),
        now=NOW,
    )
    assert wrong_owner.outcome is PolicyOutcome.DENY
    assert wrong_owner.reason_codes == (PolicyReasonCode.TARGET_OWNERSHIP_MISMATCH,)

    unregistered = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=_make_target(),
        registered_target_ids=set(),
        now=NOW,
    )
    assert unregistered.outcome is PolicyOutcome.DENY
    assert unregistered.reason_codes == (PolicyReasonCode.TARGET_NOT_REGISTERED,)

    non_canonical = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=_make_target(value="UPPERCASE.EXAMPLE.COM."),
        now=NOW,
    )
    assert non_canonical.outcome is PolicyOutcome.DENY
    assert non_canonical.reason_codes == (PolicyReasonCode.POLICY_INPUT_INVALID,)


def test_supplied_target_is_always_validated_even_when_require_target_is_false() -> None:
    evaluator = EngagementPolicyEvaluator()
    eng = _make_engagement()
    auth = _make_auth()

    # require_target=False with target=None skips target checks and stays fail-closed
    no_target = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=None,
        require_target=False,
        now=NOW,
    )
    assert no_target.outcome is PolicyOutcome.INDETERMINATE
    assert no_target.allows_execution is False
    assert no_target.reason_codes == (PolicyReasonCode.EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED,)

    # require_target=False with a foreign target MUST still deny ownership mismatch
    foreign_target = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=_make_target(engagement_id=OTHER_ENG_ID),
        require_target=False,
        now=NOW,
    )
    assert foreign_target.outcome is PolicyOutcome.DENY
    assert foreign_target.allows_execution is False
    assert foreign_target.reason_codes == (PolicyReasonCode.TARGET_OWNERSHIP_MISMATCH,)

    # require_target=False with an unregistered target MUST still deny
    unregistered_target = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=_make_target(),
        registered_target_ids=set(),
        require_target=False,
        now=NOW,
    )
    assert unregistered_target.outcome is PolicyOutcome.DENY
    assert unregistered_target.allows_execution is False
    assert unregistered_target.reason_codes == (PolicyReasonCode.TARGET_NOT_REGISTERED,)

    # require_target=False with a non-canonical target MUST still deny
    non_canonical_target = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=_make_target(value="UPPERCASE.EXAMPLE.COM."),
        require_target=False,
        now=NOW,
    )
    assert non_canonical_target.outcome is PolicyOutcome.DENY
    assert non_canonical_target.allows_execution is False
    assert non_canonical_target.reason_codes == (PolicyReasonCode.POLICY_INPUT_INVALID,)


def test_authorization_completeness_and_each_missing_field_independently() -> None:
    evaluator = EngagementPolicyEvaluator()
    eng = _make_engagement()
    target = _make_target()

    # No records
    none_decision = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[],
        target=target,
        now=NOW,
    )
    assert none_decision.outcome is PolicyOutcome.DENY
    assert none_decision.reason_codes == (PolicyReasonCode.AUTHORIZATION_MISSING,)

    # Empty record
    empty_auth = _make_auth(
        authorization_reference=None,
        authorized_by=None,
        valid_from=None,
        valid_until=None,
    )
    empty_decision = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[empty_auth],
        target=target,
        now=NOW,
    )
    assert empty_decision.outcome is PolicyOutcome.DENY
    assert empty_decision.reason_codes == (PolicyReasonCode.AUTHORIZATION_INCOMPLETE,)

    # Missing each required field independently
    incomplete_variants = [
        _make_auth(authorization_reference=None),
        _make_auth(authorization_reference="   "),
        _make_auth(authorized_by=None),
        _make_auth(authorized_by="  "),
        _make_auth(valid_from=None),
        _make_auth(valid_until=None),
    ]
    for auth in incomplete_variants:
        decision = evaluator.evaluate(
            engagement_id=ENG_ID,
            engagement=eng,
            authorizations=[auth],
            target=target,
            now=NOW,
        )
        assert decision.outcome is PolicyOutcome.DENY
        assert decision.reason_codes == (PolicyReasonCode.AUTHORIZATION_INCOMPLETE,)


def test_authorization_exact_utc_boundaries_and_contradictory_dates() -> None:
    evaluator = EngagementPolicyEvaluator()
    eng = _make_engagement()
    target = _make_target()

    # valid_from == now -> valid prerequisite (INDETERMINATE in 3B.1, matched_authorization_ids set)
    at_start = _make_auth(valid_from=NOW, valid_until=NOW + timedelta(hours=1))
    d_start = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[at_start],
        target=target,
        now=NOW,
    )
    assert d_start.outcome is PolicyOutcome.INDETERMINATE
    assert d_start.allows_execution is False
    assert d_start.matched_authorization_ids == (at_start.id,)

    # 1 second before valid_from -> NOT_YET_VALID
    future_auth = _make_auth(
        valid_from=NOW + timedelta(seconds=1),
        valid_until=NOW + timedelta(hours=1),
    )
    d_future = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[future_auth],
        target=target,
        now=NOW,
    )
    assert d_future.outcome is PolicyOutcome.DENY
    assert d_future.reason_codes == (PolicyReasonCode.AUTHORIZATION_NOT_YET_VALID,)

    # 1 second before valid_until -> valid prerequisite
    just_before_end = _make_auth(
        valid_from=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(seconds=1),
    )
    d_before_end = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[just_before_end],
        target=target,
        now=NOW,
    )
    assert d_before_end.outcome is PolicyOutcome.INDETERMINATE
    assert d_before_end.matched_authorization_ids == (just_before_end.id,)

    # valid_until == now -> EXPIRED (strict half-open interval valid_from <= now < valid_until)
    at_end = _make_auth(valid_from=NOW - timedelta(hours=1), valid_until=NOW)
    d_end = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[at_end],
        target=target,
        now=NOW,
    )
    assert d_end.outcome is PolicyOutcome.DENY
    assert d_end.reason_codes == (PolicyReasonCode.AUTHORIZATION_EXPIRED,)

    # Contradictory dates: valid_until <= valid_from
    for bad_until in (NOW, NOW - timedelta(minutes=5)):
        bad_auth = _make_auth(valid_from=NOW, valid_until=bad_until)
        d_bad = evaluator.evaluate(
            engagement_id=ENG_ID,
            engagement=eng,
            authorizations=[bad_auth],
            target=target,
            now=NOW,
        )
        assert d_bad.outcome is PolicyOutcome.DENY
        assert d_bad.reason_codes == (PolicyReasonCode.AUTHORIZATION_INVALID_DATES,)


def test_revoked_and_multiple_authorization_records_evaluated_independently() -> None:
    evaluator = EngagementPolicyEvaluator()
    eng = _make_engagement()
    target = _make_target()

    revoked_current = _make_auth(revoked_at=NOW - timedelta(minutes=10))
    expired = _make_auth(
        valid_from=NOW - timedelta(days=10),
        valid_until=NOW - timedelta(days=1),
    )
    valid = _make_auth()

    # Revoked alone -> DENIED
    d_revoked = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[revoked_current],
        target=target,
        now=NOW,
    )
    assert d_revoked.outcome is PolicyOutcome.DENY
    assert d_revoked.reason_codes == (PolicyReasonCode.AUTHORIZATION_REVOKED,)

    # Multiple invalid records -> DENIED with deduplicated reason codes
    d_all_bad = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[revoked_current, expired],
        target=target,
        now=NOW,
    )
    assert d_all_bad.outcome is PolicyOutcome.DENY
    assert d_all_bad.reason_codes == (
        PolicyReasonCode.AUTHORIZATION_REVOKED,
        PolicyReasonCode.AUTHORIZATION_EXPIRED,
    )
    assert d_all_bad.matched_authorization_ids == ()

    # Multiple records with one valid -> returns ONLY the valid record ID
    d_one_valid = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[revoked_current, expired, valid],
        target=target,
        now=NOW,
    )
    assert d_one_valid.outcome is PolicyOutcome.INDETERMINATE
    assert d_one_valid.allows_execution is False
    assert d_one_valid.matched_authorization_ids == (valid.id,)


def test_exact_exclusion_match_denies_and_private_opt_in_never_grants_allow() -> None:
    evaluator = EngagementPolicyEvaluator()
    eng = _make_engagement(allow_private_targets=True)
    target = _make_target()
    auth = _make_auth()
    exclusion = ScopeExclusionRecord(
        id=str(uuid4()),
        engagement_id=ENG_ID,
        exclusion_type=TargetType.HOSTNAME,
        submitted_value="APP.EXAMPLE.COM",
        canonical_value="app.example.com",
        include_subdomains=False,
        description="Excluded production host",
        created_at=NOW,
        updated_at=NOW,
    )

    denied = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=target,
        exclusions=[exclusion],
        now=NOW,
    )
    assert denied.outcome is PolicyOutcome.DENY
    assert denied.reason_codes == (PolicyReasonCode.EXCLUSION_MATCHED,)
    assert denied.allows_execution is False

    # Even with allow_private_targets=True and no exclusions, Phase 3B.2 NEVER returns ALLOW
    indeterminate = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=target,
        exclusions=[],
        now=NOW,
    )
    assert indeterminate.outcome is PolicyOutcome.INDETERMINATE
    assert indeterminate.allows_execution is False
    assert indeterminate.dns_verified is False
    assert indeterminate.scope_status == "included"
    assert indeterminate.reason_codes == (
        PolicyReasonCode.SCOPE_MATCHED_OFFLINE,
        PolicyReasonCode.DNS_VALIDATION_REQUIRED,
        PolicyReasonCode.EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED,
    )


def test_phase_3b2_ip_classification_private_opt_in_and_out_of_scope_decisions() -> None:
    evaluator = EngagementPolicyEvaluator()
    auth = _make_auth()

    # 1. Valid authorization + exact in-scope public IP -> INDETERMINATE (never ALLOW)
    pub_target = _make_target(target_type=TargetType.IP, value="93.184.216.34")
    d_pub = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=_make_engagement(allow_private_targets=False),
        authorizations=[auth],
        target=pub_target,
        targets=[pub_target],
        now=NOW,
    )
    assert d_pub.outcome is PolicyOutcome.INDETERMINATE
    assert d_pub.allows_execution is False
    assert d_pub.dns_verified is False
    assert d_pub.scope_status == "included"
    assert d_pub.address_tier == "tier_3_public_global"
    assert d_pub.address_category == "public_global"
    assert d_pub.reason_codes == (
        PolicyReasonCode.SCOPE_MATCHED_OFFLINE,
        PolicyReasonCode.DESTINATION_PUBLIC_GLOBAL,
        PolicyReasonCode.EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED,
    )

    # 2. Valid authorization but out-of-scope candidate -> DENY (SCOPE_NOT_INCLUDED)
    d_oos = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=_make_engagement(allow_private_targets=True),
        authorizations=[auth],
        target=None,
        targets=[pub_target],
        candidate=ScopeCandidate(TargetType.IP, "10.0.0.5"),
        now=NOW,
    )
    assert d_oos.outcome is PolicyOutcome.DENY
    assert d_oos.allows_execution is False
    assert d_oos.reason_codes == (PolicyReasonCode.SCOPE_NOT_INCLUDED,)

    # 3. Private destination without opt-in -> DENY (DESTINATION_PRIVATE_OPT_IN_REQUIRED)
    priv_target = _make_target(target_type=TargetType.IP, value="10.0.0.5")
    d_priv_denied = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=_make_engagement(allow_private_targets=False),
        authorizations=[auth],
        target=priv_target,
        targets=[priv_target],
        now=NOW,
    )
    assert d_priv_denied.outcome is PolicyOutcome.DENY
    assert d_priv_denied.allows_execution is False
    assert d_priv_denied.address_tier == "tier_2_private_opt_in"
    assert d_priv_denied.reason_codes == (PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED,)

    # 4. Private destination WITH opt-in AND explicit inclusion -> INDETERMINATE (never ALLOW)
    d_priv_optin = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=_make_engagement(allow_private_targets=True),
        authorizations=[auth],
        target=priv_target,
        targets=[priv_target],
        now=NOW,
    )
    assert d_priv_optin.outcome is PolicyOutcome.INDETERMINATE
    assert d_priv_optin.allows_execution is False
    assert d_priv_optin.scope_status == "included"
    assert d_priv_optin.address_tier == "tier_2_private_opt_in"
    assert d_priv_optin.reason_codes == (
        PolicyReasonCode.SCOPE_MATCHED_OFFLINE,
        PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_PERMITTED,
        PolicyReasonCode.EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED,
    )

    # 5. Tier 1 prohibited destination (metadata / loopback / IPv4-mapped) ALWAYS denied
    for tier1_ip in ("127.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "fd00:ec2::254"):
        t1 = _make_target(target_type=TargetType.IP, value=tier1_ip)
        d_t1 = evaluator.evaluate(
            engagement_id=ENG_ID,
            engagement=_make_engagement(allow_private_targets=True),
            authorizations=[auth],
            target=t1,
            targets=[t1],
            now=NOW,
        )
        assert d_t1.outcome is PolicyOutcome.DENY
        assert d_t1.allows_execution is False
        assert d_t1.address_tier == "tier_1_prohibited"
        assert d_t1.reason_codes == (PolicyReasonCode.DESTINATION_TIER1_PROHIBITED,)

    # 6. URL scope match remains DNS-unverified & non-executable; IP-literal URL classifies host IP
    url_host = _make_target(target_type=TargetType.URL, value="https://app.example.com/portal")
    d_url = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=_make_engagement(),
        authorizations=[auth],
        target=url_host,
        targets=[url_host],
        now=NOW,
    )
    assert d_url.outcome is PolicyOutcome.INDETERMINATE
    assert d_url.allows_execution is False
    assert d_url.dns_verified is False
    assert PolicyReasonCode.DNS_VALIDATION_REQUIRED in d_url.reason_codes

    url_meta = _make_target(target_type=TargetType.URL, value="http://169.254.169.254/latest")
    d_url_meta = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=_make_engagement(allow_private_targets=True),
        authorizations=[auth],
        target=url_meta,
        targets=[url_meta],
        now=NOW,
    )
    assert d_url_meta.outcome is PolicyOutcome.DENY
    assert d_url_meta.reason_codes == (PolicyReasonCode.DESTINATION_TIER1_PROHIBITED,)

    # 7. Alibaba Cloud IMDS (100.100.100.200) denied as Tier 1 across IP, CIDR, and URL
    for t_type, val in (
        (TargetType.IP, "100.100.100.200"),
        (TargetType.CIDR, "100.100.100.0/24"),
        (TargetType.URL, "http://100.100.100.200/latest/meta-data"),
    ):
        t_ali = _make_target(target_type=t_type, value=val)
        d_ali = evaluator.evaluate(
            engagement_id=ENG_ID,
            engagement=_make_engagement(allow_private_targets=True),
            authorizations=[auth],
            target=t_ali,
            targets=[t_ali],
            now=NOW,
        )
        assert d_ali.outcome is PolicyOutcome.DENY
        assert d_ali.allows_execution is False
        assert d_ali.address_tier == "tier_1_prohibited"
        assert d_ali.reason_codes == (PolicyReasonCode.DESTINATION_TIER1_PROHIBITED,)


def test_evaluator_rejects_mismatched_target_and_candidate_but_allows_matching_pair() -> None:
    evaluator = EngagementPolicyEvaluator()
    eng = _make_engagement()
    auth = _make_auth()
    pub_target = _make_target(target_type=TargetType.IP, value="93.184.216.34")

    # Matching (target, candidate) passes offline checks (INDETERMINATE, allows_execution=False)
    matched = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=pub_target,
        targets=[pub_target],
        candidate=ScopeCandidate(TargetType.IP, "93.184.216.34"),
        now=NOW,
    )
    assert matched.outcome is PolicyOutcome.INDETERMINATE
    assert matched.allows_execution is False

    # Mismatched candidate value -> DENY (POLICY_INPUT_INVALID)
    mismatch_val = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=pub_target,
        targets=[pub_target],
        candidate=ScopeCandidate(TargetType.IP, "8.8.8.8"),
        now=NOW,
    )
    assert mismatch_val.outcome is PolicyOutcome.DENY
    assert mismatch_val.reason_codes == (PolicyReasonCode.POLICY_INPUT_INVALID,)

    # Mismatched candidate type -> DENY (POLICY_INPUT_INVALID)
    mismatch_type = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=pub_target,
        targets=[pub_target],
        candidate=ScopeCandidate(TargetType.HOSTNAME, "app.example.com"),
        now=NOW,
    )
    assert mismatch_type.outcome is PolicyOutcome.DENY
    assert mismatch_type.reason_codes == (PolicyReasonCode.POLICY_INPUT_INVALID,)

    # Candidate-only evaluation (target=None) still functions against registered targets
    cand_only = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=None,
        targets=[pub_target],
        candidate=ScopeCandidate(TargetType.IP, "93.184.216.34"),
        now=NOW,
    )
    assert cand_only.outcome is PolicyOutcome.INDETERMINATE
    assert cand_only.allows_execution is False


def test_determinism_naive_timestamp_rejection_and_fail_closed_exception_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evaluator = EngagementPolicyEvaluator()
    eng = _make_engagement()
    target = _make_target()
    auth = _make_auth()

    d1 = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=target,
        checkpoint=PolicyCheckpoint.PRE_EXECUTION,
        now=NOW,
        decision_id="fixed-decision-id",
    )
    d2 = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=target,
        checkpoint=PolicyCheckpoint.PRE_EXECUTION,
        now=NOW,
        decision_id="fixed-decision-id",
    )
    assert d1 == d2
    assert d1.policy_version == POLICY_ENGINE_VERSION

    # Naive timestamp rejected
    naive = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=target,
        now=datetime(2026, 12, 20, 12, 0, 0),
    )
    assert naive.outcome is PolicyOutcome.DENY
    assert naive.reason_codes == (PolicyReasonCode.POLICY_INPUT_INVALID,)

    # Unexpected internal exception fails closed with zero secret leakage
    def _boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("INTERNAL_SQL_SECRET_STACK")

    monkeypatch.setattr(evaluator, "_evaluate_inner", _boom)
    failed = evaluator.evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=target,
        now=NOW,
    )
    assert failed.outcome is PolicyOutcome.DENY
    assert failed.allows_execution is False
    assert failed.reason_codes == (PolicyReasonCode.POLICY_EVALUATION_ERROR,)
    assert "INTERNAL_SQL_SECRET_STACK" not in failed.explanation
