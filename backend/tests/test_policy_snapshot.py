"""Unit tests for canonical policy snapshot serialization, hashing, and verification."""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import pytest

from app.core.exceptions import ValidationAppError
from app.domain.dns_policy import (
    DNSFamilyQueryStatus,
    DNSRecordType,
    DNSValidationStatus,
    RawAddressAnswer,
    RawCNAMEHop,
    evaluate_dns_resolution,
)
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
    PolicyDecision,
    PolicyOutcome,
    PolicyReasonCode,
    ScopeExclusionRecord,
)
from app.domain.policy_snapshot import (
    DEFAULT_SCHEMA_VALIDATORS,
    SNAPSHOT_SCHEMA_VERSION_CURRENT,
    SnapshotVerificationStatus,
    build_snapshot_payload,
    canonicalize_snapshot_payload,
    compute_snapshot_sha256,
    verify_policy_snapshot,
)
from app.services.engagement_policy.evaluator import EngagementPolicyEvaluator

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
MONO = 20_000.0
ENG_ID = str(uuid4())
TGT_ID = str(uuid4())
SNAP_ID = str(uuid4())


def _sample_fixtures() -> tuple[
    EngagementRecord,
    TargetRecord,
    list[AuthorizationRecord],
    list[TargetRecord],
    list[ScopeExclusionRecord],
    PolicyDecision,
]:
    eng = EngagementRecord(
        id=ENG_ID,
        name="Snapshot Eng",
        description=None,
        status=EngagementStatus.ACTIVE,
        created_at=NOW - timedelta(days=2),
        updated_at=NOW - timedelta(days=1),
        allow_private_targets=False,
        redirect_policy=RedirectPolicy.DENY,
    )
    t1 = TargetRecord(
        id=TGT_ID,
        engagement_id=ENG_ID,
        name="Primary Host",
        target_type=TargetType.HOSTNAME,
        value="app.example.com",
        description=None,
        created_at=NOW - timedelta(days=1),
        updated_at=NOW - timedelta(days=1),
    )
    t2 = TargetRecord(
        id=str(uuid4()),
        engagement_id=ENG_ID,
        name="Secondary IP",
        target_type=TargetType.IP,
        value="93.184.216.34",
        description=None,
        created_at=NOW - timedelta(days=1),
        updated_at=NOW - timedelta(days=1),
    )
    auth = AuthorizationRecord(
        id=str(uuid4()),
        engagement_id=ENG_ID,
        authorization_reference="SOW-3B4-001",
        authorized_by="CISO Office",
        valid_from=NOW - timedelta(hours=2),
        valid_until=NOW + timedelta(hours=4),
        notes="SECRET_AUTH_NOTES_MUST_NOT_APPEAR_IN_SNAPSHOT",
        created_at=NOW - timedelta(days=1),
        updated_at=NOW - timedelta(days=1),
        revoked_at=None,
    )
    excl = ScopeExclusionRecord(
        id=str(uuid4()),
        engagement_id=ENG_ID,
        exclusion_type=TargetType.HOSTNAME,
        submitted_value="admin.example.com",
        canonical_value="admin.example.com",
        include_subdomains=True,
        description="Excluded",
        created_at=NOW - timedelta(hours=5),
        updated_at=NOW - timedelta(hours=5),
    )
    decision = EngagementPolicyEvaluator().evaluate(
        engagement_id=ENG_ID,
        engagement=eng,
        authorizations=[auth],
        target=t1,
        targets=[t1, t2],
        exclusions=[excl],
        now=NOW,
        decision_id="fixed-decision-id",
    )
    return eng, t1, [auth], [t1, t2], [excl], decision


def test_canonical_serialization_determinism_key_order_array_order_and_rejections() -> None:
    eng, t1, auths, targets, excls, decision = _sample_fixtures()
    dns_res = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TGT_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 45, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO,
        resolver_version="dnspython-1.0.0",
    )

    p1 = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=dns_res,
        captured_at=NOW,
    )
    # Reversed non-semantic input arrays MUST produce byte-identical canonical JSON & SHA-256
    p2 = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=list(reversed(auths)),
        inclusion_targets=list(reversed(targets)),
        exclusions=list(reversed(excls)),
        decision=decision,
        dns_validation=dns_res,
        captured_at=NOW,
    )
    b1 = canonicalize_snapshot_payload(p1)
    b2 = canonicalize_snapshot_payload(p2)
    assert b1 == b2
    assert compute_snapshot_sha256(b1) == compute_snapshot_sha256(b2)
    assert b"SECRET_AUTH_NOTES_MUST_NOT_APPEAR_IN_SNAPSHOT" not in b1

    # Different object key insertion order produces identical canonical bytes & digest
    reordered = {k: p1[k] for k in reversed(list(p1.keys()))}
    assert canonicalize_snapshot_payload(reordered) == b1

    # Unicode is deterministic UTF-8
    u_bytes = canonicalize_snapshot_payload({"label": "café-東京"})
    assert u_bytes == '{"label":"café-東京"}'.encode()

    # NaN, Infinity, and unsupported Python objects rejected
    for bad_payload in (
        {"x": math.nan},
        {"x": math.inf},
        {"x": -math.inf},
        {"x": object()},
        {"x": {1, 2, 3}},
        {"x": NOW},
    ):
        with pytest.raises(ValidationAppError):
            canonicalize_snapshot_payload(bad_payload)


def test_snapshot_integrity_verification_statuses_and_tamper_detection() -> None:
    eng, t1, auths, targets, excls, decision = _sample_fixtures()
    payload = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=None,  # explicit not_applicable DNS context
        captured_at=NOW,
    )
    assert payload["dns_context"]["applicable"] is False
    assert payload["dns_context"]["status"] == "not_applicable"
    assert payload["policy_decision"]["allows_execution"] is False

    canonical_bytes = canonicalize_snapshot_payload(payload)
    digest = compute_snapshot_sha256(canonical_bytes)

    # 1. Valid snapshot verifies cleanly (allows_execution remains False)
    ok = verify_policy_snapshot(canonical_bytes, digest)
    assert ok.status is SnapshotVerificationStatus.VALID
    assert ok.is_integrity_valid is True
    assert ok.is_current_policy_version is True
    assert ok.allows_execution is False
    assert ok.computed_sha256 == digest

    # 2. Tampered payload -> HASH_MISMATCH
    tampered = dict(payload)
    tampered["engagement"] = {**payload["engagement"], "allow_private_targets": True}
    tampered_bytes = canonicalize_snapshot_payload(tampered)
    r_tamper = verify_policy_snapshot(tampered_bytes, digest)
    assert r_tamper.status is SnapshotVerificationStatus.HASH_MISMATCH
    assert r_tamper.is_integrity_valid is False
    assert r_tamper.allows_execution is False

    # 3. Tampered digest -> HASH_MISMATCH
    wrong_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
    assert verify_policy_snapshot(canonical_bytes, wrong_digest).status is (
        SnapshotVerificationStatus.HASH_MISMATCH
    )

    # 4. Empty / malformed digest -> INVALID_CONTENT
    for bad_hash in ("", "not-a-sha256", "ABCD" * 16):
        assert verify_policy_snapshot(canonical_bytes, bad_hash).status is (
            SnapshotVerificationStatus.INVALID_CONTENT
        )

    # 5. Malformed JSON and NaN literal -> INVALID_CONTENT
    assert verify_policy_snapshot("{broken json", digest).status is (
        SnapshotVerificationStatus.INVALID_CONTENT
    )
    assert verify_policy_snapshot('{"schema_version":"1.0","x":NaN}', digest).status is (
        SnapshotVerificationStatus.INVALID_CONTENT
    )

    # 6. Missing schema_version -> INVALID_SCHEMA; missing required field -> INVALID_CONTENT
    no_schema = {k: v for k, v in payload.items() if k != "schema_version"}
    assert (
        verify_policy_snapshot(canonicalize_snapshot_payload(no_schema), digest).status
        is SnapshotVerificationStatus.INVALID_SCHEMA
    )

    missing_target = {k: v for k, v in payload.items() if k != "target"}
    assert (
        verify_policy_snapshot(canonicalize_snapshot_payload(missing_target), digest).status
        is SnapshotVerificationStatus.INVALID_CONTENT
    )

    # 7. Unsupported future schema version -> UNSUPPORTED_SCHEMA_VERSION
    future = {**payload, "schema_version": "99.0"}
    future_bytes = canonicalize_snapshot_payload(future)
    assert (
        verify_policy_snapshot(future_bytes, compute_snapshot_sha256(future_bytes)).status
        is SnapshotVerificationStatus.UNSUPPORTED_SCHEMA_VERSION
    )

    # 8. Unknown policy engine version -> UNSUPPORTED_POLICY_VERSION
    unknown_pol = {
        **payload,
        "policy_decision": {**payload["policy_decision"], "policy_engine_version": "99.9"},
    }
    unknown_bytes = canonicalize_snapshot_payload(unknown_pol)
    assert (
        verify_policy_snapshot(unknown_bytes, compute_snapshot_sha256(unknown_bytes)).status
        is SnapshotVerificationStatus.UNSUPPORTED_POLICY_VERSION
    )


def test_historical_schema_and_stale_policy_version_compatibility() -> None:
    eng, t1, auths, targets, excls, decision = _sample_fixtures()
    payload = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=None,
        captured_at=NOW,
    )

    # 1. Historical known policy engine version ("3b.1" vs current "3b.2") -> STALE_POLICY_VERSION
    older_pol = {
        **payload,
        "policy_decision": {**payload["policy_decision"], "policy_engine_version": "3b.1"},
    }
    older_bytes = canonicalize_snapshot_payload(older_pol)
    older_digest = compute_snapshot_sha256(older_bytes)
    res_stale = verify_policy_snapshot(older_bytes, older_digest)
    assert res_stale.status is SnapshotVerificationStatus.STALE_POLICY_VERSION
    assert res_stale.is_integrity_valid is True
    assert res_stale.is_current_policy_version is False
    assert res_stale.allows_execution is False
    assert res_stale.parsed_payload is not None
    # Verification MUST NOT mutate or upgrade stored historical content
    assert res_stale.parsed_payload["policy_decision"]["policy_engine_version"] == "3b.1"
    assert res_stale.computed_sha256 == older_digest

    # 2. Historical schema dispatched via explicit schema registry remains readable & non-executable
    def _validate_legacy_0_9(doc: dict[str, Any]) -> tuple[bool, str]:
        return ("snapshot_id" in doc and "policy_decision" in doc), "ok"

    legacy_doc = {
        "schema_version": "0.9",
        "snapshot_id": SNAP_ID,
        "policy_decision": {
            "policy_engine_version": POLICY_ENGINE_VERSION,
            "scope_matcher_version": "1.0.0",
            "address_classifier_version": "1.0.0",
            "dns_policy_version": None,
        },
    }
    legacy_bytes = canonicalize_snapshot_payload(legacy_doc)
    legacy_digest = compute_snapshot_sha256(legacy_bytes)
    res_legacy = verify_policy_snapshot(
        legacy_bytes,
        legacy_digest,
        schema_validators={**DEFAULT_SCHEMA_VALIDATORS, "0.9": _validate_legacy_0_9},
    )
    assert res_legacy.status is SnapshotVerificationStatus.STALE_POLICY_VERSION
    assert res_legacy.schema_version == "0.9"
    assert res_legacy.is_current_policy_version is False
    assert res_legacy.allows_execution is False
    assert SNAPSHOT_SCHEMA_VERSION_CURRENT == "1.0"
    assert PolicyCheckpoint.ASSESSMENT_CREATE.value == "assessment_create"
    assert PolicyOutcome.ALLOW.value == "allow"
    assert PolicyReasonCode.SCOPE_MATCHED_OFFLINE.value == "SCOPE_MATCHED_OFFLINE"
    assert json.loads(legacy_bytes.decode("utf-8"))["schema_version"] == "0.9"


def test_m1_duplicate_json_keys_and_non_canonical_bytes_fail_closed() -> None:
    """M-1: Reject duplicate keys at any depth and non-canonical stored JSON bytes."""
    eng, t1, auths, targets, excls, decision = _sample_fixtures()
    payload = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=None,
        captured_at=NOW,
    )
    canonical_bytes = canonicalize_snapshot_payload(payload)
    canonical_text = canonical_bytes.decode("utf-8")
    digest = compute_snapshot_sha256(canonical_bytes)

    # 1. Duplicate top-level key -> INVALID_CONTENT (even if digest matches normalized form)
    dup_top = '{"schema_version":"1.0",' + canonical_text[1:]
    assert verify_policy_snapshot(dup_top, digest).status is (
        SnapshotVerificationStatus.INVALID_CONTENT
    )

    # 2. Duplicate nested key attempting to override allows_execution -> INVALID_CONTENT
    dup_nested = canonical_text.replace(
        '"allows_execution":false',
        '"allows_execution":true,"allows_execution":false',
        1,
    )
    assert verify_policy_snapshot(dup_nested, digest).status is (
        SnapshotVerificationStatus.INVALID_CONTENT
    )

    # 3. Duplicate key inside array-contained object -> INVALID_CONTENT
    dup_array_obj = canonical_text.replace(
        '"canonical_value":"admin.example.com"',
        '"canonical_value":"other.example.com","canonical_value":"admin.example.com"',
        1,
    )
    assert verify_policy_snapshot(dup_array_obj, digest).status is (
        SnapshotVerificationStatus.INVALID_CONTENT
    )

    # 4. Non-canonical stored JSON (extra whitespace) -> HASH_MISMATCH
    pretty_text = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False)
    assert verify_policy_snapshot(pretty_text, digest).status is (
        SnapshotVerificationStatus.HASH_MISMATCH
    )
    # Even if digest were computed over the pretty bytes themselves, non-canonical bytes fail closed
    pretty_digest = compute_snapshot_sha256(pretty_text.encode("utf-8"))
    assert verify_policy_snapshot(pretty_text, pretty_digest).status is (
        SnapshotVerificationStatus.HASH_MISMATCH
    )

    # 5. Non-canonical key ordering -> HASH_MISMATCH
    reversed_keys = {k: payload[k] for k in reversed(list(payload.keys()))}
    unsorted_text = json.dumps(reversed_keys, sort_keys=False, separators=(",", ":"))
    assert verify_policy_snapshot(unsorted_text, digest).status is (
        SnapshotVerificationStatus.HASH_MISMATCH
    )

    # 6. Alternative Unicode escape (\u00e9 vs literal é) -> HASH_MISMATCH
    eng_u = EngagementRecord(
        id=ENG_ID,
        name="Eng",
        description=None,
        status=EngagementStatus.ACTIVE,
        created_at=NOW - timedelta(days=2),
        updated_at=NOW - timedelta(days=1),
        allow_private_targets=False,
        redirect_policy=RedirectPolicy.DENY,
    )
    auth_u = AuthorizationRecord(
        id=auths[0].id,
        engagement_id=ENG_ID,
        authorization_reference="SOW-café",
        authorized_by="CISO",
        valid_from=NOW - timedelta(hours=2),
        valid_until=NOW + timedelta(hours=4),
        notes=None,
        created_at=NOW - timedelta(days=1),
        updated_at=NOW - timedelta(days=1),
        revoked_at=None,
    )
    payload_u = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng_u,
        target=t1,
        authorizations=[auth_u],
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=None,
        captured_at=NOW,
    )
    bytes_u = canonicalize_snapshot_payload(payload_u)
    digest_u = compute_snapshot_sha256(bytes_u)
    ascii_escaped = json.dumps(payload_u, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    assert r"\u00e9" in ascii_escaped
    assert verify_policy_snapshot(ascii_escaped, digest_u).status is (
        SnapshotVerificationStatus.HASH_MISMATCH
    )


def test_l2_timestamp_timezone_and_dns_context_schema_validation() -> None:
    """L-2: Enforce timezone-aware timestamps and complete v1.0 dns_context schema."""
    eng, t1, auths, targets, excls, decision = _sample_fixtures()

    # 1. Non-UTC explicit offset normalizes identically to equivalent UTC instant
    plus_two = timezone(timedelta(hours=2))
    now_plus_two = NOW.astimezone(plus_two)
    p_utc = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=None,
        captured_at=NOW,
    )
    p_offset = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=None,
        captured_at=now_plus_two,
    )
    assert canonicalize_snapshot_payload(p_utc) == canonicalize_snapshot_payload(p_offset)

    # 2. Naive timestamps rejected during verification (captured_at, evaluated_at, auth records)
    def _verify_mutated(mutated: dict[str, Any]) -> SnapshotVerificationStatus:
        b = canonicalize_snapshot_payload(mutated)
        return verify_policy_snapshot(b, compute_snapshot_sha256(b)).status

    naive_captured = {**p_utc, "captured_at": "2026-12-20T12:00:00"}
    assert _verify_mutated(naive_captured) is SnapshotVerificationStatus.INVALID_CONTENT

    bad_captured = {**p_utc, "captured_at": "not-a-timestamp"}
    assert _verify_mutated(bad_captured) is SnapshotVerificationStatus.INVALID_CONTENT

    naive_eval = {
        **p_utc,
        "policy_decision": {**p_utc["policy_decision"], "evaluated_at": "2026-12-20T12:00:00"},
    }
    assert _verify_mutated(naive_eval) is SnapshotVerificationStatus.INVALID_CONTENT

    naive_auth = {
        **p_utc,
        "authorization_context": {
            **p_utc["authorization_context"],
            "records": [
                {
                    **p_utc["authorization_context"]["records"][0],
                    "valid_from": "2026-12-20T10:00:00",
                }
            ],
        },
    }
    assert _verify_mutated(naive_auth) is SnapshotVerificationStatus.INVALID_CONTENT

    # Explicit non-UTC offset in stored payload is timezone-aware and accepted
    offset_captured = {**p_utc, "captured_at": "2026-12-20T14:00:00+02:00"}
    assert _verify_mutated(offset_captured) is SnapshotVerificationStatus.VALID

    # 3. dns_context with applicable=False rejects fabricated pins/status or integer 0
    bad_dns_int = {**p_utc, "dns_context": {**p_utc["dns_context"], "applicable": 0}}
    assert _verify_mutated(bad_dns_int) is SnapshotVerificationStatus.INVALID_CONTENT

    bad_dns_pins = {
        **p_utc,
        "dns_context": {
            **p_utc["dns_context"],
            "applicable": False,
            "pinned_destinations": [{"pinned_ip": "93.184.216.34"}],
        },
    }
    assert _verify_mutated(bad_dns_pins) is SnapshotVerificationStatus.INVALID_CONTENT

    bad_dns_status = {
        **p_utc,
        "dns_context": {**p_utc["dns_context"], "applicable": False, "status": "valid"},
    }
    assert _verify_mutated(bad_dns_status) is SnapshotVerificationStatus.INVALID_CONTENT

    # 4. dns_context with applicable=True validates status, metadata, timestamps, pins, TTL
    dns_valid = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TGT_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 45, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO,
        resolver_version="dnspython-1.0.0",
    )
    p_dns = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=dns_valid,
        captured_at=NOW,
    )
    assert _verify_mutated(p_dns) is SnapshotVerificationStatus.VALID

    # applicable=True with status="valid" but empty pins -> INVALID_CONTENT
    empty_pins = {**p_dns, "dns_context": {**p_dns["dns_context"], "pinned_destinations": []}}
    assert _verify_mutated(empty_pins) is SnapshotVerificationStatus.INVALID_CONTENT

    # applicable=True with status="invalid" but non-empty pins -> INVALID_CONTENT
    invalid_with_pins = {
        **p_dns,
        "dns_context": {**p_dns["dns_context"], "status": DNSValidationStatus.INVALID.value},
    }
    assert _verify_mutated(invalid_with_pins) is SnapshotVerificationStatus.INVALID_CONTENT

    # applicable=True with naive resolved_at -> INVALID_CONTENT
    naive_dns_ts = {
        **p_dns,
        "dns_context": {**p_dns["dns_context"], "resolved_at": "2026-12-20T12:00:00"},
    }
    assert _verify_mutated(naive_dns_ts) is SnapshotVerificationStatus.INVALID_CONTENT

    # applicable=True with unknown status -> INVALID_CONTENT
    unknown_dns_status = {
        **p_dns,
        "dns_context": {**p_dns["dns_context"], "status": "bogus_status"},
    }
    assert _verify_mutated(unknown_dns_status) is SnapshotVerificationStatus.INVALID_CONTENT

    # applicable=True with missing required metadata -> INVALID_CONTENT
    missing_resolver = {
        **p_dns,
        "dns_context": {**p_dns["dns_context"], "resolver_version": ""},
    }
    assert _verify_mutated(missing_resolver) is SnapshotVerificationStatus.INVALID_CONTENT

    # applicable=True with valid non-VALID status (failed_closed, empty pins) -> VALID
    fc_dns = {
        **p_dns,
        "dns_context": {
            **p_dns["dns_context"],
            "status": DNSValidationStatus.FAILED_CLOSED.value,
            "pinned_destinations": [],
            "effective_ttl_seconds": None,
            "expires_at": None,
        },
    }
    assert _verify_mutated(fc_dns) is SnapshotVerificationStatus.VALID


def test_3b51_cross_section_dns_versions_nested_collections_and_expiry_arithmetic() -> None:
    """Phase 3B.5.1 (A, B, C): cross-section DNS versions, nested entries, expiry arithmetic."""
    eng, t1, auths, targets, excls, decision = _sample_fixtures()
    dns_valid = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TGT_ID,
        authorized_hostname="app.example.com",
        cname_hops=[RawCNAMEHop(alias="app.example.com", target="edge.example.net", ttl=45)],
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 45, "edge.example.net")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO,
        resolver_version="dnspython-1.0.0",
    )
    p_dns = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=dns_valid,
        captured_at=NOW,
    )
    p_nodns = build_snapshot_payload(
        snapshot_id=SNAP_ID,
        engagement=eng,
        target=t1,
        authorizations=auths,
        inclusion_targets=targets,
        exclusions=excls,
        decision=decision,
        dns_validation=None,
        captured_at=NOW,
    )

    def _verify_mutated(mutated: dict[str, Any]) -> SnapshotVerificationStatus:
        b = canonicalize_snapshot_payload(mutated)
        return verify_policy_snapshot(b, compute_snapshot_sha256(b)).status

    # Baseline valid snapshots pass (with CNAME chain + pins + resolved addresses)
    assert _verify_mutated(p_dns) is SnapshotVerificationStatus.VALID
    assert _verify_mutated(p_nodns) is SnapshotVerificationStatus.VALID

    # A1. DNS policy-version mismatch between dns_context and policy_decision -> INVALID_CONTENT
    pol_ver_mismatch = {
        **p_dns,
        "policy_decision": {**p_dns["policy_decision"], "dns_policy_version": "0.9.0"},
    }
    assert _verify_mutated(pol_ver_mismatch) is SnapshotVerificationStatus.INVALID_CONTENT

    # A2. Resolver-version mismatch between dns_context and policy_decision -> INVALID_CONTENT
    res_ver_mismatch = {
        **p_dns,
        "policy_decision": {**p_dns["policy_decision"], "resolver_version": "other-resolver"},
    }
    assert _verify_mutated(res_ver_mismatch) is SnapshotVerificationStatus.INVALID_CONTENT

    # A3. Non-applicable dns_context with non-null decision DNS versions -> INVALID_CONTENT
    nodns_with_pol_ver = {
        **p_nodns,
        "policy_decision": {**p_nodns["policy_decision"], "dns_policy_version": "1.0.0"},
    }
    assert _verify_mutated(nodns_with_pol_ver) is SnapshotVerificationStatus.INVALID_CONTENT
    nodns_with_res_ver = {
        **p_nodns,
        "policy_decision": {**p_nodns["policy_decision"], "resolver_version": "dnspython-1.0.0"},
    }
    assert _verify_mutated(nodns_with_res_ver) is SnapshotVerificationStatus.INVALID_CONTENT

    # B1. Malformed pinned_destinations (bad IP, wrong family, wrong host, duplicate pin)
    pin0 = p_dns["dns_context"]["pinned_destinations"][0]
    for bad_pin in (
        {**pin0, "pinned_ip": "not-an-ip"},
        {**pin0, "address_family": "ipv6"},  # family disagrees with IPv4
        {**pin0, "hostname": "other.example.com"},
        {**pin0, "hostname": "APP.EXAMPLE.COM"},  # non-canonical
    ):
        mut = {**p_dns, "dns_context": {**p_dns["dns_context"], "pinned_destinations": [bad_pin]}}
        assert _verify_mutated(mut) is SnapshotVerificationStatus.INVALID_CONTENT
    dup_pins = {
        **p_dns,
        "dns_context": {**p_dns["dns_context"], "pinned_destinations": [pin0, pin0]},
    }
    assert _verify_mutated(dup_pins) is SnapshotVerificationStatus.INVALID_CONTENT

    # B2. Invalid resolved_addresses (bad IP, A/IPv6 family mismatch, zero TTL, mapped A)
    addr0 = p_dns["dns_context"]["resolved_addresses"][0]
    for bad_addr in (
        {**addr0, "ip": "999.999.999.999"},
        {**addr0, "address_family": "ipv6"},
        {**addr0, "record_type": "AAAA", "was_ipv4_mapped": False},
        {**addr0, "was_ipv4_mapped": True},  # A record cannot be ipv4-mapped
        {**addr0, "raw_ttl": 0},
    ):
        mut = {**p_dns, "dns_context": {**p_dns["dns_context"], "resolved_addresses": [bad_addr]}}
        assert _verify_mutated(mut) is SnapshotVerificationStatus.INVALID_CONTENT

    # B3. Malformed cname_chain (non-canonical, self-reference, zero TTL, missing key)
    hop0 = p_dns["dns_context"]["cname_chain"][0]
    for bad_hop in (
        {**hop0, "alias": "APP.EXAMPLE.COM"},
        {**hop0, "target": hop0["alias"]},
        {**hop0, "ttl": 0},
        {"alias": hop0["alias"], "target": hop0["target"]},
    ):
        mut = {**p_dns, "dns_context": {**p_dns["dns_context"], "cname_chain": [bad_hop]}}
        assert _verify_mutated(mut) is SnapshotVerificationStatus.INVALID_CONTENT

    # B4. Invalid inclusion_targets (non-canonical value, invalid type, bad UUID)
    inc0 = p_nodns["scope_context"]["inclusion_targets"][0]
    for bad_inc in (
        {**inc0, "canonical_value": "APP.EXAMPLE.COM"},
        {**inc0, "target_type": "unknown"},
        {**inc0, "id": "not-a-uuid"},
    ):
        mut = {
            **p_nodns,
            "scope_context": {**p_nodns["scope_context"], "inclusion_targets": [bad_inc]},
        }
        assert _verify_mutated(mut) is SnapshotVerificationStatus.INVALID_CONTENT

    # B5. Invalid exclusions (include_subdomains=True on IP, non-canonical, int bool)
    exc0 = p_nodns["scope_context"]["exclusions"][0]
    for bad_exc in (
        {
            **exc0,
            "exclusion_type": "ip",
            "canonical_value": "93.184.216.34",
            "include_subdomains": True,
        },
        {**exc0, "canonical_value": "ADMIN.EXAMPLE.COM"},
        {**exc0, "include_subdomains": 1},
    ):
        mut = {
            **p_nodns,
            "scope_context": {**p_nodns["scope_context"], "exclusions": [bad_exc]},
        }
        assert _verify_mutated(mut) is SnapshotVerificationStatus.INVALID_CONTENT

    # C1. Invalid DNS expiry arithmetic (expires_at != resolved_at + effective_ttl_seconds)
    wrong_expiry = (NOW + timedelta(seconds=99)).isoformat()
    bad_exp_ctx = {
        **p_dns,
        "dns_context": {
            **p_dns["dns_context"],
            "expires_at": wrong_expiry,
            "pinned_destinations": [{**pin0, "expires_at": wrong_expiry}],
        },
    }
    assert _verify_mutated(bad_exp_ctx) is SnapshotVerificationStatus.INVALID_CONTENT

    # C2. Monotonic diagnostic value is strictly diagnostic, never an operational deadline:
    # verify_policy_snapshot returns allows_execution=False regardless of monotonic_expires_at.
    huge_mono = {
        **p_dns,
        "dns_context": {**p_dns["dns_context"], "monotonic_expires_at_diagnostic": 1e12},
    }
    res_mono = verify_policy_snapshot(
        canonicalize_snapshot_payload(huge_mono),
        compute_snapshot_sha256(canonicalize_snapshot_payload(huge_mono)),
    )
    assert res_mono.status is SnapshotVerificationStatus.VALID
    assert res_mono.allows_execution is False
