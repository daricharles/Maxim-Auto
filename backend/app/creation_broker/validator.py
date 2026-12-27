"""Broker-side acceptance of signed records (ADR-020 §6.5).

Pure decisions over data. The order is fixed: peer, signature and schema, boot id
(before any expiry logic), expiry, class gate, binding, deadline, slot policy,
live facts, then durable consumption last, so a rejected record never burns a
nonce and an accepted one is consumed before the caller acts on it.
"""

from __future__ import annotations

from dataclasses import dataclass

from pydantic import ValidationError

from app.creation_broker.host_class import BOUNDARY_ATTESTED
from app.creation_broker.policy import BrokerPolicy, slot_policy_reason
from app.creation_broker.records import LaunchRecord, ProvisionRecord, ProvisionRequest
from app.creation_broker.replay_store import (
    ReplayError,
    ReplayStore,
    ReplayStoreUnavailable,
)
from app.creation_broker.signing import RecordVerifier, SignatureError, SignedRecord


@dataclass(frozen=True)
class BrokerFacts:
    """Live facts the broker observes itself; never taken from a request."""

    boot_id: str
    now_ms: int
    peer_is_backend: bool
    reaper_ready: bool
    stop_latch_clear: bool
    daemon_id: str
    attestation_ok: bool
    # The c0 host-class record as the broker itself reads it now (ADR-018 §5); deny by default.
    host_boundary: str = "none"
    host_class_digest: str = ""


@dataclass(frozen=True)
class Decision:
    accepted: bool
    reason: str | None = None

    @staticmethod
    def ok() -> Decision:
        return Decision(True)

    @staticmethod
    def deny(reason: str) -> Decision:
        return Decision(False, reason)


def _live_reason(facts: BrokerFacts) -> str | None:
    if not facts.reaper_ready:
        return "reaper_not_ready"
    if not facts.stop_latch_clear:
        return "stop_latch_set"
    if not facts.attestation_ok:
        return "attestation_not_ok"
    if facts.host_boundary != BOUNDARY_ATTESTED or not facts.host_class_digest:
        return "host_boundary_unavailable"
    return None


def _time_reason(
    record: ProvisionRecord | LaunchRecord, facts: BrokerFacts, validity_ms: int, skew_ms: int
) -> str | None:
    if record.boot_id != facts.boot_id:
        return "boot_mismatch"
    if record.expires_at <= facts.now_ms:
        return "expired"
    if record.issued_at > facts.now_ms + skew_ms:
        return "issued_in_future"
    if record.expires_at - record.issued_at > validity_ms:
        return "validity_too_long"
    return None


def accept_provision(
    signed: SignedRecord,
    request_json: str,
    *,
    verifier: RecordVerifier,
    policy: BrokerPolicy,
    facts: BrokerFacts,
    store: ReplayStore,
) -> Decision:
    """Authorizes ``prepare_execution`` for exactly this request, once."""
    if not facts.peer_is_backend:
        return Decision.deny("peer_not_backend")
    try:
        record = verifier.verify(signed, ProvisionRecord, "provision")
    except SignatureError:
        return Decision.deny("signature_invalid")
    try:
        request = ProvisionRequest.model_validate_json(request_json)
    except ValidationError:
        return Decision.deny("request_schema_invalid")

    reason = _time_reason(record, facts, policy.provision_validity_ms, policy.clock_skew_ms)
    if reason:
        return Decision.deny(reason)
    if request.boot_id != facts.boot_id:
        return Decision.deny("boot_mismatch")

    if not policy.real_enabled:
        return Decision.deny("class_disabled")
    if not policy.controls_hash or record.controls_hash != policy.controls_hash:
        return Decision.deny("controls_not_covered")

    if (
        record.request_hash != request.request_hash()
        or record.execution_id != request.execution_id
        or record.execution_class != request.execution_class
        or record.deployment_fingerprint != request.deployment_fingerprint
        or record.controls_hash != request.controls_hash
        or record.lifetime_deadline != request.lifetime_deadline
    ):
        return Decision.deny("request_binding_mismatch")

    if record.lifetime_deadline <= facts.now_ms:
        return Decision.deny("deadline_passed")
    if record.lifetime_deadline > facts.now_ms + policy.max_lifetime_ms:
        return Decision.deny("deadline_too_far")
    if record.expires_at > record.lifetime_deadline:
        return Decision.deny("record_outlives_deadline")

    reason = slot_policy_reason(request, policy)
    if reason:
        return Decision.deny(reason)

    reason = _live_reason(facts)
    if reason:
        return Decision.deny(reason)
    if request.daemon_id != facts.daemon_id:
        return Decision.deny("daemon_mismatch")

    try:
        if not store.ready():
            return Decision.deny("replay_state_unavailable")
        store.consume_provision(
            execution_id=record.execution_id,
            nonce=record.nonce,
            boot_id=record.boot_id,
            request_hash=record.request_hash,
            provision_record_hash=record.digest(),
        )
    except ReplayError as exc:
        return Decision.deny(exc.reason)
    except ReplayStoreUnavailable:
        return Decision.deny("replay_state_unavailable")
    return Decision.ok()


def accept_launch_binding(
    signed: SignedRecord,
    *,
    verifier: RecordVerifier,
    policy: BrokerPolicy,
    facts: BrokerFacts,
    store: ReplayStore,
) -> tuple[Decision, LaunchRecord | None]:
    """Checks and durably consumes a launch record's binding.

    Incomplete by design: the broker must still re-inspect the created objects and
    re-verify runtime-directory entries against ``final_spec_hash`` before it
    starts anything (§6.5). That needs the daemon and the reaper, which are not
    part of this slice, so real execution remains unavailable.
    """
    if not facts.peer_is_backend:
        return Decision.deny("peer_not_backend"), None
    try:
        record = verifier.verify(signed, LaunchRecord, "launch")
    except SignatureError:
        return Decision.deny("signature_invalid"), None
    reason = _time_reason(record, facts, policy.launch_validity_ms, policy.clock_skew_ms)
    if reason:
        return Decision.deny(reason), None
    if not policy.real_enabled:
        return Decision.deny("class_disabled"), None
    if not policy.controls_hash or record.controls_hash != policy.controls_hash:
        return Decision.deny("controls_not_covered"), None
    if record.lifetime_deadline <= facts.now_ms:
        return Decision.deny("deadline_passed"), None
    if record.expires_at > record.lifetime_deadline:
        return Decision.deny("record_outlives_deadline"), None
    reason = _live_reason(facts)
    if reason:
        return Decision.deny(reason), None
    try:
        if not store.ready():
            return Decision.deny("replay_state_unavailable"), None
        store.consume_launch(
            execution_id=record.execution_id,
            nonce=record.nonce,
            boot_id=record.boot_id,
            provision_record_hash=record.provision_record_hash,
            receipt_hash=record.provision_receipt_hash,
        )
    except ReplayError as exc:
        return Decision.deny(exc.reason), None
    except ReplayStoreUnavailable:
        return Decision.deny("replay_state_unavailable"), None
    return Decision.ok(), record
