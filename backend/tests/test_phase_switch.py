"""Phase-switch core (spec B.10): fake nft driver, fake clock, no host."""

from __future__ import annotations

import json
import struct
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.creation_broker.signing import RecordSigner, RecordVerifier, public_key_bytes
from app.keytool.tool import KEY_DOMAINS
from app.phase_switch.core import REASONS, PhaseConfig, PhaseSwitch, encode_frame
from app.phase_switch.models import (
    ATTESTATION_DOMAIN,
    PHASE_ACK_DOMAIN,
    PHASE_REQUEST_DOMAIN,
    NoAssessmentAttestation,
    PhaseAck,
    PhaseRequest,
    issue_attestation,
    issue_request,
)
from app.phase_switch.nft import MatchKey, digest, render_ruleset
from app.reaper.models import NO_ASSESSMENT_DOMAIN, SIGNING_DOMAIN
from tests.phase_helpers import (
    BROKER_UID,
    DAEMON,
    EPOCH,
    EXEC,
    EXEC2,
    INSTALL,
    MATCH,
    SEC,
    Rig,
)


@pytest.fixture
def rig() -> Rig:
    r = Rig()
    r.past_holdoff()
    return r


# -- domains and keys ----------


def test_domains_are_distinct_and_the_attestation_domain_is_the_decided_one() -> None:
    domains = {PHASE_REQUEST_DOMAIN, ATTESTATION_DOMAIN, PHASE_ACK_DOMAIN, SIGNING_DOMAIN}
    assert len(domains) == 4
    assert (
        ATTESTATION_DOMAIN == NO_ASSESSMENT_DOMAIN == b"cybersentinel.reaper-no-assessment.v1\x00"
    )
    assert PHASE_REQUEST_DOMAIN == b"cybersentinel.phase-request.v1\x00"
    assert PHASE_ACK_DOMAIN == b"cybersentinel.phase-ack.v1\x00"


def test_keytool_pin_domains_match_the_constants() -> None:
    assert PHASE_REQUEST_DOMAIN.rstrip(b"\x00").decode() in KEY_DOMAINS["K2"]
    assert PHASE_ACK_DOMAIN.rstrip(b"\x00").decode() in KEY_DOMAINS["K4"]
    assert ATTESTATION_DOMAIN.rstrip(b"\x00").decode() in KEY_DOMAINS["K3"]


def test_issuers_refuse_the_wrong_domain_and_long_lifetimes(rig: Rig) -> None:
    common: dict[str, Any] = {"installation_id": INSTALL, "daemon_id": DAEMON}
    with pytest.raises(ValueError):
        issue_request(
            rig.att_signer, **common, execution_id=EXEC, verb="relax", issued_boot_id="b",
            now_boot_ns=0, request_seq=1, window_end_boot_ns=1,
        )  # fmt: skip
    with pytest.raises(ValueError):
        issue_attestation(
            rig.req_signer, **common, ledger_epoch=EPOCH, attestation_seq=1, issued_boot_id="b",
            now_boot_ns=0, ledger_head_hash="a" * 64,
        )  # fmt: skip
    with pytest.raises(ValueError):
        rig.request(ttl_ns=31 * SEC)
    with pytest.raises(ValueError):
        rig.attestation(ttl_ns=31 * SEC)


def test_an_attestation_never_verifies_as_a_request_and_the_reverse(rig: Rig) -> None:
    att, req = rig.attestation(), rig.request()
    assert rig.ps.relax(att, rig.attestation(), BROKER_UID).reason == "request_signature_invalid"
    assert rig.ps.relax(req, req, BROKER_UID).reason == "attestation_signature_invalid"
    # the K2 and K3 verifiers each know exactly one domain
    k2 = RecordVerifier(public_key_bytes(rig.k2.public_key()), PHASE_REQUEST_DOMAIN)
    from app.creation_broker.signing import SignatureError

    with pytest.raises(SignatureError):
        k2.verify(att, NoAssessmentAttestation, "no_assessment_attestation")


def test_same_key_in_the_wrong_domain_is_refused(rig: Rig) -> None:
    # K2 signing a request in the attestation domain, and K3 signing in the request domain
    bad_req = issue_request(
        RecordSigner(rig.k2, PHASE_REQUEST_DOMAIN), installation_id=INSTALL, daemon_id=DAEMON,
        execution_id=EXEC, verb="relax", issued_boot_id=rig.clock.boot_id,
        now_boot_ns=rig.clock.boot_ns(), request_seq=1, window_end_boot_ns=rig.clock.ns + SEC,
    )  # fmt: skip
    wrong = RecordSigner(rig.k2, SIGNING_DOMAIN).sign(
        PhaseRequest.model_validate_json(bad_req.record_json)
    )
    assert rig.ps.relax(wrong, rig.attestation(), BROKER_UID).reason == "request_signature_invalid"
    k3_as_req = RecordSigner(rig.k3, PHASE_REQUEST_DOMAIN).sign(
        PhaseRequest.model_validate_json(bad_req.record_json)
    )
    assert (
        rig.ps.relax(k3_as_req, rig.attestation(), BROKER_UID).reason == "request_signature_invalid"
    )
    assert rig.nft.mode == "deny_all"


def test_ack_is_signed_by_k4_in_its_own_domain(rig: Rig) -> None:
    res = rig.relax()
    assert res.status == "applied" and res.ack is not None
    ack = RecordVerifier(rig.k4_pub, PHASE_ACK_DOMAIN).verify(res.ack, PhaseAck, "phase_ack")
    assert ack.phase_applied == "build"
    assert ack.table_digest == digest(render_ruleset(MATCH, "relaxed"))
    from app.creation_broker.signing import SignatureError

    for dom in (PHASE_REQUEST_DOMAIN, ATTESTATION_DOMAIN):
        with pytest.raises(SignatureError):
            RecordVerifier(rig.k4_pub, dom).verify(res.ack, PhaseAck, "phase_ack")


# -- relax needs everything ----------


def test_relax_happy_path_and_ack_nonce(rig: Rig) -> None:
    req = rig.request()
    nonce = PhaseRequest.model_validate_json(req.record_json).nonce
    res = rig.ps.relax(req, rig.attestation(), BROKER_UID)
    assert res.status == "applied" and rig.nft.mode == "relaxed"
    assert res.ack is not None
    assert json.loads(res.ack.record_json)["request_nonce"] == nonce


def test_relax_needs_both_signatures(rig: Rig) -> None:
    assert rig.ps.relax(rig.request(), None, BROKER_UID).reason == "attestation_missing"
    assert rig.nft.mode == "deny_all"
    other = RecordSigner(Ed25519PrivateKey.generate(), ATTESTATION_DOMAIN)
    forged = issue_attestation(
        other, installation_id=INSTALL, ledger_epoch=EPOCH, daemon_id=DAEMON, attestation_seq=9,
        issued_boot_id=rig.clock.boot_id, now_boot_ns=rig.clock.ns, ledger_head_hash="a" * 64,
    )  # fmt: skip
    assert rig.ps.relax(rig.request(), forged, BROKER_UID).reason == "attestation_signature_invalid"
    forged_req = issue_request(
        RecordSigner(Ed25519PrivateKey.generate(), PHASE_REQUEST_DOMAIN),
        installation_id=INSTALL, daemon_id=DAEMON, execution_id=EXEC, verb="relax",
        issued_boot_id=rig.clock.boot_id, now_boot_ns=rig.clock.ns, request_seq=50,
        window_end_boot_ns=rig.clock.ns + SEC,
    )  # fmt: skip
    assert (
        rig.ps.relax(forged_req, rig.attestation(), BROKER_UID).reason
        == "request_signature_invalid"
    )
    assert rig.nft.mode == "deny_all" and rig.nft.applied.count("relaxed") == 0


def test_tampered_records_are_refused(rig: Rig) -> None:
    req = rig.request()
    bad = req.model_copy(update={"record_json": req.record_json.replace('"relax"', '"deny_all"')})
    assert rig.ps.relax(bad, rig.attestation(), BROKER_UID).reason == "request_signature_invalid"


def test_wrong_peer_and_wrong_verb(rig: Rig) -> None:
    assert rig.relax(uid=1).reason == "peer_uid_denied"
    assert (
        rig.ps.relax(rig.request("deny_all"), rig.attestation(), BROKER_UID).reason == "wrong_verb"
    )
    assert rig.nft.applied.count("relaxed") == 0


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"installation_id": "99999999-9999-4999-8999-999999999999"}, "binding_mismatch"),
        ({"issued_boot_id": "other-boot"}, "request_expired"),
        ({"window_end_boot_ns": 1}, "window_closed"),
    ],
)
def test_request_bindings_and_freshness(rig: Rig, over: dict[str, Any], reason: str) -> None:
    assert rig.relax(**over).reason == reason
    assert rig.nft.mode == "deny_all"


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"installation_id": "99999999-9999-4999-8999-999999999999"}, "binding_mismatch"),
        ({"daemon_id": "other-daemon"}, "binding_mismatch"),
        ({"ledger_epoch": "f" * 32}, "epoch_mismatch"),
        ({"issued_boot_id": "other-boot"}, "attestation_expired"),
    ],
)
def test_attestation_bindings_and_freshness(rig: Rig, over: dict[str, Any], reason: str) -> None:
    assert rig.ps.relax(rig.request(), rig.attestation(**over), BROKER_UID).reason == reason
    assert rig.nft.mode == "deny_all"


def test_expired_and_future_messages(rig: Rig) -> None:
    req, att = rig.request(), rig.attestation()
    rig.clock.advance(31 * SEC)
    assert rig.ps.relax(req, att, BROKER_UID).reason == "request_expired"
    req2 = rig.request()
    att2 = rig.attestation()
    rig.clock.advance(31 * SEC)
    assert rig.ps.relax(req2, rig.attestation(), BROKER_UID).reason == "request_expired"
    assert rig.ps.relax(rig.request(), att2, BROKER_UID).reason == "attestation_expired"


def test_no_pinned_epoch_refuses_relax() -> None:
    r = Rig()
    r.cfg = PhaseConfig(INSTALL, BROKER_UID, MATCH, accepted_epoch=None)
    r.ps = r.build()
    r.ps.start()
    r.past_holdoff()
    assert r.relax().reason == "epoch_mismatch"


def test_configured_daemon_pin() -> None:
    r = Rig(daemon_id="pinned-daemon")
    r.past_holdoff()
    assert r.relax().reason == "binding_mismatch"


# -- replay, sequence, restart ----------


def test_replay_and_sequence(rig: Rig) -> None:
    req, att = rig.request(), rig.attestation()
    assert rig.ps.relax(req, att, BROKER_UID).status == "applied"
    rig.ps.deny_all(None, BROKER_UID)
    assert rig.ps.relax(req, att, BROKER_UID).reason == "request_replayed"
    # a fresh nonce with an old request_seq / attestation_seq
    assert rig.ps.relax(rig.request(request_seq=1), rig.attestation(), BROKER_UID).reason == (
        "sequence_regressed"
    )
    assert rig.ps.relax(rig.request(), rig.attestation(attestation_seq=1), BROKER_UID).reason == (
        "sequence_regressed"
    )
    assert rig.nft.mode == "deny_all"


def test_nonce_is_not_consumed_by_an_early_refusal(rig: Rig) -> None:
    req = rig.request()
    assert rig.ps.relax(req, None, BROKER_UID).reason == "attestation_missing"
    assert rig.ps.relax(req, rig.attestation(), BROKER_UID).status == "applied"


def test_replay_cache_full_blocks_relax_but_never_deny_all(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.phase_switch.core as core

    monkeypatch.setattr(core, "REPLAY_CAPACITY", 1)
    assert rig.relax().status == "applied"
    rig.ps.deny_all(None, BROKER_UID)
    assert rig.relax().reason == "replay_cache_full"
    res = rig.ps.deny_all(rig.request("deny_all"), BROKER_UID)
    assert res.status == "applied" and res.ack is not None  # a full cache never blocks deny-all


def test_restart_clamps_for_30s_and_forgets_relaxed_state() -> None:
    r = Rig()
    r.past_holdoff()
    assert r.relax().status == "applied"
    r.restart()
    assert r.nft.mode == "deny_all"  # a restart always lands in deny-all
    assert r.relax().reason == "holdoff_after_restart"
    r.clock.advance(29 * SEC)
    assert r.relax().reason == "holdoff_after_restart"
    r.clock.advance(2 * SEC)
    assert r.relax().status == "applied"


def test_start_refuses_when_deny_all_cannot_be_established() -> None:
    r = Rig()
    r.nft.fail_apply_deny = True
    with pytest.raises(RuntimeError):
        r.build().start()
    r.nft.fail_apply_deny = False
    r.nft.ignore_deny = True
    r.nft.mode = "relaxed"
    with pytest.raises(RuntimeError):
        r.build().start()


def test_start_restores_deny_all_from_a_relaxed_or_missing_table() -> None:
    r = Rig()
    r.nft.mode = "relaxed"
    r.restart()
    assert r.nft.mode == "deny_all"
    r.nft.present = False
    r.restart()
    assert r.nft.present and r.nft.mode == "deny_all"


# -- deny_all is always allowed ----------


def test_deny_all_without_a_request_is_applied(rig: Rig) -> None:
    rig.relax()
    res = rig.ps.deny_all(None, BROKER_UID)
    assert res.status == "applied" and res.ack is None and rig.nft.mode == "deny_all"


def test_deny_all_with_a_valid_request_gets_a_newer_ack(rig: Rig) -> None:
    relax_ack = rig.relax().ack
    rig.clock.advance(SEC)
    res = rig.ps.deny_all(rig.request("deny_all"), BROKER_UID)
    assert res.status == "applied" and res.ack is not None and relax_ack is not None
    v = RecordVerifier(rig.k4_pub, PHASE_ACK_DOMAIN)
    a, b = (v.verify(x, PhaseAck, "phase_ack") for x in (relax_ack, res.ack))
    assert b.phase_applied == "deny_all" and b.applied_boot_ns > a.applied_boot_ns


def test_deny_all_is_idempotent_and_ignores_holdoff_and_bad_requests() -> None:
    r = Rig()  # still inside the hold-off
    r.nft.mode = "relaxed"
    bad = r.request("relax")  # wrong verb
    res = r.ps.deny_all(bad, BROKER_UID)
    assert res.status == "applied" and res.reason == "wrong_verb" and res.ack is None
    assert r.nft.mode == "deny_all"
    assert r.ps.deny_all(None, BROKER_UID).status == "applied"
    expired = r.request("deny_all")
    r.clock.advance(40 * SEC)
    res = r.ps.deny_all(expired, BROKER_UID)
    assert res.status == "applied" and res.reason == "request_expired" and res.ack is None
    forged = expired.model_copy(update={"signature": "AAAA"})
    assert r.ps.deny_all(forged, BROKER_UID).reason == "request_signature_invalid"
    assert r.nft.mode == "deny_all"


def test_deny_all_replay_still_applies_without_a_second_ack(rig: Rig) -> None:
    req = rig.request("deny_all")
    assert rig.ps.deny_all(req, BROKER_UID).ack is not None
    again = rig.ps.deny_all(req, BROKER_UID)
    assert again.status == "applied" and again.reason == "request_replayed" and again.ack is None


def test_deny_all_from_another_peer_is_refused(rig: Rig) -> None:
    rig.relax()
    assert rig.ps.deny_all(None, 7).reason == "peer_uid_denied"
    assert rig.nft.mode == "relaxed"  # only the broker may drive it; the timer still ends it


def test_deny_all_that_cannot_be_confirmed_is_reported_not_claimed(rig: Rig) -> None:
    rig.relax()
    rig.nft.ignore_deny = True
    res = rig.ps.deny_all(rig.request("deny_all"), BROKER_UID)
    assert res.status == "refused" and res.reason == "deny_all_unverified" and res.ack is None
    assert rig.relax().reason == "deny_all_unverified"  # no relax while deny-all is unconfirmed


# -- failure leaves deny-all ----------


def test_nft_error_while_relaxing_restores_deny_all(rig: Rig) -> None:
    rig.nft.fail_apply_relaxed = True
    assert rig.relax().reason == "nft_error"
    assert rig.nft.mode == "deny_all"


def test_relax_that_does_not_take_effect_is_not_acked(rig: Rig) -> None:
    rig.nft.ignore_relaxed = True
    res = rig.relax()
    assert res.status == "refused" and res.ack is None and rig.nft.mode == "deny_all"


def test_unreadable_state_and_missing_table_refuse_relax(rig: Rig) -> None:
    rig.nft.present = False
    assert rig.relax().reason == "nft_state_unknown"
    assert rig.nft.present and rig.nft.mode == "deny_all"  # restored, but not trusted for this call
    assert rig.relax().status == "applied"  # next call: the real state is known deny-all
    rig.ps.deny_all(None, BROKER_UID)
    rig.nft.fail_read = True
    assert rig.relax().status == "refused"
    rig.nft.fail_read = False
    assert rig.nft.mode == "deny_all"


def test_unexpected_exception_ends_in_deny_all(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(PhaseSwitch, "_ack", boom)
    res = rig.relax()
    assert res.reason == "internal_error" and rig.nft.mode == "deny_all"


def test_already_relaxed_and_other_execution(rig: Rig) -> None:
    assert rig.relax().status == "applied"
    assert rig.relax().reason == "already_relaxed"
    assert rig.relax(execution_id=EXEC2).reason == "execution_mismatch"
    assert rig.nft.mode == "relaxed"


# -- time-bounded relaxed state ----------


def test_relaxed_state_ends_after_the_configured_maximum(rig: Rig) -> None:
    assert rig.relax().status == "applied"
    rig.clock.advance(899 * SEC)
    rig.ps.tick()
    assert rig.nft.mode == "relaxed"
    rig.clock.advance(2 * SEC)
    rig.ps.tick()
    assert rig.nft.mode == "deny_all"


def test_the_shorter_authorized_window_wins(rig: Rig) -> None:
    end = rig.clock.ns + 60 * SEC
    assert rig.relax(window_end_boot_ns=end).status == "applied"
    rig.clock.advance(59 * SEC)
    rig.ps.tick()
    assert rig.nft.mode == "relaxed"
    rig.clock.advance(2 * SEC)
    rig.ps.tick()
    assert rig.nft.mode == "deny_all"


def test_the_maximum_is_the_services_own_configuration() -> None:
    r = Rig(max_relaxed_ns=120 * SEC)
    r.past_holdoff()
    assert r.relax().status == "applied"
    r.clock.advance(121 * SEC)
    r.ps.tick()
    assert r.nft.mode == "deny_all"
    assert PhaseConfig(INSTALL, 1, MATCH, None).max_relaxed_ns == 900 * SEC
    with pytest.raises(ValueError):
        PhaseConfig(INSTALL, 1, MATCH, None, max_relaxed_ns=0)


def test_an_expired_relaxed_state_is_corrected_before_the_next_action(rig: Rig) -> None:
    assert rig.relax().status == "applied"
    rig.clock.advance(1000 * SEC)  # no tick ran
    assert (
        rig.relax().status == "applied"
    )  # reconcile first restored deny-all, so a new relax is allowed
    assert rig.nft.applied.count("deny_all") >= 2


def test_real_state_beats_memory(rig: Rig) -> None:
    rig.nft.mode = "relaxed"  # someone changed the table behind the component's back
    assert rig.relax().reason == "external_change"  # restored, and this relax is not trusted
    assert rig.nft.mode == "deny_all"
    rig.nft.mode = "relaxed"
    rig.ps.tick()
    assert rig.nft.mode == "deny_all"
    assert rig.relax().status == "applied"
    rig.nft.mode = "deny_all"  # and the other way round
    rig.ps.tick()
    assert rig.ps._relaxed is None
    assert rig.relax().status == "applied"  # not 'already_relaxed': memory follows reality


def test_tick_with_unreadable_state_restores_deny_all(rig: Rig) -> None:
    rig.relax()
    rig.nft.fail_read = True
    rig.ps.tick()
    rig.nft.fail_read = False
    assert rig.nft.mode == "deny_all"


# -- framing ----------


def decode(raw: bytes) -> dict[str, Any]:
    (n,) = struct.unpack(">I", raw[:4])
    assert len(raw) == 4 + n
    doc: dict[str, Any] = json.loads(raw[4:])
    return doc


def test_frames_round_trip(rig: Rig) -> None:
    out = decode(
        rig.ps.handle_frame(encode_frame("relax", rig.request(), rig.attestation()), BROKER_UID)
    )
    assert out["status"] == "applied" and out["ack"] is not None
    out = decode(
        rig.ps.handle_frame(encode_frame("deny_all", rig.request("deny_all"), None), BROKER_UID)
    )
    assert out["status"] == "applied" and rig.nft.mode == "deny_all"


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x00\x00",
        struct.pack(">I", 5) + b"{}",
        struct.pack(">I", 2) + b"{}",
        struct.pack(">I", 17 * 1024) + b"x" * (17 * 1024),
        struct.pack(">I", 4) + b"nope",
        struct.pack(">I", 15) + b'{"verb":"boom"}',
        struct.pack(">I", 28) + b'{"verb":"relax","extra":true}',
    ],
)
def test_bad_frames_are_refused_and_change_nothing(rig: Rig, raw: bytes) -> None:
    rig.nft.mode = "deny_all"
    out = decode(rig.ps.handle_frame(raw, BROKER_UID))
    assert out["status"] == "refused" and out["reason"] == "bad_message"
    assert rig.nft.applied.count("relaxed") == 0


def test_relax_frame_without_a_request_is_refused(rig: Rig) -> None:
    assert decode(rig.ps.handle_frame(encode_frame("relax", None, None), BROKER_UID))["reason"] == (
        "bad_message"
    )


# -- audit ----------


def test_every_switch_is_audited_without_key_material(rig: Rig) -> None:
    req = rig.request()
    res = rig.ps.relax(req, rig.attestation(), BROKER_UID)
    rig.ps.deny_all(rig.request("deny_all"), BROKER_UID)
    rig.relax(uid=3)
    events = [e.event for e in rig.sink.entries]
    assert "phase_switch_requested" in events and "phase_switch_applied" in events
    assert "phase_switch_refused" in events
    blob = repr(rig.sink.entries)
    assert req.signature not in blob and req.record_json not in blob
    assert res.ack is not None and res.ack.signature not in blob
    for e in rig.sink.entries:
        assert e.reason is None or e.reason in REASONS
        assert len(e.table_digest) == 64


# -- nft rendering ----------


def test_ruleset_rendering_and_match_keys() -> None:
    deny = render_ruleset(MATCH, "deny_all")
    relaxed = render_ruleset(MATCH, "relaxed")
    assert "meta skuid 1234 drop" in deny and "drop" not in relaxed
    assert deny != relaxed and "policy accept" in relaxed
    dev = render_ruleset(MatchKey("device", "tap-cs0"), "deny_all")
    assert 'oifname "tap-cs0" drop' in dev
    bad_keys = [
        ("skuid", "0"),
        ("skuid", "abc"),
        ("skuid", "-1"),
        ("device", 'a"b'),
        ("device", ""),
        ("device", "x" * 16),
        ("other", "1"),
    ]
    for bad in bad_keys:
        with pytest.raises(ValueError):
            MatchKey(bad[0], bad[1])  # type: ignore[arg-type]
