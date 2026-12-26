"""C-1: signed reaper-to-forwarder messages. Pure code: no socket, Docker, host path or database."""

from __future__ import annotations

import base64
import itertools
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.creation_broker.signing import (
    DOMAIN as BROKER_DOMAIN,
)
from app.creation_broker.signing import (
    RecordSigner,
    RecordVerifier,
    SignedRecord,
    key_id,
)
from app.reaper.forwarder_messages import (
    MAX_ACTIVE_EXECUTIONS,
    MAX_AUTH_TTL_NS,
    MAX_SNAPSHOT_TTL_NS,
    Authorization,
    ForwarderMessageError,
    ForwarderVerifier,
    IntentSnapshot,
    ReaperForwarderSigner,
    require_epoch,
    require_fresh_authorization,
    require_fresh_snapshot,
)
from app.reaper.models import (
    FORWARDER_AUTHZ_DOMAIN,
    INTENT_SNAPSHOT_DOMAIN,
    NO_ASSESSMENT_DOMAIN,
    SIGNING_DOMAIN,
    Attestation,
    ClassWitness,
)
from tests.reaper_helpers import BOOT, EXEC, EXEC2, INSTALL, NOW_NS

EPOCH = "0123456789abcdef0123456789abcdef"
OTHER_EPOCH = "fedcba9876543210fedcba9876543210"
OBJ = "b" * 64
H = "a" * 64

ALL_DOMAINS = {
    "broker": BROKER_DOMAIN,
    "attestation": SIGNING_DOMAIN,
    "authz": FORWARDER_AUTHZ_DOMAIN,
    "snapshot": INTENT_SNAPSHOT_DOMAIN,
    "no_assessment": NO_ASSESSMENT_DOMAIN,
}


def _auth(**over: object) -> Authorization:
    fields: dict[str, object] = {
        "installation_id": INSTALL,
        "ledger_epoch": EPOCH,
        "execution_id": EXEC,
        "daemon_id": "daemon-1",
        "action": "remove",
        "object_kind": "container",
        "object_id": OBJ,
        "nonce": "c" * 32,
        "issued_boot_id": BOOT,
        "expires_boot_ns": NOW_NS + MAX_AUTH_TTL_NS,
    }
    fields.update(over)
    return Authorization(**fields)  # type: ignore[arg-type]


def _snap(**over: object) -> IntentSnapshot:
    fields: dict[str, object] = {
        "ledger_epoch": EPOCH,
        "seq": 1,
        "installation_id": INSTALL,
        "daemon_id": "daemon-1",
        "active_execution_ids": (EXEC,),
        "issued_boot_id": BOOT,
        "expires_boot_ns": NOW_NS + MAX_SNAPSHOT_TTL_NS,
    }
    fields.update(over)
    return IntentSnapshot(**fields)  # type: ignore[arg-type]


@pytest.fixture
def key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def signer(key: Ed25519PrivateKey) -> ReaperForwarderSigner:
    return ReaperForwarderSigner(key)


@pytest.fixture
def verifier(signer: ReaperForwarderSigner) -> ForwarderVerifier:
    return ForwarderVerifier.from_pin(
        signer.public_key, [FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN]
    )


def _attestation() -> Attestation:
    return Attestation(
        installation_id=INSTALL,
        ledger_epoch=EPOCH,
        execution_id=EXEC,
        state="verified",
        reason="clean",
        witnesses=(
            ClassWitness(resource_class="containers", witness="reaper", clean=True, evidence="e"),
        ),
        attestation_seq=1,
        ledger_head_hash=H,
        key_id=H,
        issued_boot_id=BOOT,
    )


# -- positive path -----------------------------------------------------------------------------


def test_authorization_round_trip(
    signer: ReaperForwarderSigner, verifier: ForwarderVerifier
) -> None:
    signed = signer.sign_authorization(_auth())
    assert verifier.verify_authorization(signed) == _auth()
    assert verifier.key_id == key_id(signer.public_key)


def test_snapshot_round_trip(signer: ReaperForwarderSigner, verifier: ForwarderVerifier) -> None:
    signed = signer.sign_snapshot(_snap(active_execution_ids=(EXEC, EXEC2)))
    got = verifier.verify_snapshot(signed)
    assert got.seq == 1 and got.ledger_epoch == EPOCH and got.issued_boot_id == BOOT
    assert got.active_execution_ids == (EXEC, EXEC2)


def test_issue_helpers_set_nonce_expiry_and_sort(
    signer: ReaperForwarderSigner, verifier: ForwarderVerifier
) -> None:
    a1 = verifier.verify_authorization(
        signer.issue_authorization(
            installation_id=INSTALL,
            ledger_epoch=EPOCH,
            execution_id=EXEC,
            daemon_id="d",
            action="kill",
            object_kind="container",
            object_id=OBJ,
            issued_boot_id=BOOT,
            now_boot_ns=NOW_NS,
        )
    )
    a2 = verifier.verify_authorization(
        signer.issue_authorization(
            installation_id=INSTALL,
            ledger_epoch=EPOCH,
            execution_id=EXEC,
            daemon_id="d",
            action="kill",
            object_kind="container",
            object_id=OBJ,
            issued_boot_id=BOOT,
            now_boot_ns=NOW_NS,
        )
    )
    assert a1.expires_boot_ns == NOW_NS + MAX_AUTH_TTL_NS
    assert a1.nonce != a2.nonce and len(a1.nonce) == 32
    s = verifier.verify_snapshot(
        signer.issue_snapshot(
            ledger_epoch=EPOCH,
            seq=7,
            installation_id=INSTALL,
            daemon_id="d",
            active_execution_ids=[EXEC2, EXEC],
            issued_boot_id=BOOT,
            now_boot_ns=NOW_NS,
        )
    )
    assert s.active_execution_ids == tuple(sorted((EXEC, EXEC2)))
    assert s.expires_boot_ns == NOW_NS + MAX_SNAPSHOT_TTL_NS


@pytest.mark.parametrize("ttl", [0, -1, MAX_AUTH_TTL_NS + 1])
def test_signer_refuses_an_authorization_lifetime_over_30s(
    signer: ReaperForwarderSigner, ttl: int
) -> None:
    with pytest.raises(ValueError):
        signer.issue_authorization(
            installation_id=INSTALL,
            ledger_epoch=EPOCH,
            execution_id=EXEC,
            daemon_id="d",
            action="kill",
            object_kind="container",
            object_id=OBJ,
            issued_boot_id=BOOT,
            now_boot_ns=NOW_NS,
            ttl_ns=ttl,
        )


@pytest.mark.parametrize("ttl", [0, MAX_SNAPSHOT_TTL_NS + 1])
def test_signer_refuses_a_snapshot_lifetime_over_60s(
    signer: ReaperForwarderSigner, ttl: int
) -> None:
    with pytest.raises(ValueError):
        signer.issue_snapshot(
            ledger_epoch=EPOCH,
            seq=1,
            installation_id=INSTALL,
            daemon_id="d",
            active_execution_ids=[],
            issued_boot_id=BOOT,
            now_boot_ns=NOW_NS,
            ttl_ns=ttl,
        )


# -- domain separation: every pair --------------------------------------------------------------


@pytest.mark.parametrize(
    ("signing", "verifying"),
    [(a, b) for a, b in itertools.permutations(ALL_DOMAINS, 2)],
)
def test_authorization_signed_in_one_domain_never_verifies_in_another(
    key: Ed25519PrivateKey, signing: str, verifying: str
) -> None:
    signed = RecordSigner(key, ALL_DOMAINS[signing]).sign(_auth())
    pub = RecordSigner(key, ALL_DOMAINS[signing]).public_key
    with pytest.raises(Exception, match="verify"):
        RecordVerifier(pub, ALL_DOMAINS[verifying]).verify(signed, Authorization, "authorization")


@pytest.mark.parametrize(
    ("signing", "verifying"),
    [(a, b) for a, b in itertools.permutations(ALL_DOMAINS, 2)],
)
def test_snapshot_signed_in_one_domain_never_verifies_in_another(
    key: Ed25519PrivateKey, signing: str, verifying: str
) -> None:
    signed = RecordSigner(key, ALL_DOMAINS[signing]).sign(_snap())
    pub = RecordSigner(key, ALL_DOMAINS[signing]).public_key
    with pytest.raises(Exception, match="verify"):
        RecordVerifier(pub, ALL_DOMAINS[verifying]).verify(
            signed, IntentSnapshot, "intent_snapshot"
        )


@pytest.mark.parametrize("domain_name", [d for d in ALL_DOMAINS if d != "authz"])
def test_forwarder_rejects_an_authorization_made_under_any_other_domain(
    key: Ed25519PrivateKey, verifier: ForwarderVerifier, domain_name: str
) -> None:
    signed = RecordSigner(key, ALL_DOMAINS[domain_name]).sign(_auth())
    with pytest.raises(ForwarderMessageError) as err:
        verifier.verify_authorization(signed)
    assert err.value.reason == "auth_signature_invalid"


@pytest.mark.parametrize("domain_name", [d for d in ALL_DOMAINS if d != "snapshot"])
def test_forwarder_rejects_a_snapshot_made_under_any_other_domain(
    key: Ed25519PrivateKey, verifier: ForwarderVerifier, domain_name: str
) -> None:
    signed = RecordSigner(key, ALL_DOMAINS[domain_name]).sign(_snap())
    with pytest.raises(ForwarderMessageError) as err:
        verifier.verify_snapshot(signed)
    assert err.value.reason == "snapshot_signature_invalid"


def test_forwarder_rejects_a_cleanup_attestation_in_every_slot(
    key: Ed25519PrivateKey, verifier: ForwarderVerifier
) -> None:
    signed = RecordSigner(key, SIGNING_DOMAIN).sign(_attestation())  # a genuine attestation
    for verify in (verifier.verify_authorization, verifier.verify_snapshot):
        with pytest.raises(ForwarderMessageError):
            verify(signed)


def test_authorization_and_snapshot_are_not_interchangeable(
    signer: ReaperForwarderSigner, verifier: ForwarderVerifier
) -> None:
    with pytest.raises(ForwarderMessageError):
        verifier.verify_snapshot(signer.sign_authorization(_auth()))
    with pytest.raises(ForwarderMessageError):
        verifier.verify_authorization(signer.sign_snapshot(_snap()))


def test_the_backend_style_attestation_verifier_rejects_forwarder_messages(
    signer: ReaperForwarderSigner,
) -> None:
    att_verifier = RecordVerifier(signer.public_key, SIGNING_DOMAIN)
    with pytest.raises(Exception, match="verify"):
        att_verifier.verify(signer.sign_authorization(_auth()), Authorization, "authorization")
    with pytest.raises(Exception, match="verify"):
        att_verifier.verify(signer.sign_snapshot(_snap()), IntentSnapshot, "intent_snapshot")


def test_same_domain_wrong_kind_is_refused(key: Ed25519PrivateKey) -> None:
    """Even inside one domain the record kind is bound into the signature."""
    signed = RecordSigner(key, FORWARDER_AUTHZ_DOMAIN).sign(_snap())
    v = ForwarderVerifier.from_pin(
        RecordSigner(key, FORWARDER_AUTHZ_DOMAIN).public_key,
        [FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN],
    )
    with pytest.raises(ForwarderMessageError):
        v.verify_authorization(signed)


# -- pin and key --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domains",
    [
        [],
        [FORWARDER_AUTHZ_DOMAIN],
        [INTENT_SNAPSHOT_DOMAIN],
        [SIGNING_DOMAIN, NO_ASSESSMENT_DOMAIN],
    ],
)
def test_a_pin_must_list_both_forwarder_domains(
    signer: ReaperForwarderSigner, domains: list[bytes]
) -> None:
    with pytest.raises(ValueError):
        ForwarderVerifier.from_pin(signer.public_key, domains)


def test_a_pin_may_list_extra_domains_but_they_are_never_loaded(
    key: Ed25519PrivateKey, signer: ReaperForwarderSigner
) -> None:
    v = ForwarderVerifier.from_pin(signer.public_key, list(ALL_DOMAINS.values()))
    with pytest.raises(ForwarderMessageError):
        v.verify_authorization(RecordSigner(key, SIGNING_DOMAIN).sign(_auth()))


def test_a_signature_by_another_key_is_refused(verifier: ForwarderVerifier) -> None:
    other = ReaperForwarderSigner.generate()
    with pytest.raises(ForwarderMessageError):
        verifier.verify_authorization(other.sign_authorization(_auth()))
    with pytest.raises(ForwarderMessageError):
        verifier.verify_snapshot(other.sign_snapshot(_snap()))


def test_a_pin_needs_a_32_byte_public_key() -> None:
    with pytest.raises(ValueError):
        ForwarderVerifier.from_pin(b"short", [FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN])


# -- tampering and encoding ---------------------------------------------------------------------


def test_a_tampered_payload_is_refused(
    signer: ReaperForwarderSigner, verifier: ForwarderVerifier
) -> None:
    signed = signer.sign_authorization(_auth())
    body = json.loads(signed.record_json)
    body["object_id"] = "d" * 64
    forged = SignedRecord(
        record_json=json.dumps(body, sort_keys=True, separators=(",", ":")),
        signature=signed.signature,
    )
    with pytest.raises(ForwarderMessageError):
        verifier.verify_authorization(forged)


def test_a_non_canonical_encoding_is_refused(
    key: Ed25519PrivateKey, verifier: ForwarderVerifier
) -> None:
    """A validly signed payload that is not in canonical form (here: with spaces) is refused."""
    from app.creation_broker.signing import _message  # the same framing the signer uses

    payload = json.dumps(_auth().canonical(), sort_keys=True).encode("ascii")  # default separators
    sig = key.sign(_message("authorization", payload, FORWARDER_AUTHZ_DOMAIN))
    signed = SignedRecord(
        record_json=payload.decode("ascii"), signature=base64.b64encode(sig).decode("ascii")
    )
    pinned = ForwarderVerifier.from_pin(
        RecordSigner(key, FORWARDER_AUTHZ_DOMAIN).public_key,
        [FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN],
    )
    with pytest.raises(ForwarderMessageError):
        pinned.verify_authorization(signed)


def test_an_extra_field_is_refused(key: Ed25519PrivateKey) -> None:
    body = _auth().canonical()
    body["extra"] = 1
    from app.creation_broker.canonical import canonical_bytes
    from app.creation_broker.signing import _message

    payload = canonical_bytes(body)
    sig = key.sign(_message("authorization", payload, FORWARDER_AUTHZ_DOMAIN))
    signed = SignedRecord(
        record_json=payload.decode("ascii"), signature=base64.b64encode(sig).decode("ascii")
    )
    v = ForwarderVerifier.from_pin(
        RecordSigner(key, FORWARDER_AUTHZ_DOMAIN).public_key,
        [FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN],
    )
    with pytest.raises(ForwarderMessageError):
        v.verify_authorization(signed)


# -- model validation ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "epoch",
    [
        "",
        "a" * 31,
        "a" * 33,
        "A" * 32,
        "g" * 32,
        "0123456789abcdef0123456789abcde-",
        " " + "a" * 31,
    ],
)
def test_ledger_epoch_must_be_32_lowercase_hex(epoch: str) -> None:
    with pytest.raises(ValueError):
        _auth(ledger_epoch=epoch)
    with pytest.raises(ValueError):
        _snap(ledger_epoch=epoch)


@pytest.mark.parametrize(
    ("action", "object_kind", "ok"),
    [
        ("kill", "container", True),
        ("remove", "container", True),
        ("remove", "network", True),
        ("kill", "network", False),
    ],
)
def test_only_three_action_and_kind_pairs_exist(action: str, object_kind: str, ok: bool) -> None:
    if ok:
        _auth(action=action, object_kind=object_kind)
    else:
        with pytest.raises(ValueError):
            _auth(action=action, object_kind=object_kind)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("object_id", "B" * 64),
        ("object_id", "b" * 63),
        ("nonce", "c" * 31),
        ("nonce", "C" * 32),
        ("installation_id", "not-a-uuid"),
        ("execution_id", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"),
        ("daemon_id", ""),
        ("daemon_id", "x" * 129),
        ("issued_boot_id", ""),
        ("issued_boot_id", "x" * 65),
        ("expires_boot_ns", -1),
        ("action", "exec"),
        ("object_kind", "volume"),
        ("version", 2),
    ],
)
def test_authorization_field_bounds(field: str, value: object) -> None:
    with pytest.raises(ValueError):
        _auth(**{field: value})


def test_authorization_names_its_object_kind_object_kind_not_kind() -> None:
    assert "object_kind" in Authorization.model_fields
    assert _auth().kind == "authorization"


def test_snapshot_bounds() -> None:
    _snap(seq=0)
    with pytest.raises(ValueError):
        _snap(seq=-1)
    with pytest.raises(ValueError):
        _snap(active_execution_ids=(EXEC, EXEC))
    with pytest.raises(ValueError):
        _snap(active_execution_ids=("nope",))
    with pytest.raises(ValueError):
        _snap(issued_boot_id="")
    ids = tuple(f"{i:08x}-1111-4111-8111-111111111111" for i in range(MAX_ACTIVE_EXECUTIONS))
    assert len(_snap(active_execution_ids=ids).active_execution_ids) == MAX_ACTIVE_EXECUTIONS
    with pytest.raises(ValueError):
        _snap(active_execution_ids=(*ids, EXEC))


# -- epoch and freshness helpers ----------------------------------------------------------------


def test_the_epoch_must_equal_the_one_pinned_epoch() -> None:
    require_epoch(EPOCH, EPOCH)
    for accepted in (None, OTHER_EPOCH, "", "A" * 32, "a" * 31):
        with pytest.raises(ForwarderMessageError) as err:
            require_epoch(EPOCH, accepted)
        assert err.value.reason == "epoch_mismatch"


def test_epochs_have_no_order() -> None:
    """A 'higher' epoch is just a different one: both directions are refused."""
    with pytest.raises(ForwarderMessageError):
        require_epoch(OTHER_EPOCH, EPOCH)
    with pytest.raises(ForwarderMessageError):
        require_epoch(EPOCH, OTHER_EPOCH)


def test_authorization_freshness() -> None:
    a = _auth(expires_boot_ns=NOW_NS + 10)
    require_fresh_authorization(a, boot_id=BOOT, now_boot_ns=NOW_NS)
    for kwargs in (
        {"boot_id": "boot-2", "now_boot_ns": NOW_NS},  # another boot
        {"boot_id": BOOT, "now_boot_ns": NOW_NS + 10},  # expired exactly now
        {"boot_id": BOOT, "now_boot_ns": NOW_NS + 11},  # expired
    ):
        with pytest.raises(ForwarderMessageError) as err:
            require_fresh_authorization(a, **kwargs)  # type: ignore[arg-type]
        assert err.value.reason == "auth_expired"


def test_an_authorization_too_far_in_the_future_is_refused() -> None:
    a = _auth(expires_boot_ns=NOW_NS + MAX_AUTH_TTL_NS + 1)
    with pytest.raises(ForwarderMessageError):
        require_fresh_authorization(a, boot_id=BOOT, now_boot_ns=NOW_NS)
    require_fresh_authorization(
        _auth(expires_boot_ns=NOW_NS + MAX_AUTH_TTL_NS), boot_id=BOOT, now_boot_ns=NOW_NS
    )


def test_snapshot_freshness() -> None:
    s = _snap(expires_boot_ns=NOW_NS + 10)
    require_fresh_snapshot(s, boot_id=BOOT, now_boot_ns=NOW_NS)
    for kwargs in (
        {"boot_id": "boot-2", "now_boot_ns": NOW_NS},
        {"boot_id": BOOT, "now_boot_ns": NOW_NS + 10},
    ):
        with pytest.raises(ForwarderMessageError) as err:
            require_fresh_snapshot(s, **kwargs)  # type: ignore[arg-type]
        assert err.value.reason == "snapshot_expired"
    with pytest.raises(ForwarderMessageError):
        require_fresh_snapshot(
            _snap(expires_boot_ns=NOW_NS + MAX_SNAPSHOT_TTL_NS + 1),
            boot_id=BOOT,
            now_boot_ns=NOW_NS,
        )


def test_domain_constants_are_distinct_and_exact() -> None:
    assert len(set(ALL_DOMAINS.values())) == len(ALL_DOMAINS)
    assert FORWARDER_AUTHZ_DOMAIN == b"cybersentinel.reaper-forwarder-authz.v1\x00"
    assert INTENT_SNAPSHOT_DOMAIN == b"cybersentinel.reaper-intent-snapshot.v1\x00"
    assert NO_ASSESSMENT_DOMAIN == b"cybersentinel.reaper-no-assessment.v1\x00"
    assert SIGNING_DOMAIN == b"cybersentinel.reaper.v1\x00"  # unchanged
    assert all(d.endswith(b"\x00") for d in ALL_DOMAINS.values())
