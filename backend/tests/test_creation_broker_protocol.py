"""Host-free creation-broker protocol tests (ADR-020 §6.5, §6.9, §7.2)."""

from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from app.creation_broker.canonical import CanonicalError, canonical_bytes, sha256_hex
from app.creation_broker.policy import BrokerPolicy
from app.creation_broker.receipt import (
    ReceiptError,
    bound_slots,
    expected_binding_digest,
    issue_receipt,
    verify_receipt,
)
from app.creation_broker.records import (
    LaunchRecord,
    OutputStagingSlot,
    ProvisionRecord,
    SlotBinding,
)
from app.creation_broker.replay_store import (
    DB_NAME,
    MARKER_NAME,
    ReplayError,
    ReplayStore,
    ReplayStoreUnavailable,
)
from app.creation_broker.signing import (
    DOMAIN,
    RecordSigner,
    RecordVerifier,
    SignatureError,
    SignedRecord,
)
from app.creation_broker.validator import accept_launch_binding, accept_provision
from tests.creation_broker_helpers import (
    BOOT,
    DEADLINE,
    EXEC,
    NOW,
    Env,
    H,
    container,
    facts,
    policy,
    provision_record,
    request,
)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path / "store")


def provision(env: Env, req: Any = None, rec: Any = None, **kw: Any) -> Any:
    req = req or request()
    rec = rec or provision_record(req)
    return accept_provision(
        env.signer.sign(rec),
        req.model_dump_json(),
        verifier=env.verifier,
        policy=kw.pop("policy", policy()),
        facts=kw.pop("facts", facts()),
        store=env.store,
    )


# --- canonical encoding ------------------------------------------------------


def test_canonical_form_is_order_independent_and_rejects_floats() -> None:
    assert canonical_bytes({"b": 1, "a": [1, {"d": 2, "c": 3}]}) == canonical_bytes(
        {"a": [1, {"c": 3, "d": 2}], "b": 1}
    )
    assert sha256_hex({"a": 1}) == sha256_hex({"a": 1})
    for bad in ({"a": 1.5}, {1: "x"}, {"a": {1, 2}}):
        with pytest.raises(CanonicalError):
            canonical_bytes(bad)


# --- signing -----------------------------------------------------------------


def test_signature_round_trips_and_binds_the_kind(env: Env) -> None:
    rec = provision_record(request())
    signed = env.signer.sign(rec)
    assert env.verifier.verify(signed, ProvisionRecord, "provision") == rec
    with pytest.raises(SignatureError):
        env.verifier.verify(signed, LaunchRecord, "launch")


def test_wrong_key_tampering_and_noncanonical_json_are_rejected(env: Env) -> None:
    rec = provision_record(request())
    signed = env.signer.sign(rec)
    other = RecordVerifier(RecordSigner.generate().public_key)
    with pytest.raises(SignatureError):
        other.verify(signed, ProvisionRecord, "provision")

    tampered = json.loads(signed.record_json)
    tampered["lifetime_deadline"] += 1
    with pytest.raises(SignatureError):
        env.verifier.verify(
            SignedRecord(
                record_json=json.dumps(tampered, sort_keys=True, separators=(",", ":")),
                signature=signed.signature,
            ),
            ProvisionRecord,
            "provision",
        )

    spaced = json.dumps(json.loads(signed.record_json), sort_keys=True, indent=1)
    sig = env.signer.private_key.sign(DOMAIN + b"provision\x00" + spaced.encode())
    with pytest.raises(SignatureError, match="canonical"):
        env.verifier.verify(
            SignedRecord(record_json=spaced, signature=base64.b64encode(sig).decode()),
            ProvisionRecord,
            "provision",
        )
    with pytest.raises(SignatureError):
        env.verifier.verify(
            SignedRecord(record_json="{}", signature="!!"), ProvisionRecord, "provision"
        )
    with pytest.raises(SignatureError):
        env.verifier.verify(
            SignedRecord(record_json="é", signature=""), ProvisionRecord, "provision"
        )


def test_a_verifier_cannot_be_built_without_a_real_key() -> None:
    with pytest.raises(ValueError):
        RecordVerifier(b"short")


# --- provision acceptance ----------------------------------------------------


def test_valid_provision_is_accepted_once_and_then_refused_as_replay(env: Env) -> None:
    assert provision(env).accepted
    assert env.store.state(EXEC) == "provision_consumed"
    second = provision(env)
    assert (second.accepted, second.reason) == (False, "replay")


def test_default_policy_accepts_nothing(env: Env) -> None:
    d = provision(env, policy=BrokerPolicy())
    assert (d.accepted, d.reason) == (False, "class_disabled")
    assert env.store.state(EXEC) is None


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"facts": facts(peer_is_backend=False)}, "peer_not_backend"),
        ({"facts": facts(boot_id="other-boot")}, "boot_mismatch"),
        ({"facts": facts(now_ms=NOW + 31_000)}, "expired"),
        ({"facts": facts(reaper_ready=False)}, "reaper_not_ready"),
        ({"facts": facts(stop_latch_clear=False)}, "stop_latch_set"),
        ({"facts": facts(attestation_ok=False)}, "attestation_not_ok"),
        ({"facts": facts(daemon_id="daemon-2")}, "daemon_mismatch"),
        ({"policy": policy(real_enabled=False)}, "class_disabled"),
        ({"policy": policy(controls_hash="9" * 64)}, "controls_not_covered"),
        ({"policy": policy(max_lifetime_ms=1000)}, "deadline_too_far"),
    ],
)
def test_provision_denials_and_a_denied_record_burns_no_nonce(
    env: Env, kwargs: dict[str, Any], reason: str
) -> None:
    d = provision(env, **kwargs)
    assert (d.accepted, d.reason) == (False, reason)
    assert env.store.state(EXEC) is None
    assert provision(env).accepted


def test_boot_is_compared_before_expiry(env: Env) -> None:
    rec = provision_record(request(), boot_id="old-boot", expires_at=NOW - 5000)
    d = provision(env, rec=rec)
    assert d.reason == "boot_mismatch"


def test_time_window_rules(env: Env) -> None:
    req = request()
    assert (
        provision(env, rec=provision_record(req, issued_at=NOW + 10_000)).reason
        == "issued_in_future"
    )
    assert (
        provision(env, rec=provision_record(req, issued_at=NOW - 70_000, expires_at=NOW + 5)).reason
        == "validity_too_long"
    )
    short = request(lifetime_deadline=NOW + 10_000)
    e2 = Env(env.directory.parent / "outlives")
    assert provision(e2, req=short).reason == "record_outlives_deadline"
    past = request(lifetime_deadline=NOW - 5)
    e3 = Env(env.directory.parent / "past")
    assert provision(e3, req=past).reason == "deadline_passed"


def test_a_request_altered_after_signing_is_refused(env: Env) -> None:
    req = request()
    signed = env.signer.sign(provision_record(req))
    widened = request(slots=(req.slots[0], container(env={"SCAN_MODE": "heavy"}), req.slots[2]))
    d = accept_provision(
        signed,
        widened.model_dump_json(),
        verifier=env.verifier,
        policy=policy(),
        facts=facts(),
        store=env.store,
    )
    assert (d.accepted, d.reason) == (False, "request_binding_mismatch")
    bad = accept_provision(
        signed,
        '{"slots": []}',
        verifier=env.verifier,
        policy=policy(),
        facts=facts(),
        store=env.store,
    )
    assert bad.reason == "request_schema_invalid"


def test_an_unsigned_or_foreign_signature_is_refused(env: Env) -> None:
    req = request()
    foreign = RecordSigner.generate().sign(provision_record(req))
    d = accept_provision(
        foreign,
        req.model_dump_json(),
        verifier=env.verifier,
        policy=policy(),
        facts=facts(),
        store=env.store,
    )
    assert d.reason == "signature_invalid"


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda: container(privileged=True), "privileged_denied"),
        (lambda: container(cap_add=("NET_ADMIN",)), "capability_added"),
        (lambda: container(read_only_root=False), "root_filesystem_writable"),
        (lambda: container(user="0:0"), "user_not_allowed"),
        (lambda: container(image_digest="sha256:" + "f" * 64), "image_not_approved"),
        (lambda: container(security_profile="unconfined"), "security_profile_not_allowed"),
        (lambda: container(entrypoint_id="shell"), "entrypoint_not_allowed"),
        (lambda: container(args=("a\x00b",)), "args_invalid"),
        (lambda: container(memory_bytes=4 << 30), "resource_limit_exceeded"),
        (lambda: container(env={"PATH": "/x"}), "env_not_allowed"),
        (lambda: container(env={"API_TOKEN": "x"}), "env_secret_denied"),
        (lambda: container(env={"SCAN_MODE": "sk-abcdefghijklmnopqrstuv"}), "env_secret_denied"),
        (lambda: container(mounts=({"handle": "home", "mode": "ro"},)), "mount_not_allowed"),
        (lambda: container(mounts=({"handle": "runtime", "mode": "rw"},)), "mount_not_allowed"),
        (lambda: container(network_slot_ids=("ghost",)), "network_attachment_with_mode_none"),
    ],
)
def test_container_slots_are_checked_against_the_brokers_own_policy(
    env: Env, make: Any, reason: str
) -> None:
    from app.creation_broker.records import MountRef

    slot = make()
    if slot.mounts and isinstance(slot.mounts[0], dict):
        slot = container(mounts=tuple(MountRef(**m) for m in slot.mounts))
    req = request(slots=(slot,))
    assert provision(env, req=req).reason == reason


def test_network_rules(env: Env) -> None:
    from app.creation_broker.records import NetworkSlot

    ok = request(mode="internal_only")
    assert provision(env, req=ok).accepted

    def net(**o: Any) -> Any:
        return NetworkSlot(
            **{
                "slot_id": "net",
                "mode": "internal_only",
                "name": f"cs-net-{EXEC}",
                "icc": False,
                **o,
            }
        )

    cases = {
        "network_name_invalid": net(name="shared-net"),
        "network_icc_denied": net(icc=True),
    }
    for reason, slot in cases.items():
        req = request(mode="internal_only", slots=(slot, container(network_slot_ids=("net",))))
        e2 = Env(env.directory.parent / reason)
        assert provision(e2, req=req).reason == reason
    mismatch = request(mode="none", slots=(net(), container(network_slot_ids=("net",))))
    e3 = Env(env.directory.parent / "mismatch")
    assert provision(e3, req=mismatch).reason == "network_mode_mismatch"


def _egress_slots(**container_over: Any) -> tuple[Any, ...]:
    from app.creation_broker.records import EntrySlot

    sock = EntrySlot(
        slot_id="egress",
        name="egress.sock",
        entry_kind="socket",
        permission_profile_id="sock-0660",
        policy={"owner": "backend", "mode": "0660"},
    )
    return (
        request().slots[0],
        sock,
        container(**container_over),
        request().slots[-1],
    )


def test_internal_only_without_a_network_slot_is_accepted_only_for_the_egress_shape(
    env: Env,
) -> None:
    """ADR-020 §22.13: no network slot, a socket entry, a lone scanner, runtime read-only."""
    req = request(mode="internal_only", slots=_egress_slots())
    assert provision(env, req=req).accepted


@pytest.mark.parametrize(
    "case",
    ["no_socket_entry", "runtime_writable", "runtime_not_mounted", "sidecar", "attached"],
)
def test_internal_only_without_a_network_slot_refuses_every_other_shape(
    env: Env, case: str
) -> None:
    from app.creation_broker.records import EntrySlot, MountRef

    runtime_rw = (MountRef(handle="runtime", mode="rw"),)
    no_runtime = (MountRef(handle="output", mode="rw"),)
    slots: tuple[Any, ...]
    if case == "no_socket_entry":
        slots = request(mode="internal_only", slots=_egress_slots()).slots
        slots = tuple(s for s in slots if not isinstance(s, EntrySlot))
    elif case == "runtime_writable":
        slots = _egress_slots(mounts=runtime_rw)
    elif case == "runtime_not_mounted":
        slots = _egress_slots(mounts=no_runtime)
    elif case == "sidecar":
        base = _egress_slots()
        side = container(slot_id="side", kind="sidecar_container", role="sidecar")
        slots = (*base[:3], side, base[3])
    else:
        slots = _egress_slots(network_slot_ids=("ghost",))
    req = request(mode="internal_only", slots=slots)
    result = provision(Env(env.directory.parent / case), req=req)
    assert not result.accepted
    assert result.reason == "network_mode_mismatch"


def test_mode_none_with_a_socket_entry_still_needs_no_network_and_stays_none(env: Env) -> None:
    req = request(mode="none", slots=_egress_slots())
    assert provision(env, req=req).accepted


def test_entries_must_match_the_brokers_literal_permission_table(env: Env) -> None:
    from app.creation_broker.records import EntrySlot

    base = request().slots
    good = EntrySlot(
        slot_id="sock",
        name="egress.sock",
        entry_kind="socket",
        permission_profile_id="sock-0660",
        policy={"owner": "backend", "mode": "0660"},
    )
    assert provision(env, req=request(slots=(*base, good))).accepted
    widened = EntrySlot(
        slot_id="sock",
        name="egress.sock",
        entry_kind="socket",
        permission_profile_id="sock-0660",
        policy={"owner": "backend", "mode": "0666"},
    )
    e2 = Env(env.directory.parent / "w")
    assert (
        provision(e2, req=request(slots=(*base, widened))).reason == "permission_profile_mismatch"
    )
    unknown = EntrySlot(
        slot_id="sock",
        name="egress.sock",
        entry_kind="socket",
        permission_profile_id="mystery",
        policy={},
    )
    e3 = Env(env.directory.parent / "u")
    assert (
        provision(e3, req=request(slots=(*base, unknown))).reason == "permission_profile_mismatch"
    )


def test_output_handle_must_be_one_the_broker_knows(env: Env) -> None:
    slots = (container(), OutputStagingSlot(slot_id="o", handle_id="elsewhere"))
    assert provision(env, req=request(slots=slots)).reason == "output_handle_not_allowed"


def test_closed_schema_rejects_extra_fields_and_duplicate_slots() -> None:
    with pytest.raises(ValidationError):
        request(slots=(container(), container()))
    with pytest.raises(ValidationError):
        provision_record(request(), surprise=1)


def test_envelope_hash_ignores_output_staging_but_not_containers() -> None:
    a = request()
    b = request(slots=(*a.slots[:2], OutputStagingSlot(slot_id="outstage", handle_id="other")))
    assert a.envelope_hash() == b.envelope_hash()
    assert a.resource_requirements_hash() != b.resource_requirements_hash()
    widened = request(slots=(a.slots[0], container(memory_bytes=1 << 20), a.slots[2]))
    assert a.envelope_hash() != widened.envelope_hash()
    assert a.request_hash() != widened.request_hash()


# --- replay store ------------------------------------------------------------


def test_consumption_survives_a_restart_and_a_missing_database_is_unavailable(
    tmp_path: Path,
) -> None:
    d = tmp_path / "s"
    store = ReplayStore.open(d)
    store.consume_provision(
        execution_id=EXEC, nonce="n1", boot_id=BOOT, request_hash=H, provision_record_hash=H
    )
    store.close()

    again = ReplayStore.open(d)
    with pytest.raises(ReplayError) as exc:
        again.consume_provision(
            execution_id="other", nonce="n1", boot_id=BOOT, request_hash=H, provision_record_hash=H
        )
    assert exc.value.reason == "replay"
    with pytest.raises(ReplayError):
        again.consume_provision(
            execution_id=EXEC, nonce="n2", boot_id=BOOT, request_hash=H, provision_record_hash=H
        )
    again.close()

    (d / DB_NAME).unlink()
    with pytest.raises(ReplayStoreUnavailable):
        ReplayStore.open(d)


def test_database_without_marker_or_with_wrong_epoch_is_unavailable(tmp_path: Path) -> None:
    d = tmp_path / "s"
    ReplayStore.open(d).close()
    (d / MARKER_NAME).write_text("0" * 32)
    with pytest.raises(ReplayStoreUnavailable):
        ReplayStore.open(d)
    (d / MARKER_NAME).unlink()
    with pytest.raises(ReplayStoreUnavailable):
        ReplayStore.open(d)


def test_a_corrupt_database_is_unavailable(tmp_path: Path) -> None:
    d = tmp_path / "s"
    ReplayStore.open(d).close()
    (d / DB_NAME).write_bytes(b"not a database" * 100)
    with pytest.raises(ReplayStoreUnavailable):
        ReplayStore.open(d)


def test_a_closed_store_denies_instead_of_treating_state_as_empty(env: Env) -> None:
    env.store.close()
    assert not env.store.ready()
    assert provision(env).reason == "replay_state_unavailable"


def test_state_machine_forbids_skips_and_resurrection(tmp_path: Path) -> None:
    s = ReplayStore.open(tmp_path / "s")
    s.consume_provision(
        execution_id=EXEC, nonce="n1", boot_id=BOOT, request_hash=H, provision_record_hash="p"
    )
    with pytest.raises(ReplayError) as e1:
        s.consume_launch(
            execution_id=EXEC, nonce="n2", boot_id=BOOT, provision_record_hash="p", receipt_hash="r"
        )
    assert e1.value.reason == "state_invalid"
    s.mark_provisioned(execution_id=EXEC, receipt_hash="r", ack_id="ack")
    with pytest.raises(ReplayError) as e2:
        s.consume_launch(
            execution_id=EXEC, nonce="n2", boot_id=BOOT, provision_record_hash="x", receipt_hash="r"
        )
    assert e2.value.reason == "hash_mismatch"
    with pytest.raises(ReplayError) as e3:
        s.consume_launch(
            execution_id=EXEC,
            nonce="n2",
            boot_id="later-boot",
            provision_record_hash="p",
            receipt_hash="r",
        )
    assert e3.value.reason == "boot_mismatch"
    s.consume_launch(
        execution_id=EXEC, nonce="n2", boot_id=BOOT, provision_record_hash="p", receipt_hash="r"
    )
    assert s.needing_reconciliation() == [EXEC]
    with pytest.raises(ReplayError):
        s.mark_provisioned(execution_id=EXEC, receipt_hash="r", ack_id="ack")
    s.mark_stopped(EXEC)
    assert s.needing_reconciliation() == []
    s.mark_terminal(EXEC)
    with pytest.raises(ReplayError):
        s.mark_stopped(EXEC)
    with pytest.raises(ReplayError) as e4:
        s.mark_stopped("unknown")
    assert e4.value.reason == "unknown_execution"


def test_pruning_drops_old_boot_nonces_but_keeps_execution_markers(tmp_path: Path) -> None:
    s = ReplayStore.open(tmp_path / "s")
    s.consume_provision(
        execution_id=EXEC, nonce="n1", boot_id="old", request_hash=H, provision_record_hash="p"
    )
    assert s.prune_other_boots(BOOT) == 1
    assert s.state(EXEC) == "provision_consumed"
    with pytest.raises(ReplayError):
        s.consume_provision(
            execution_id=EXEC, nonce="n9", boot_id=BOOT, request_hash=H, provision_record_hash="p"
        )


# --- launch binding ----------------------------------------------------------


def launch_record(env: Env, prov: ProvisionRecord, receipt_hash: str, **over: Any) -> Any:
    base: dict[str, Any] = {
        "execution_id": EXEC,
        "execution_class": "real",
        "deployment_fingerprint": H,
        "controls_hash": policy().controls_hash,
        "lifetime_deadline": DEADLINE,
        "boot_id": BOOT,
        "issued_at": NOW - 100,
        "expires_at": NOW + 20_000,
        "nonce": "f" * 64,
        "fence_decision_id": "66666666-6666-4666-8666-666666666666",
        "fence_decision_hash": H,
        "final_spec_hash": H,
        "provision_receipt_hash": receipt_hash,
        "provision_record_hash": prov.digest(),
    }
    base.update(over)
    return LaunchRecord(**base)


def provisioned(env: Env) -> tuple[ProvisionRecord, str]:
    req = request()
    prov = provision_record(req)
    assert provision(env, req=req, rec=prov).accepted
    env.store.mark_provisioned(execution_id=EXEC, receipt_hash="1" * 64, ack_id="ack")
    return prov, "1" * 64


def accept_launch(env: Env, rec: Any, **kw: Any) -> Any:
    return accept_launch_binding(
        env.signer.sign(rec),
        verifier=env.verifier,
        policy=kw.pop("policy", policy()),
        facts=kw.pop("facts", facts()),
        store=env.store,
    )


def test_launch_is_accepted_once_for_the_exact_provision_and_receipt(env: Env) -> None:
    prov, rh = provisioned(env)
    decision, record = accept_launch(env, launch_record(env, prov, rh))
    assert decision.accepted and record is not None
    assert env.store.state(EXEC) == "launch_consumed"
    again, _ = accept_launch(env, launch_record(env, prov, rh, nonce="9" * 64))
    assert (again.accepted, again.reason) == (False, "state_invalid")


def test_launch_is_denied_for_wrong_hashes_states_and_live_facts(env: Env) -> None:
    prov, rh = provisioned(env)
    cases: list[tuple[dict[str, Any], dict[str, Any], str]] = [
        ({"provision_receipt_hash": "0" * 64}, {}, "hash_mismatch"),
        ({"provision_record_hash": "0" * 64}, {}, "hash_mismatch"),
        ({}, {"facts": facts(reaper_ready=False)}, "reaper_not_ready"),
        ({}, {"facts": facts(stop_latch_clear=False)}, "stop_latch_set"),
        ({}, {"facts": facts(boot_id="x")}, "boot_mismatch"),
        ({}, {"facts": facts(peer_is_backend=False)}, "peer_not_backend"),
        ({}, {"policy": policy(real_enabled=False)}, "class_disabled"),
        ({"expires_at": NOW - 1}, {}, "expired"),
        ({"expires_at": NOW + 50_000, "issued_at": NOW}, {}, "validity_too_long"),
    ]
    for rec_over, kw, reason in cases:
        d, _ = accept_launch(env, launch_record(env, prov, rh, **rec_over), **kw)
        assert (d.accepted, d.reason) == (False, reason), reason
    assert env.store.state(EXEC) == "provisioned"
    ok, _ = accept_launch(env, launch_record(env, prov, rh))
    assert ok.accepted


def test_a_stopped_execution_can_never_launch(env: Env) -> None:
    prov, rh = provisioned(env)
    env.store.mark_stopped(EXEC)
    d, _ = accept_launch(env, launch_record(env, prov, rh))
    assert (d.accepted, d.reason) == (False, "state_invalid")


def test_a_provision_record_cannot_be_used_as_a_launch_record(env: Env) -> None:
    prov, _ = provisioned(env)
    d, _ = accept_launch_binding(
        env.signer.sign(prov),
        verifier=env.verifier,
        policy=policy(),
        facts=facts(),
        store=env.store,
    )
    assert d.reason == "signature_invalid"


# --- receipt -----------------------------------------------------------------


def make_receipt(env: Env, req: Any, **over: Any) -> tuple[Any, SignedRecord]:
    bindings = tuple(
        SlotBinding(
            slot_id=s.slot_id,
            object_kind="container" if s.kind.endswith("container") else s.kind,  # type: ignore[arg-type]
            object_id=f"{i:064x}",
            name=s.slot_id,
            labels_digest=H,
            config_digest=expected_binding_digest(s),
        )
        for i, s in enumerate(bound_slots(req))
    )
    kw: dict[str, Any] = {
        "bindings": over.pop("bindings", bindings),
        "daemon_id": "daemon-1",
        "boot_id": BOOT,
        "now_ms": NOW,
        "nonce": "7" * 64,
        "ack_id": "ack-1",
        "ack_hash": H,
    }
    kw.update(over)
    return issue_receipt(env.signer, req, **kw)


def check(env: Env, signed: SignedRecord, req: Any, **over: Any) -> Any:
    kw: dict[str, Any] = {
        "verifier": env.verifier,
        "boot_id": BOOT,
        "now_ms": NOW + 1,
        "daemon_id": "daemon-1",
    }
    kw.update(over)
    return verify_receipt(signed, req, **kw)


def test_a_faithful_receipt_verifies_and_entries_carry_no_binding(env: Env) -> None:
    req = request(mode="internal_only")
    receipt, signed = make_receipt(env, req)
    assert receipt.all_slots_bound
    assert check(env, signed, req) == receipt


def test_receipt_defects_are_each_refused(env: Env) -> None:
    req = request()
    receipt, signed = make_receipt(env, req)
    other = request(request_id="9" * 64)
    assert pytest_raises_reason(lambda: check(env, signed, other)) == "request_hash_mismatch"
    assert pytest_raises_reason(lambda: check(env, signed, req, boot_id="x")) == "boot_mismatch"
    assert pytest_raises_reason(lambda: check(env, signed, req, now_ms=NOW + 70_000)) == "expired"
    assert (
        pytest_raises_reason(lambda: check(env, signed, req, daemon_id="d2")) == "daemon_mismatch"
    )
    foreign = RecordVerifier(RecordSigner.generate().public_key)
    assert (
        pytest_raises_reason(lambda: check(env, signed, req, verifier=foreign))
        == "signature_invalid"
    )

    extra = (*receipt.bindings, replace_binding(receipt.bindings[0], slot_id="ghost"))
    _, s_extra = make_receipt(env, req, bindings=extra)
    assert pytest_raises_reason(lambda: check(env, s_extra, req)) == "not_all_slots_bound"
    missing = receipt.bindings[1:]
    _, s_missing = make_receipt(env, req, bindings=missing)
    assert pytest_raises_reason(lambda: check(env, s_missing, req)) == "not_all_slots_bound"

    widened = tuple(
        replace_binding(b, config_digest="0" * 64) if b.object_kind == "container" else b
        for b in receipt.bindings
    )
    _, s_wide = make_receipt(env, req, bindings=widened)
    assert pytest_raises_reason(lambda: check(env, s_wide, req)) == "binding_digest_mismatch"

    with pytest.raises(ValidationError):
        make_receipt(env, req, ack_id="")


def replace_binding(b: SlotBinding, **over: Any) -> SlotBinding:
    return SlotBinding(**{**b.model_dump(), **over})


def pytest_raises_reason(fn: Any) -> str:
    try:
        fn()
    except ReceiptError as exc:
        return exc.reason
    raise AssertionError("expected ReceiptError")


# --- isolation ---------------------------------------------------------------


def test_the_broker_package_imports_nothing_from_the_backends_db_or_services() -> None:
    root = Path(__file__).resolve().parents[1] / "app" / "creation_broker"
    forbidden = ("app.db", "app.services", "app.api", "app.core", "app.domain", "app.repositories")
    # Standalone process helpers (they import nothing from app); the rest of app.core stays out.
    standalone = {
        "app.core.audit_journal", "app.core.boot_clock", "app.core.sd_notify",
        "app.core.socket_activation",
    }  # fmt: skip
    offenders: list[str] = []
    for path in root.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            names: list[str] = []
            if isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            offenders += [
                f"{path.name}: {n}"
                for n in names
                if n.startswith(forbidden) and n not in standalone
            ]
    assert offenders == []
