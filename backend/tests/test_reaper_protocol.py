"""Host-free reaper protocol tests against fake daemon and directory ports (ADR-017)."""

from __future__ import annotations

import ast
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.signing import RecordSigner, RecordVerifier, SignatureError
from app.reaper.attestation import AttestationError, project, verify_attestation
from app.reaper.engine import Role
from app.reaper.ledger import DB_NAME, MARKER_NAME, Ledger, LedgerError, LedgerUnavailable
from app.reaper.models import (
    LAPSE_MS,
    RETRY_BUDGET,
    SIGNING_DOMAIN,
    Attestation,
    Checkpoint,
    IntentAck,
)
from app.services.real_launch.projection import REQUIRED_CLASSES, _verified_claim_problem
from tests.reaper_helpers import (
    DEADLINE_NS,
    EXEC,
    EXEC2,
    INSTALL,
    NOW_NS,
    World,
    intent,
    labels,
    res,
)


@pytest.fixture
def w(tmp_path: Path) -> World:
    return World(tmp_path / "ledger")


def finish(w: World, execution_id: str = EXEC) -> Any:
    """Trigger, witness credentials, run one pass."""
    w.reaper.execution_finished(Role.BACKEND, execution_id)
    w.reaper.credentials_revoked(Role.BACKEND, execution_id)
    return w.reaper.run_cleanup_pass(execution_id, now_ns=NOW_NS)


# --- intents -----------------------------------------------------------------


def test_broker_registers_an_intent_and_gets_a_signed_ack(w: World) -> None:
    reply = w.register()
    assert reply.ok and reply.ack is not None
    ack = w.verifier.verify(reply.ack, IntentAck, "ack")
    assert ack.execution_id == EXEC and ack.runtime_dir.st_dev == 64769
    assert ack.ledger_epoch == w.ledger.epoch
    row = w.ledger.get_intent(EXEC)
    assert row is not None and row["state"] == "registered"
    assert w.ledger.verify_chain()


def test_an_ack_is_bound_to_the_reaper_signing_domain(w: World) -> None:
    from app.creation_broker.signing import DOMAIN

    reply = w.register()
    assert reply.ack is not None
    broker_domain = RecordVerifier(w.signer.public_key, DOMAIN)
    with pytest.raises(SignatureError):
        broker_domain.verify(reply.ack, IntentAck, "ack")


def test_the_backend_cannot_register_intents_or_other_peers_call_anything(w: World) -> None:
    body = intent().model_dump_json()
    assert (
        w.reaper.register_intent(Role.BACKEND, body, now_boot_ns=NOW_NS).reason
        == "method_not_permitted"
    )
    assert (
        w.reaper.register_intent(Role.OTHER, body, now_boot_ns=NOW_NS).reason
        == "method_not_permitted"
    )
    assert w.ledger.get_intent(EXEC) is None
    for call in (
        lambda: w.reaper.execution_finished(Role.BROKER, EXEC),
        lambda: w.reaper.credentials_revoked(Role.BROKER, EXEC),
        lambda: w.reaper.stop(Role.BROKER, 0, "x"),
        lambda: w.reaper.get_attestation(Role.OTHER, EXEC),
        lambda: w.reaper.liveness(Role.BROKER, 0, 1, 0),
        lambda: w.reaper.hello(Role.BROKER, 1, None),
        lambda: w.reaper.status(Role.BROKER),
        lambda: w.reaper.reset_latch(Role.BROKER, backend_stopped=True),
    ):
        assert call().reason == "method_not_permitted"


def test_registration_is_idempotent_and_a_conflicting_intent_keeps_the_original(w: World) -> None:
    first = w.register()
    again = w.register()
    assert again.ok and again.ack == first.ack
    clash = w.register(request_hash="b" * 64)
    assert (clash.ok, clash.reason) == (False, "conflicting_intent")
    row = w.ledger.get_intent(EXEC)
    assert row is not None and row["intent_hash"] == intent().digest()
    assert any(k == "conflicting_intent" for _, k, _ in w.ledger.events(EXEC))


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"installation_id": EXEC2}, "installation_mismatch"),
        ({"boot_id": "other"}, "boot_mismatch"),
        ({"deadline_boot_ns": NOW_NS}, "deadline_invalid"),
        ({"daemon_id": "daemon-2"}, "daemon_mismatch"),
    ],
)
def test_intent_denials(w: World, over: dict[str, Any], reason: str) -> None:
    assert w.register(**over).reason == reason
    assert w.ledger.get_intent(EXEC) is None


def test_malformed_and_unavailable_cases(w: World) -> None:
    assert (
        w.reaper.register_intent(Role.BROKER, '{"x": 1}', now_boot_ns=NOW_NS).reason
        == "request_schema_invalid"
    )
    w.dirs.unavailable = True
    assert w.register().reason == "port_unavailable"
    w.dirs.unavailable = False
    w.daemon.unavailable = True
    assert w.register().reason == "port_unavailable"


# --- ledger ------------------------------------------------------------------


def raw(w: World) -> sqlite3.Connection:
    return sqlite3.connect(w.directory / DB_NAME, isolation_level=None)


def test_verified_is_final_and_nothing_is_deleted(w: World) -> None:
    w.register()
    w.populate()
    assert finish(w).state == "verified"
    db = raw(w)
    with pytest.raises(sqlite3.IntegrityError, match="verified is final"):
        db.execute("UPDATE intents SET state='pending' WHERE execution_id=?", (EXEC,))
    with pytest.raises(sqlite3.IntegrityError, match="cannot be deleted"):
        db.execute("DELETE FROM intents")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("DELETE FROM ledger_events")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("UPDATE ledger_events SET kind='x'")
    with pytest.raises(LedgerError):
        w.ledger.transition(EXEC, "pending", "reopen")


def test_intent_identity_cannot_be_rewritten(w: World) -> None:
    w.register()
    db = raw(w)
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        db.execute("UPDATE intents SET daemon_id='other'")
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("UPDATE intents SET installation_id=''")  # also violates identity/CHECK


def test_a_tampered_event_is_detected_and_blocks_reopen(w: World) -> None:
    w.register()
    w.reaper.execution_finished(Role.BACKEND, EXEC)
    assert w.ledger.verify_chain()
    db = raw(w)
    db.execute("DROP TRIGGER events_no_update")
    db.execute("UPDATE ledger_events SET detail='edited' WHERE seq=1")
    assert not w.ledger.verify_chain()
    w.ledger.close()
    with pytest.raises(LedgerUnavailable):
        Ledger.open(w.directory)


def test_missing_swapped_or_unmarked_ledgers_are_unavailable(tmp_path: Path) -> None:
    d = tmp_path / "l"
    Ledger.open(d).close()
    (d / MARKER_NAME).write_text("0" * 32)
    with pytest.raises(LedgerUnavailable):
        Ledger.open(d)
    (d / MARKER_NAME).unlink()
    with pytest.raises(LedgerUnavailable):
        Ledger.open(d)
    d2 = tmp_path / "l2"
    Ledger.open(d2).close()
    (d2 / DB_NAME).unlink()
    with pytest.raises(LedgerUnavailable):
        Ledger.open(d2)


def test_state_survives_a_restart(w: World) -> None:
    w.register()
    w.ledger.close()
    again = Ledger.open(w.directory)
    row = again.get_intent(EXEC)
    assert row is not None and row["state"] == "registered"
    assert again.verify_chain()


def test_ownership_unknown_needs_evidence_not_a_flag(w: World) -> None:
    w.register()
    w.populate()
    w.daemon.resources[res(9).id] = res(9, **{"cybersentinel.installation_id": EXEC2})
    w.reaper.execution_finished(Role.BACKEND, EXEC)
    out = w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS)
    assert out.state == "ownership_unknown"
    again = w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS)
    assert (again.skipped, again.reason) == (True, "evidence_required")
    w.reaper.credentials_revoked(Role.BACKEND, EXEC)  # evidence event after the transition
    assert w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).state == "ownership_unknown"


# --- cleanup -----------------------------------------------------------------


def test_clean_execution_is_verified_with_the_right_witnesses(w: World) -> None:
    w.register()
    w.populate()
    out = finish(w)
    assert out.state == "verified" and out.attestation is not None
    assert w.daemon.resources == {}
    assert w.daemon.removed == [res(1).id, res(2, "network").id]  # container before network
    assert w.dirs.removed_entries == ["proxy.sock"] and w.dirs.dir_removals == 1
    att = verify_attestation(
        out.attestation,
        verifier=w.verifier,
        installation_id=INSTALL,
        ledger_epoch=w.ledger.epoch,
        last_seq=0,
        projected_state=None,
    )
    kinds = {x.resource_class: (x.witness, x.clean) for x in att.witnesses}
    assert kinds == {
        "containers": ("daemon_reported", True),
        "networks": ("daemon_reported", True),
        "runtime_files": ("reaper", True),
        "credentials": ("backend", True),
    }
    assert att.state == "verified"
    skipped = w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS)
    assert skipped.skipped and skipped.state == "verified"


def test_without_a_credential_witness_the_row_is_not_verified(w: World) -> None:
    w.register()
    w.populate()
    w.reaper.execution_finished(Role.BACKEND, EXEC)
    out = w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS)
    assert (out.state, out.reason) == ("pending", "credentials_unwitnessed")
    w.reaper.credentials_revoked(Role.BACKEND, EXEC)
    assert w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).state == "verified"


def test_a_restarted_backend_is_credential_evidence(w: World) -> None:
    w.register()
    w.populate()
    assert w.reaper.hello(Role.BACKEND, 1, None).ok
    assert w.ledger.credential_evidence(EXEC) == "backend_restarted"
    w.reaper.execution_finished(Role.BACKEND, EXEC)
    assert w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).state == "verified"


def test_a_daemon_with_another_engine_id_is_never_touched(w: World) -> None:
    w.register()
    w.populate()
    w.daemon.engine = "daemon-2"
    out = finish(w)
    assert (out.state, out.reason) == ("pending", "daemon_mismatch")
    assert w.daemon.removed == [] and len(w.daemon.resources) == 2


def test_an_unreachable_forwarder_leaves_the_row_pending_then_failed_by_budget(w: World) -> None:
    w.register()
    w.populate()
    w.daemon.unavailable = True
    w.reaper.execution_finished(Role.BACKEND, EXEC)
    w.reaper.credentials_revoked(Role.BACKEND, EXEC)
    states = [w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).state for _ in range(RETRY_BUDGET)]
    assert states[:-1] == ["pending"] * (RETRY_BUDGET - 1) and states[-1] == "failed"
    assert w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).reason == "not_triggered"
    w.daemon.unavailable = False
    assert w.reaper.operator_retry(EXEC, "ops").ok
    assert w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).state == "verified"
    assert any(k == "operator_retry" for _, k, _ in w.ledger.events(EXEC))
    assert w.reaper.operator_retry(EXEC, "ops").reason == "not_failed"


@pytest.mark.parametrize(
    "make",
    [
        lambda: res(5, **{"cybersentinel.installation_id": EXEC2}),
        lambda: res(5, **{"cybersentinel.owner": "someone"}),
        lambda: res(5, **{"cybersentinel.runtime_kind": "rootful"}),
        lambda: res(5),  # control: fully matching labels are owned and cleaned
    ],
)
def test_resources_failing_ownership_are_left_alone(w: World, make: Any) -> None:
    w.register()
    w.populate()
    stray = make()
    w.daemon.resources[stray.id] = stray
    out = finish(w)
    if stray.labels == labels():  # control case: fully matching labels are owned
        assert out.state == "verified"
        return
    assert (out.state, out.reason) == ("ownership_unknown", "unowned_resource")
    assert stray.id in w.daemon.resources and stray.id not in w.daemon.removed
    assert res(1).id not in w.daemon.resources  # the clearly owned objects were still cleaned


def test_a_short_id_is_never_a_deletion_key(w: World) -> None:
    from app.reaper.models import Resource

    w.register()
    w.populate()
    short = Resource(id="abc123", kind="container", name="x", labels=labels())
    w.daemon.resources[short.id] = short
    out = finish(w)
    assert out.reason == "unowned_resource" and "abc123" in w.daemon.resources


def test_labels_changed_between_listing_and_removal_abort_the_kill(w: World) -> None:
    w.register()
    w.populate()
    w.daemon.relabel_on_inspect[res(1).id] = labels(**{"cybersentinel.owner": "attacker"})
    out = finish(w)
    assert out.state == "ownership_unknown"
    assert res(1).id not in w.daemon.removed


@pytest.mark.parametrize(
    ("entries", "identity", "reason"),
    [
        ([("sub", "dir")], True, "runtime_dir_unexpected_content"),
        ([("link", "symlink")], True, "runtime_dir_unexpected_content"),
        ([("a.sock", "socket")], False, "runtime_dir_identity_changed"),
    ],
)
def test_unexpected_runtime_dir_content_is_never_deleted(
    w: World, entries: list[tuple[str, str]], identity: bool, reason: str
) -> None:
    w.register()
    w.dirs.state[EXEC]["entries"] = entries
    w.dirs.state[EXEC]["identity"] = identity
    out = finish(w)
    assert (out.state, out.reason) == ("ownership_unknown", reason)
    assert w.dirs.removed_entries == [] and w.dirs.dir_removals == 0


def test_a_removal_that_did_not_happen_is_not_believed(w: World) -> None:
    w.register()
    w.populate()
    w.daemon.ignore_remove = True
    out = finish(w)
    assert (out.state, out.reason) == ("pending", "resources_remaining")


def test_a_socket_still_bound_blocks_verification(w: World) -> None:
    w.register()
    w.populate()
    w.dirs.state[EXEC]["bound"] = True
    out = finish(w)
    assert out.state == "pending" and out.reason == "runtime_dir_remaining"


def test_a_held_lease_skips_and_an_expired_one_is_taken_over(w: World) -> None:
    w.register()
    w.populate()
    w.reaper.execution_finished(Role.BACKEND, EXEC)
    assert w.ledger.take_lease(EXEC, "other-cleaner", NOW_NS, 1_000)
    held = w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS + 10)
    assert (held.skipped, held.reason) == (True, "lease_held")
    w.reaper.credentials_revoked(Role.BACKEND, EXEC)
    taken = w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS + 10_000)
    assert taken.state == "verified"


def test_orphans_and_late_resources_are_recorded_never_deleted(w: World) -> None:
    stray = res(7, execution_id=EXEC2)
    w.daemon.resources[stray.id] = stray
    assert w.reaper.sweep_orphans() == [stray.id]
    assert w.reaper.sweep_orphans() == []  # recorded once
    assert stray.id in w.daemon.resources and w.daemon.removed == []

    w.register()
    w.populate()
    assert finish(w).state == "verified"
    late = res(8)
    w.daemon.resources[late.id] = late
    assert w.reaper.sweep_orphans() == [late.id]
    row = w.ledger.get_intent(EXEC)
    assert row is not None and row["state"] == "verified"  # not reopened
    assert any(k == "late_resource" for _, k, _ in w.ledger.events(EXEC))


# --- triggers, liveness, stop -------------------------------------------------


def test_deadline_and_earlier_boot_both_trigger_cleanup(w: World) -> None:
    w.register()
    w.register(EXEC2, boot_id="boot-1")
    assert w.reaper.sweep_deadlines(NOW_NS + 1) == []
    assert sorted(w.reaper.sweep_deadlines(DEADLINE_NS)) == sorted([EXEC, EXEC2])
    row = w.ledger.get_intent(EXEC)
    assert row is not None and row["state"] == "pending" and row["reason"] == "deadline"
    assert w.reaper.startup_reconcile(DEADLINE_NS) == sorted([EXEC, EXEC2])


def test_heartbeat_rules_and_lapse(w: World) -> None:
    assert w.reaper.hello(Role.BACKEND, 3, None).ok
    assert w.reaper.hello(Role.BACKEND, 2, None).reason == "stale_generation"
    assert w.reaper.liveness(Role.BACKEND, 3, 1, 1000).ok
    assert w.reaper.liveness(Role.BACKEND, 3, 1, 2000).reason == "counter_not_increasing"
    assert w.reaper.liveness(Role.BACKEND, 2, 9, 2000).reason == "stale_generation"
    w.register()
    w.register(EXEC2)
    assert w.reaper.check_liveness(1000 + LAPSE_MS - 1) == []
    assert sorted(w.reaper.check_liveness(1000 + LAPSE_MS)) == sorted([EXEC, EXEC2])
    assert w.reaper.check_liveness(1000 + LAPSE_MS * 2) == []  # once
    assert not w.ledger.latch_set()  # not a user stop
    assert w.reaper.status_name() == "degraded"
    assert w.register("33333333-3333-4333-8333-333333333334").reason == "not_accepting_intents"
    assert w.reaper.hello(Role.BACKEND, 3, None).reason == "needs_higher_generation"
    assert w.reaper.hello(Role.BACKEND, 4, None).ok
    assert w.reaper.status_name() == "ready"
    assert w.register("33333333-3333-4333-8333-333333333334").ok


def test_hello_blocks_ready_when_the_backend_has_seen_a_newer_ledger(w: World) -> None:
    w.register()
    mine = w.ledger.checkpoint()
    ahead = Checkpoint(mine.epoch, mine.seq + 1, mine.head_hash)
    assert w.reaper.hello(Role.BACKEND, 1, ahead).reason == "rollback_suspected"
    other_epoch = Checkpoint("e" * 32, 1, mine.head_hash)
    assert w.reaper.hello(Role.BACKEND, 1, other_epoch).reason == "rollback_suspected"
    assert w.reaper.hello(Role.BACKEND, 1, mine).ok


def test_stop_sets_the_latch_first_and_reset_needs_both_sides_stopped(w: World) -> None:
    w.register()
    w.populate()
    reply = w.reaper.stop(Role.BACKEND, 0, "operator")
    assert reply.ok and reply.state == "stopping"
    assert w.ledger.latch_set() and w.reaper.status_name() == "latched"
    kinds = [k for _, k, _ in w.ledger.events()]
    assert kinds.index("latch_set") < kinds.index("state:registered->pending")
    assert w.register(EXEC2).reason == "latched"
    assert w.reaper.reset_latch(Role.BACKEND, backend_stopped=True).reason == "stop_not_complete"
    with pytest.raises(sqlite3.IntegrityError, match="latch can be cleared"):
        raw(w).execute("UPDATE latch SET is_set=0")
    w.reaper.credentials_revoked(Role.BACKEND, EXEC)
    assert w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS).state == "verified"
    assert w.reaper.stop_state() == "stopped"
    assert w.reaper.reset_latch(Role.BACKEND, backend_stopped=False).reason == "stop_not_complete"
    assert w.reaper.reset_latch(Role.BACKEND, backend_stopped=True).ok
    assert not w.ledger.latch_set()


def test_the_latch_survives_a_restart(w: World) -> None:
    w.register()
    w.reaper.stop(Role.BACKEND, 0, "operator")
    w.ledger.close()
    assert Ledger.open(w.directory).latch_set()


def test_stop_state_reports_failures_honestly(w: World) -> None:
    w.register()
    w.populate()
    w.daemon.unavailable = True
    w.reaper.stop(Role.BACKEND, 0, "operator")
    for _ in range(RETRY_BUDGET):
        w.reaper.run_cleanup_pass(EXEC, now_ns=NOW_NS)
    assert w.reaper.stop_state() == "stop_failed"


# --- backend-side attestation checks ------------------------------------------


def test_the_backend_refuses_bad_replayed_or_lowering_attestations(w: World) -> None:
    w.register()
    w.populate()
    out = finish(w)
    assert out.attestation is not None
    kw: dict[str, Any] = {
        "verifier": w.verifier,
        "installation_id": INSTALL,
        "ledger_epoch": w.ledger.epoch,
        "last_seq": 0,
        "projected_state": None,
    }
    att = verify_attestation(out.attestation, **kw)
    reasons: list[tuple[str, dict[str, Any]]] = [
        (
            "signature_invalid",
            {"verifier": RecordVerifier(RecordSigner.generate().public_key, SIGNING_DOMAIN)},
        ),
        ("installation_mismatch", {"installation_id": EXEC2}),
        ("epoch_mismatch", {"ledger_epoch": "f" * 32}),
        ("seq_not_increasing", {"last_seq": att.attestation_seq}),
    ]
    for reason, over in reasons:
        with pytest.raises(AttestationError) as exc:
            verify_attestation(out.attestation, **{**kw, **over})
        assert exc.value.reason == reason

    pending = w.reaper.get_attestation(Role.BACKEND, EXEC).attestation
    assert pending is not None
    again = verify_attestation(pending, **{**kw, "last_seq": att.attestation_seq})
    assert again.attestation_seq > att.attestation_seq and again.state == "verified"
    assert project("verified", again.model_copy(update={"state": "pending"})) == "verified"
    assert project("pending", again) == "verified"
    assert project(None, again.model_copy(update={"state": "failed"})) == "failed"


def test_a_lower_state_cannot_replace_a_verified_projection(w: World) -> None:
    w.register()
    w.reaper.execution_finished(Role.BACKEND, EXEC)
    reply = w.reaper.get_attestation(Role.BACKEND, EXEC)
    assert reply.attestation is not None
    with pytest.raises(AttestationError) as exc:
        verify_attestation(
            reply.attestation,
            verifier=w.verifier,
            installation_id=INSTALL,
            ledger_epoch=w.ledger.epoch,
            last_seq=0,
            projected_state="verified",
        )
    assert exc.value.reason == "would_lower_verified"
    att = w.verifier.verify(reply.attestation, Attestation, "attestation")
    assert att.state == "pending" and att.key_id == w.verifier.key_id


# --- witnesses survive until the backend asks (Session I finding 1) ------------


def test_a_later_get_attestation_serves_the_witnesses_the_cleanup_recorded(w: World) -> None:
    """The backend can only ask; a verified claim without its witnesses was always refused."""
    w.register()
    w.populate()
    out = finish(w)
    assert out.attestation is not None
    settled = w.verifier.verify(out.attestation, Attestation, "attestation")
    assert settled.state == "verified" and len(settled.witnesses) == 4

    reply = w.reaper.get_attestation(Role.BACKEND, EXEC)
    assert reply.ok and reply.attestation is not None
    later = w.verifier.verify(reply.attestation, Attestation, "attestation")
    assert later.state == "verified" and later.attestation_seq > settled.attestation_seq
    assert later.witnesses == settled.witnesses
    assert {x.resource_class for x in later.witnesses} == REQUIRED_CLASSES
    assert _verified_claim_problem(later) is None


def test_a_state_set_without_witnesses_is_served_with_none(w: World) -> None:
    """Fail closed: nothing is invented, so a verified claim would be refused by the backend."""
    w.register()
    for detail in ("", "garbage", "witnesses=[{", 'witnesses={"a":1}', 'witnesses=[{"x":1}]'):
        w.ledger.transition(EXEC, "pending", "forced", detail=detail)
        reply = w.reaper.get_attestation(Role.BACKEND, EXEC)
        assert reply.attestation is not None
        att = w.verifier.verify(reply.attestation, Attestation, "attestation")
        assert att.witnesses == (), detail


def test_the_witnesses_are_recorded_in_the_same_event_as_the_state(w: World) -> None:
    w.register()
    w.populate()
    finish(w)
    row = w.ledger.get_intent(EXEC)
    assert row is not None and row["state"] == "verified"
    detail = w.ledger.state_event_detail(EXEC)
    assert detail is not None and detail.startswith("all_classes_clean|witnesses=[")
    assert w.ledger.state_event_detail("no-such-execution") is None
    assert w.ledger.verify_chain()


# --- isolation ----------------------------------------------------------------


def test_the_reaper_imports_only_itself_and_the_shared_protocol_primitives() -> None:
    root = Path(__file__).resolve().parents[1] / "app" / "reaper"
    allowed = ("app.reaper", "app.creation_broker.canonical", "app.creation_broker.signing")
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
                if n.startswith("app.") and not n.startswith(allowed)
            ]
    assert offenders == []
