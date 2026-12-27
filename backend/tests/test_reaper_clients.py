"""Host-free tests for the broker-side and backend-side reaper clients and epoch alignment."""

from __future__ import annotations

import json
import os
import socket
import stat
import struct
import threading
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.ports import PortError
from app.creation_broker.signing import RecordSigner, RecordVerifier
from app.forwarder.config import load_config as load_forwarder
from app.phase_switch.config import load_config as load_phase
from app.phase_switch.models import ATTESTATION_DOMAIN, NoAssessmentAttestation
from app.reaper.engine import Reaper, Role
from app.reaper.models import SIGNING_DOMAIN
from app.reaper_service.broker_client import ReaperBrokerClient, intent_for
from app.reaper_service.epoch import EpochError, align, read_epoch
from app.reaper_service.epoch import main as epoch_main
from app.reaper_service.phase import phase_issuer
from app.reaper_service.server import DescribeInfo, Dispatcher, encode_reply
from app.reaper_service.wire import MAX_REPLY, UdsRpc, WireError, parse_reply
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.reaper_client import ReaperBackendClient
from tests.broker_service_helpers import BACKEND_UID, Service, plain_request
from tests.creation_broker_helpers import BOOT as BROKER_BOOT
from tests.creation_broker_helpers import EXEC, NOW, provision_record
from tests.phase_helpers import INSTALL as PHASE_INSTALL
from tests.reaper_helpers import INSTALL, World
from tests.reaper_helpers import intent as reaper_intent

NS = NOW * 1_000_000
FP = "e" * 64
LAB = Path(__file__).resolve().parents[2] / "deploy" / "lab"


class Clock:
    def __init__(self, boot_id: str = BROKER_BOOT) -> None:
        self.boot_id = boot_id
        self.ns = NS

    def boot_ns(self) -> int:
        return self.ns


class LoopRpc:
    """The reaper's dispatcher behind the client wire, with the role the socket would give."""

    def __init__(self, d: Dispatcher, role: Role) -> None:
        self.d, self.role = d, role
        self.calls: list[dict[str, Any]] = []
        self.down = False

    def call(self, doc: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(doc)
        if self.down:
            raise WireError("the reaper is unreachable")
        return parse_reply(encode_reply(self.d.handle(self.role, json.dumps(doc).encode()))[4:])


class Rig:
    def __init__(self, tmp: Path, boot: str = BROKER_BOOT) -> None:
        self.w = World(tmp / "ledger")
        self.clock = Clock(boot)
        k3 = self.w.signer.private_key
        self.att_signer = RecordSigner(k3, ATTESTATION_DOMAIN)
        self.reaper = Reaper(
            ledger=self.w.ledger, signer=self.w.signer, installation_id=INSTALL, boot_id=boot,
            daemon=self.w.daemon, dirs=self.w.dirs, phase_issuer=phase_issuer(self.att_signer),
            accepted_classes=frozenset({"real"}),
        )  # fmt: skip
        self.disp = Dispatcher(
            self.reaper, self.clock, DescribeInfo(self.w.daemon.engine_id, FP, frozenset({"real"}))
        )
        self.broker_rpc = LoopRpc(self.disp, Role.BROKER)
        self.backend_rpc = LoopRpc(self.disp, Role.BACKEND)
        self.client = self.broker_client(self.broker_rpc)

    def broker_client(self, rpc: Any, **over: Any) -> ReaperBrokerClient:
        kw: dict[str, Any] = {
            "installation_id": INSTALL,
            "ack_verifier": RecordVerifier(self.w.signer.public_key, SIGNING_DOMAIN),
            "attestation_verifier": RecordVerifier(self.att_signer.public_key, ATTESTATION_DOMAIN),
            "clock": self.clock,
        }
        kw.update(over)
        return ReaperBrokerClient(rpc, **kw)

    def backend(self, **over: Any) -> ReaperBackendClient:
        return ReaperBackendClient(
            self.backend_rpc, expected_epoch=over.pop("epoch", self.w.ledger.epoch)
        )


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


# --- broker-side client -------------------------------------------------------------------------


def test_register_intent_declares_every_slot_and_name_and_returns_a_verified_ack(rig: Rig) -> None:
    req = plain_request()
    ack = rig.client.register_intent(req)
    assert ack.boot_id == BROKER_BOOT and ack.expires_at_ms == req.lifetime_deadline
    assert len(ack.ack_hash) == 64 and ack.ack_id
    row = rig.w.ledger.get_intent(EXEC)
    assert row is not None and row["state"] == "registered"
    sent = intent_for(req, installation_id=INSTALL, clock=rig.clock)
    assert row["intent_hash"] == sent.digest()
    assert rig.w.ledger.expected_names(EXEC) == frozenset(sent.expected_names)
    assert (
        any(n.startswith("cs-net-") for n in sent.expected_names) and len(sent.expected_names) == 2
    )
    assert sent.slot_ids == ("net", "scan")


def test_register_intent_is_idempotent_for_the_same_request(rig: Rig) -> None:
    req = plain_request()
    assert rig.client.register_intent(req) == rig.client.register_intent(req)


def test_a_reaper_on_another_boot_refuses(tmp_path: Path) -> None:
    r = Rig(tmp_path, boot="boot-other")
    r.clock.boot_id = BROKER_BOOT  # the broker's view differs from the reaper's
    r.disp = Dispatcher(r.reaper, Clock("boot-other"), None)
    client = r.broker_client(LoopRpc(r.disp, Role.BROKER))
    with pytest.raises(PortError, match="boot_mismatch"):
        client.register_intent(plain_request())
    assert r.w.ledger.get_intent(EXEC) is None


def test_an_ack_from_another_key_or_for_another_intent_is_refused(rig: Rig) -> None:
    other = RecordVerifier(RecordSigner.generate(SIGNING_DOMAIN).public_key, SIGNING_DOMAIN)
    with pytest.raises(PortError, match="reaper_ack_invalid"):
        rig.broker_client(rig.broker_rpc, ack_verifier=other).register_intent(plain_request())

    # a genuine ack for a different execution, replayed for this request
    rig.w.register("99999999-9999-4999-8999-999999999999")
    stale = rig.w.ledger.get_intent("99999999-9999-4999-8999-999999999999")
    assert stale is not None
    stale_ack = json.loads(stale["ack_json"])

    class Replay:
        def call(self, doc: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True, "reason": None, "state": None, "data": None,
                    "ack": stale_ack, "attestation": None}  # fmt: skip

    with pytest.raises(PortError, match="reaper_ack_mismatch"):
        rig.broker_client(Replay()).register_intent(plain_request())


def test_creation_intents_must_be_declared_names_while_the_intent_is_open(rig: Rig) -> None:
    req = plain_request()
    rig.client.register_intent(req)
    names = sorted(rig.w.ledger.expected_names(EXEC))
    rig.client.record_creation_intent(EXEC, "net", "network", names[0])
    with pytest.raises(PortError, match="name_not_declared"):
        rig.client.record_creation_intent(EXEC, "scan", "container", "cs-evil")
    with pytest.raises(PortError, match="unknown_execution"):
        rig.client.record_creation_intent(
            "99999999-9999-4999-8999-999999999999", "scan", "container", names[1]
        )
    with pytest.raises(PortError, match="request_schema_invalid"):
        rig.client.record_creation_intent(EXEC, "scan", "volume", names[1])
    events = [d for _, k, d in rig.w.ledger.events(EXEC) if k == "creation_intent"]
    assert events == [f"net:network:{names[0]}"]
    rig.w.reaper.execution_finished(Role.BACKEND, EXEC)
    with pytest.raises(PortError, match="not_accepting_creations"):
        rig.client.record_creation_intent(EXEC, "scan", "container", names[1])


def test_report_created_records_evidence_and_rejects_bad_ids(rig: Rig) -> None:
    rig.client.register_intent(plain_request())
    rig.client.report_created(EXEC, {"net": "a" * 64, "scan": "b" * 64})
    assert [d for _, k, d in rig.w.ledger.events(EXEC) if k == "created_reported"] == [
        json.dumps({"net": "a" * 64, "scan": "b" * 64})
    ]
    for bad in ({"scan": "short"}, {"x" * 65: "a" * 64}):
        with pytest.raises(PortError, match="request_schema_invalid"):
            rig.client.report_created(EXEC, bad)


def test_ready_and_the_stop_latch_follow_the_reaper(rig: Rig) -> None:
    assert rig.client.ready() is True and rig.client.stop_latch_clear() is True
    rig.w.reaper.stop(Role.BACKEND, 0, "operator")
    assert rig.client.ready() is False and rig.client.stop_latch_clear() is False


def test_an_unreachable_reaper_is_a_port_error(rig: Rig) -> None:
    rig.broker_rpc.down = True
    for call in (
        rig.client.ready,
        rig.client.stop_latch_clear,
        lambda: rig.client.register_intent(plain_request()),
        lambda: rig.client.record_creation_intent(EXEC, "scan", "container", "x"),
        lambda: rig.client.report_created(EXEC, {}),
        lambda: rig.client.attest_no_assessment("daemon-1"),
    ):
        with pytest.raises(PortError, match="reaper_unavailable"):
            call()


def test_no_assessment_attestation_is_verified_before_it_is_returned(rig: Rig) -> None:
    signed = rig.client.attest_no_assessment("daemon-1")
    att = rig.client._att_v.verify(signed, NoAssessmentAttestation, "no_assessment_attestation")
    assert att.daemon_id == "daemon-1" and att.issued_boot_id == BROKER_BOOT
    with pytest.raises(PortError, match="attestation_mismatch"):
        rig.client.attest_no_assessment("another-daemon")
    wrong = RecordVerifier(RecordSigner.generate(ATTESTATION_DOMAIN).public_key, ATTESTATION_DOMAIN)
    with pytest.raises(PortError, match="attestation_invalid"):
        rig.broker_client(rig.broker_rpc, attestation_verifier=wrong).attest_no_assessment(
            "daemon-1"
        )
    rig.client.register_intent(plain_request())
    with pytest.raises(PortError, match="assessment_resources_registered"):
        rig.client.attest_no_assessment("daemon-1")


def test_the_broker_prepares_through_the_real_reaper_engine(tmp_path: Path) -> None:
    """Intent first, end to end: broker -> client -> dispatcher -> engine -> ledger."""
    svc = Service(tmp_path / "svc")
    rig = Rig(tmp_path / "reaper")
    rig.disp = Dispatcher(rig.reaper, svc.rig.clock, None)
    client = rig.broker_client(LoopRpc(rig.disp, Role.BROKER), clock=svc.rig.clock)
    broker = svc.make_broker(reaper=client)
    req = plain_request()
    reply = broker.prepare(svc.env.signer.sign(provision_record(req)), req.model_dump_json(), 1000)
    assert reply.status == "ok", reply.reason
    ledger = rig.w.ledger
    assert ledger.get_intent(EXEC) is not None
    kinds = [k for _, k, _ in ledger.events(EXEC)]
    assert kinds.count("creation_intent") == 2 and kinds.count("created_reported") == 1
    assert kinds.index("intent_registered") < kinds.index("creation_intent")
    assert len(svc.daemon.containers) == 1 and len(svc.daemon.networks) == 1


# --- backend-side client ------------------------------------------------------------------------


def test_hello_is_a_fresh_typed_snapshot_pinned_to_the_ledger_epoch(rig: Rig) -> None:
    h = rig.backend().hello()
    assert h.boot_id == BROKER_BOOT and h.observed_at_ms == NOW and h.daemon_id == "daemon-1"
    assert h.deployment_fingerprint == FP and h.ready and not h.stop_latched
    assert h.attestation_ok and h.accepted_classes == frozenset({"real"})
    rig.w.reaper.stop(Role.BACKEND, 0, "operator")
    after = rig.backend().hello()
    assert after.stop_latched and not after.ready


def test_hello_denies_on_a_different_epoch_a_refusal_or_a_bad_reply(rig: Rig) -> None:
    with pytest.raises(ClientUnavailable, match="ledger_epoch_mismatch"):
        rig.backend(epoch="0" * 32).hello()
    rig.backend_rpc.down = True
    with pytest.raises(ClientUnavailable):
        rig.backend().hello()
    rig.backend_rpc.down = False
    bare = ReaperBackendClient(
        LoopRpc(Dispatcher(rig.reaper, rig.clock, None), Role.BACKEND),
        expected_epoch=rig.w.ledger.epoch,
    )
    with pytest.raises(ClientUnavailable, match="describe_unavailable"):
        bare.hello()


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d.pop("boot_id"),
        lambda d: d.update(deployment_fingerprint="short"),
        lambda d: d.update(ready="yes"),
        lambda d: d.update(observed_at_ms=True),
        lambda d: d.update(observed_at_ms=-1),
        lambda d: d.update(accepted_classes="real"),
        lambda d: d.update(daemon_id=""),
    ],
)
def test_a_malformed_hello_is_unavailable(rig: Rig, edit: Any) -> None:
    class Bad:
        def call(self, doc: dict[str, Any]) -> dict[str, Any]:
            out = rig.backend_rpc.call(doc)
            edit(out["data"])
            return out

    with pytest.raises(ClientUnavailable):
        ReaperBackendClient(Bad(), expected_epoch=rig.w.ledger.epoch).hello()


def test_the_expected_epoch_must_be_an_epoch() -> None:
    with pytest.raises(ValueError):
        ReaperBackendClient(LoopRpc.__new__(LoopRpc), expected_epoch="nope")


def test_the_backend_lifecycle_verbs_reach_the_engine(rig: Rig) -> None:
    c = rig.backend()
    assert c.handshake(1, None).ok
    assert c.liveness(1, 1).ok and not c.liveness(1, 1).ok
    rig.client.register_intent(plain_request())
    assert c.execution_finished(EXEC).ok and c.credentials_revoked(EXEC).ok
    att = c.get_attestation(EXEC)
    assert att.ok and att.attestation is not None
    assert c.get_attestation("99999999-9999-4999-8999-999999999999").reason == "unknown_execution"
    assert c.status().state == "ready"
    stopped = c.stop(1, "operator")
    assert stopped.ok and rig.w.ledger.latch_set()
    refused = c.reset_latch(backend_stopped=True)
    assert not refused.ok and refused.reason == "stop_not_complete"


def test_the_backend_cannot_use_broker_verbs_even_through_its_client(rig: Rig) -> None:
    out = rig.backend_rpc.call(
        {"verb": "register_intent", "request": reaper_intent().model_dump_json()}
    )
    assert out["ok"] is False and out["reason"] == "method_not_permitted"


# --- wire ---------------------------------------------------------------------------------------


def test_parse_reply_rejects_anything_but_the_closed_shape() -> None:
    good = {
        "ok": True,
        "reason": None,
        "state": None,
        "ack": None,
        "attestation": None,
        "data": None,
    }
    assert parse_reply(json.dumps(good).encode())["ok"] is True
    bads = [
        b"nope",
        b"[]",
        json.dumps({**good, "extra": 1}).encode(),
        json.dumps({**good, "ok": 1}).encode(),
        json.dumps({"ok": True}).encode(),
    ]
    for bad in bads:
        with pytest.raises(WireError):
            parse_reply(bad)


def _serve_once(path: Path, reply: bytes, *, read_first: bool = True) -> threading.Thread:
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(path))
    srv.listen(1)

    def run() -> None:
        conn, _ = srv.accept()
        with conn, srv:
            if read_first:
                conn.recv(65536)
            conn.sendall(reply)

    t = threading.Thread(target=run)
    t.start()
    return t


def test_the_uds_client_round_trips_and_bounds_what_it_accepts(tmp_path: Path) -> None:
    import tempfile

    short = Path(tempfile.mkdtemp(prefix="rc"))
    try:
        body = json.dumps(
            {
                "ok": True,
                "reason": None,
                "state": "ready",
                "ack": None,
                "attestation": None,
                "data": None,
            }
        ).encode()
        t = _serve_once(short / "a.sock", struct.pack(">I", len(body)) + body)
        out = UdsRpc(short / "a.sock", timeout_s=3).call({"verb": "status"})
        t.join(3)
        assert out["state"] == "ready"
        for i, raw in enumerate(
            (struct.pack(">I", MAX_REPLY + 1), struct.pack(">I", 0), b"\x00\x00", b"")
        ):
            t = _serve_once(short / f"b{i}.sock", raw)
            with pytest.raises(WireError):
                UdsRpc(short / f"b{i}.sock", timeout_s=1).call({"verb": "status"})
            t.join(3)
        with pytest.raises(WireError):
            UdsRpc(short / "missing.sock").call({"verb": "status"})
    finally:
        import shutil

        shutil.rmtree(short, ignore_errors=True)


# --- accepted_epoch alignment -------------------------------------------------------------------


def staged(tmp: Path, name: str, mode: int = 0o644) -> Path:
    dst = tmp / name.removesuffix(".example")
    dst.write_bytes((LAB / "etc" / name).read_bytes())
    dst.chmod(mode)
    return dst


def ledger_dir(tmp: Path) -> tuple[Path, str]:
    from app.reaper.ledger import Ledger

    d = tmp / "state"
    ledger = Ledger.open(d)
    epoch = ledger.epoch
    ledger.close()
    return d, epoch


UID = os.geteuid()


def fwd_check(p: Path) -> object:
    return load_forwarder(p, root_uid=UID)


def phase_check(p: Path) -> object:
    return load_phase(p, root_uid=UID)


def test_alignment_shows_first_and_changes_only_with_apply(tmp_path: Path) -> None:
    state, epoch = ledger_dir(tmp_path)
    assert read_epoch(state) == epoch
    cfg = staged(tmp_path, "forwarder.json.example")
    before = cfg.read_bytes()
    plan = align(cfg, epoch, validate=fwd_check, apply=False, root_uid=UID)
    assert plan.changed and plan.before is None and cfg.read_bytes() == before
    plan = align(cfg, epoch, validate=fwd_check, apply=True, root_uid=UID)
    assert plan.changed
    assert load_forwarder(cfg, root_uid=UID).core.accepted_epoch == epoch
    assert stat.S_IMODE(cfg.stat().st_mode) == 0o644
    again = align(cfg, epoch, validate=fwd_check, apply=True, root_uid=UID)
    assert not again.changed
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_alignment_covers_the_phase_switch_config_too(tmp_path: Path) -> None:
    _state, epoch = ledger_dir(tmp_path)
    cfg = staged(tmp_path, "phase-switch.json.example")
    align(cfg, epoch, validate=phase_check, apply=True, root_uid=UID)
    assert load_phase(cfg, root_uid=UID).core.accepted_epoch == epoch
    assert json.loads(cfg.read_text())["broker_uid"] == 994  # nothing else changed


def test_a_different_pinned_epoch_needs_an_explicit_replace(tmp_path: Path) -> None:
    _state, epoch = ledger_dir(tmp_path)
    cfg = staged(tmp_path, "forwarder.json.example")
    align(cfg, "0" * 32, validate=fwd_check, apply=True, root_uid=UID)
    with pytest.raises(EpochError, match="--replace"):
        align(cfg, epoch, validate=fwd_check, apply=True, root_uid=UID)
    assert load_forwarder(cfg, root_uid=UID).core.accepted_epoch == "0" * 32
    align(cfg, epoch, validate=fwd_check, apply=True, replace=True, root_uid=UID)
    assert load_forwarder(cfg, root_uid=UID).core.accepted_epoch == epoch


def test_a_config_the_loader_would_reject_is_never_replaced(tmp_path: Path) -> None:
    _state, epoch = ledger_dir(tmp_path)
    cfg = staged(tmp_path, "forwarder.json.example")
    before = cfg.read_bytes()

    def reject(_: Path) -> object:
        raise ValueError("loader says no")

    with pytest.raises(ValueError):
        align(cfg, epoch, validate=reject, apply=True, root_uid=UID)
    assert cfg.read_bytes() == before
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_unsafe_configs_and_bad_epochs_refuse(tmp_path: Path) -> None:
    _state, epoch = ledger_dir(tmp_path)
    loose = staged(tmp_path, "forwarder.json.example", 0o666)
    with pytest.raises(EpochError):
        align(loose, epoch, validate=fwd_check, apply=True, root_uid=UID)
    ok = staged(tmp_path, "phase-switch.json.example")
    with pytest.raises(EpochError):
        align(ok, epoch, validate=phase_check, apply=True, root_uid=UID + 1)
    with pytest.raises(EpochError):
        align(ok, "not-an-epoch", validate=phase_check, apply=True, root_uid=UID)
    with pytest.raises(EpochError):
        align(tmp_path / "absent.json", epoch, validate=phase_check, apply=True, root_uid=UID)
    link = tmp_path / "link.json"
    link.symlink_to(ok)
    with pytest.raises(EpochError):
        align(link, epoch, validate=phase_check, apply=True, root_uid=UID)


def test_the_epoch_must_come_from_a_consistent_ledger(tmp_path: Path) -> None:
    state, _epoch = ledger_dir(tmp_path)
    (state / "reaper.epoch").write_text("0" * 32)
    with pytest.raises(EpochError, match="disagree"):
        read_epoch(state)
    (state / "reaper.epoch").write_text("garbage")
    with pytest.raises(EpochError):
        read_epoch(state)
    (state / "reaper.epoch").unlink()
    with pytest.raises(EpochError):
        read_epoch(state)
    with pytest.raises(EpochError):
        read_epoch(tmp_path / "nowhere")


def test_the_cli_refuses_without_root_ownership_and_without_targets(
    tmp_path: Path, capsys: Any
) -> None:
    state, _ = ledger_dir(tmp_path)
    assert epoch_main(["--state-dir", str(state)]) == 2
    cfg = staged(tmp_path, "forwarder.json.example")
    # not root-owned when this test runs unprivileged: refused, nothing written
    code = epoch_main(["--state-dir", str(state), "--forwarder-config", str(cfg), "--apply"])
    if os.geteuid() != 0:
        assert code == 3 and "refused" in capsys.readouterr().err
        assert json.loads(cfg.read_text()).get("accepted_epoch") is None


# --- configuration plumbing ---------------------------------------------------------------------


def test_the_broker_config_takes_reaper_socket_and_k3_pin_together(tmp_path: Path) -> None:
    from app.creation_broker.config import ConfigError, load_config
    from tests.test_creation_broker_service import base_config, put_cfg

    uid = os.geteuid()
    cfg = load_config(
        put_cfg(tmp_path, base_config(reaper_socket="/run/cybersentinel/reaper-broker.sock",
                                      k3_pin="/etc/cybersentinel/pins/creation-broker/K3.pub.json")),
        root_uid=uid,
    )  # fmt: skip
    assert cfg.reaper_socket == Path("/run/cybersentinel/reaper-broker.sock") and cfg.k3_pin
    for only in ({"reaper_socket": "/run/x.sock"}, {"k3_pin": "/etc/k3.json"}):
        with pytest.raises(ConfigError):
            load_config(put_cfg(tmp_path, base_config(**only)), root_uid=uid)
    assert load_config(put_cfg(tmp_path, base_config()), root_uid=uid).reaper_socket is None


def test_reaper_config_fingerprint_and_classes(tmp_path: Path) -> None:
    from app.reaper_service.config import ConfigError, load_config
    from tests.test_reaper_service import good_cfg, put

    uid = os.geteuid()
    cfg = load_config(put(tmp_path, good_cfg(accepted_classes=["real"])), root_uid=uid)
    assert cfg.accepted_classes == frozenset({"real"}) and cfg.deployment_fingerprint == "f" * 64
    assert load_config(put(tmp_path, good_cfg()), root_uid=uid).accepted_classes == frozenset()
    for over in ({"deployment_fingerprint": "x"}, {"accepted_classes": ["mock"]},
                 {"accepted_classes": "real"}):  # fmt: skip
        with pytest.raises(ConfigError):
            load_config(put(tmp_path, good_cfg(**over)), root_uid=uid)


_ = (BACKEND_UID, PHASE_INSTALL)
