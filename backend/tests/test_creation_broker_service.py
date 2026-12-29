"""Host-free tests for the creation-broker service (ADR-020 §6.5, §7.2.3, §7.4, §18.1)."""

from __future__ import annotations

import json
import os
import socket
import struct
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.broker import FINAL_SPEC_SCHEMA
from app.creation_broker.config import ConfigError, K2Source, load_config
from app.creation_broker.daemon import DaemonError, UdsBrokerDaemon
from app.creation_broker.main import load_k2
from app.creation_broker.ports import NoEntryVerifier, NoSlotProvider, UnavailableReaper
from app.creation_broker.receipt import verify_receipt
from app.creation_broker.records import ProvisionReceipt
from app.creation_broker.replay_store import ReplayStore
from app.creation_broker.service import (
    MAX_FRAME,
    BrokerServer,
    decode_request,
    encode_reply,
    read_frame,
)
from app.creation_broker.signing import SignedRecord
from app.phase_switch.core import encode_frame
from tests.broker_service_helpers import BACKEND_UID, Service, plain_request
from tests.creation_broker_helpers import BOOT, EXEC, NOW, request
from tests.phase_helpers import SEC

pytestmark = pytest.mark.filterwarnings("ignore")


@pytest.fixture
def svc(tmp_path: Path) -> Service:
    return Service(tmp_path)


def ok_prepare(svc: Service) -> tuple[Any, Any, Any]:
    reply, req, prov = svc.prepare()
    assert reply.status == "ok", reply.reason
    return reply, req, prov


# --- prepare ------------------------------------------------------------------------------------


def test_prepare_creates_not_started_objects_and_issues_a_verifiable_receipt(svc: Service) -> None:
    reply, req, _ = ok_prepare(svc)
    receipt = verify_receipt(
        reply.receipt,
        req,
        verifier=_verifier(svc),
        boot_id=BOOT,
        now_ms=NOW + 1,
        daemon_id="daemon-1",
    )
    assert receipt.all_slots_bound and len(receipt.bindings) == 2
    assert svc.daemon.started == []
    assert {d["State"]["Status"] for d in svc.daemon.containers.values()} == {"created"}
    assert svc.env.store.state(EXEC) == "provisioned"
    host = next(iter(svc.daemon.containers.values()))["HostConfig"]
    assert host["Runtime"] == "cs-runc"
    assert host["Annotations"] == {"io.cybersentinel.apparmor-profile": "cs-tool-v1"}
    assert host["CapDrop"] == ["ALL"] and host["Privileged"] is False


def _verifier(svc: Service) -> Any:
    from app.creation_broker.signing import RecordVerifier

    return RecordVerifier(svc.k5.public_key)


def test_prepare_with_no_network_attaches_to_none(svc: Service) -> None:
    reply, _, _ = svc.prepare(plain_request("none"))
    assert reply.status == "ok"
    ctr = next(iter(svc.daemon.containers.values()))
    assert ctr["HostConfig"]["NetworkMode"] == "none" and svc.daemon.networks == {}


def test_intent_precedes_every_creation_and_deny_all_precedes_intent(svc: Service) -> None:
    ok_prepare(svc)
    log = svc.ev.log
    assert log[0] == ("phase",) and log[1] == ("intent", "request")
    for i, e in enumerate(log):
        if e[0] == "create":
            assert log[i - 1] == ("intent", e[1], e[2])
    assert log.index(("phase",)) < min(i for i, e in enumerate(log) if e[0] == "create")


def test_prepare_audits_acceptance_without_secrets(svc: Service) -> None:
    ok_prepare(svc)
    assert svc.audit[-1].outcome == "accepted" and svc.audit[-1].event == "prepare"


@pytest.mark.parametrize(
    "setup, reason",
    [
        (lambda s: setattr(s.reaper, "is_ready", False), "reaper_not_ready"),
        (lambda s: setattr(s.reaper, "latch_clear", False), "stop_latch_set"),
        (lambda s: s.daemon.info_doc.update(ID="other"), "daemon_mismatch"),
        (lambda s: s.daemon.info_doc.update(Runtimes={}), "attestation_not_ok"),
        (lambda s: setattr(s.reaper, "fail_register", True), "reaper_refused"),
        (lambda s: setattr(s.reaper, "ack_boot", "other-boot"), "reaper_ack_invalid"),
        (lambda s: setattr(s.reaper, "ack_expires", 1), "reaper_ack_invalid"),
        (lambda s: setattr(s.daemon, "image_present", False), "image_absent"),
    ],
)
def test_prepare_refuses_and_creates_nothing(
    svc: Service, setup: Callable[[Service], None], reason: str
) -> None:
    setup(svc)
    reply, _, _ = svc.prepare()
    assert reply.status == "refused" and reply.reason is not None
    assert reply.reason == reason
    assert svc.daemon.containers == {} and svc.daemon.networks == {}


def test_prepare_refuses_a_non_backend_peer(svc: Service) -> None:
    reply, _, _ = svc.prepare(uid=BACKEND_UID + 1)
    assert reply.status == "refused" and reply.reason == "peer_not_backend"
    assert svc.ev.log == [] and svc.daemon.containers == {}


def test_prepare_refuses_when_real_is_disabled(tmp_path: Path) -> None:
    s = Service(tmp_path, real_enabled=False)
    reply, _, _ = s.prepare()
    assert reply.reason == "class_disabled" and s.daemon.containers == {}


def test_slots_the_broker_cannot_create_fail_closed(svc: Service) -> None:
    reply, _, _ = svc.prepare(request())  # default slots include runtime-dir and output staging
    assert reply.status == "refused" and reply.reason == "slot_kind_unavailable"
    assert svc.daemon.containers == {} and svc.daemon.networks == {}


def test_a_replayed_provision_record_is_refused(svc: Service) -> None:
    reply, req, rec = svc.prepare()
    assert reply.status == "ok"
    again, _, _ = svc.prepare(req, rec)
    assert again.status == "refused"
    assert len(svc.daemon.containers) == 1


def test_the_default_reaper_refuses_everything(tmp_path: Path) -> None:
    s = Service(tmp_path)
    broker = s.make_broker(reaper=UnavailableReaper())
    req = plain_request()
    from tests.creation_broker_helpers import provision_record

    reply = broker.prepare(s.env.signer.sign(provision_record(req)), req.model_dump_json(), 1000)
    assert reply.reason == "reaper_not_ready" and s.daemon.containers == {}


# --- phase gate ---------------------------------------------------------------------------------


def _ack_swap(svc: Service, edit: Callable[[dict[str, Any]], None]) -> None:
    def override(raw: bytes) -> bytes:
        doc = json.loads(raw[4:])
        edit(doc)
        body = json.dumps(doc).encode()
        return struct.pack(">I", len(body)) + body

    svc.transport.override = override


@pytest.mark.parametrize(
    "edit, reason",
    [
        (lambda d: d.update(ack=None), "phase_ack_missing"),
        (lambda d: d.update(status="refused", reason="holdoff_after_restart"), "holdoff"),
        (lambda d: d["ack"].update(signature="00" * 64), "phase_ack_invalid"),
    ],
)
def test_a_bad_phase_reply_creates_nothing(
    svc: Service, edit: Callable[[dict[str, Any]], None], reason: str
) -> None:
    _ack_swap(svc, edit)
    reply, _, _ = svc.prepare()
    assert reply.status == "refused" and reply.reason is not None
    assert svc.daemon.containers == {} and ("intent", "request") not in svc.ev.log


def test_an_ack_for_another_nonce_is_refused(svc: Service) -> None:
    other = svc.rig.ps.handle_frame(
        encode_frame("deny_all", svc.rig.request("deny_all"), None), 4242
    )
    svc.transport.override = lambda raw: other
    reply, _, _ = svc.prepare()
    assert reply.reason == "phase_ack_mismatch" and svc.daemon.containers == {}


def test_a_relaxed_table_is_denied_again_before_anything_is_created(svc: Service) -> None:
    svc.rig.past_holdoff()
    now_ns = svc.rig.clock.boot_ns()
    svc.gate.relax(
        execution_id=EXEC,
        daemon_id="daemon-1",
        window_end_boot_ns=now_ns + 600 * SEC,
        attestation=svc.rig.attestation(),
    )
    assert svc.rig.nft.mode == "relaxed" and svc.gate.last_relax_applied_ns >= now_ns
    svc.rig.clock.advance(SEC)
    now_ms = svc.rig.clock.boot_ns() // 1_000_000
    reply, _, _ = svc.prepare(issued_at=now_ms - 1000, expires_at=now_ms + 20_000)
    assert reply.status == "ok", reply.reason
    assert svc.rig.nft.mode == "deny_all"
    assert svc.ev.log[0] == ("phase",)


def test_an_ack_not_newer_than_the_last_relax_is_refused(svc: Service) -> None:
    svc.gate.last_relax_applied_ns = svc.rig.clock.boot_ns() + 10 * SEC
    reply, _, _ = svc.prepare()
    assert reply.reason in ("phase_ack_stale", "phase_ack_older_than_relax")
    assert svc.daemon.containers == {}


def test_a_wrong_deny_digest_is_refused(svc: Service) -> None:
    svc.gate.expected_deny_digest = "0" * 64
    reply, _, _ = svc.prepare()
    assert reply.reason == "phase_digest_mismatch" and svc.daemon.containers == {}


class _Boom:
    def exchange(self, frame: bytes) -> bytes:
        from app.creation_broker.phase_gate import PhaseError

        raise PhaseError("phase_switch_unreachable")


def test_an_unreachable_phase_switch_refuses(svc: Service) -> None:
    svc.gate.transport = _Boom()
    reply, _, _ = svc.prepare()
    assert reply.reason == "phase_switch_unreachable" and svc.daemon.containers == {}


# --- read-back verification ---------------------------------------------------------------------

TAMPER: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
    ("privileged", lambda d: d["HostConfig"].update(Privileged=True)),
    ("runtime", lambda d: d["HostConfig"].update(Runtime="runc")),
    ("annotation", lambda d: d["HostConfig"].update(Annotations={})),
    ("caps", lambda d: d["HostConfig"].update(CapAdd=["NET_ADMIN"])),
    ("host_net", lambda d: d["HostConfig"].update(NetworkMode="host")),
    ("pid", lambda d: d["HostConfig"].update(PidMode="host")),
    ("devices", lambda d: d["HostConfig"].update(Devices=[{"PathOnHost": "/dev/kmsg"}])),
    ("binds", lambda d: d["HostConfig"].update(Binds=["/:/host"])),
    ("ports", lambda d: d["HostConfig"].update(PortBindings={"80/tcp": [{}]})),
    ("secopt", lambda d: d["HostConfig"].update(SecurityOpt=["seccomp=unconfined"])),
    ("memory", lambda d: d["HostConfig"].update(Memory=1 << 40)),
    ("mount", lambda d: d["Mounts"].append(
        {"Type": "bind", "Source": "/etc", "Destination": "/mnt/x", "RW": True})),
    ("image", lambda d: d.update(Image="sha256:" + "e" * 64)),
    ("user", lambda d: d["Config"].update(User="0")),
    ("env", lambda d: d["Config"]["Env"].append("EVIL=1")),
    ("entry", lambda d: d["Config"].update(Entrypoint=["/bin/sh"])),
    ("label", lambda d: d["Config"]["Labels"].update({"cybersentinel.slot_id": "x"})),
    ("running", lambda d: d["State"].update(Status="running")),
    ("net", lambda d: d["NetworkSettings"]["Networks"].update(bridge={})),
]  # fmt: skip


@pytest.mark.parametrize("name, edit", TAMPER, ids=[t[0] for t in TAMPER])
def test_prepare_refuses_any_container_that_differs_from_the_slot(
    svc: Service, name: str, edit: Callable[[dict[str, Any]], None]
) -> None:
    svc.daemon.tamper_container = edit
    reply, _, _ = svc.prepare()
    assert reply.status == "refused" and reply.reason == "object_mismatch", name
    assert svc.env.store.state(EXEC) == "provision_consumed"
    assert svc.daemon.started == []


def test_the_broker_builds_what_it_would_verify(svc: Service) -> None:
    def widen(body: dict[str, Any]) -> dict[str, Any]:
        body["HostConfig"]["Privileged"] = True
        return body

    svc.daemon.mutate_create = widen
    reply, _, _ = svc.prepare()
    assert reply.reason == "object_mismatch"


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d.update(Internal=False),
        lambda d: d.update(Driver="host"),
        lambda d: d["Options"].update({"com.docker.network.bridge.enable_icc": "true"}),
        lambda d: d.update(EnableIPv6=True),
        lambda d: d.update(Name="other"),
    ],
)
def test_prepare_refuses_a_network_that_differs(
    svc: Service, edit: Callable[[dict[str, Any]], None]
) -> None:
    svc.daemon.tamper_network = edit
    reply, _, _ = svc.prepare()
    assert reply.reason == "object_mismatch"


def test_an_extra_object_carrying_the_label_refuses(svc: Service) -> None:
    svc.daemon.extra_labelled = ["9" * 64]
    reply, _, _ = svc.prepare()
    assert reply.reason == "unexpected_objects"


def test_the_broker_never_removes_kills_or_execs(svc: Service) -> None:
    for attr in ("remove", "kill", "exec", "pull", "stop"):
        assert not hasattr(svc.daemon, attr)
    ok_prepare(svc)


# --- start --------------------------------------------------------------------------------------


def test_start_runs_the_receipt_objects_and_consumes_the_launch(svc: Service) -> None:
    reply, req, prov = ok_prepare(svc)
    out = svc.launch(reply, req, prov)
    assert out.status == "ok", out.reason
    assert len(out.started or ()) == 1 and svc.daemon.started == list(out.started or ())
    assert svc.env.store.state(EXEC) == "launch_consumed"
    phases = [e for e in svc.ev.log if e == ("phase",)]
    assert len(phases) == 2  # a fresh deny-all for prepare and again for start


def test_a_second_launch_is_refused_and_starts_nothing(svc: Service) -> None:
    reply, req, prov = ok_prepare(svc)
    assert svc.launch(reply, req, prov).status == "ok"
    again = svc.launch(reply, req, prov)
    assert again.status == "refused" and len(svc.daemon.started) == 1


def test_start_after_a_restart_refuses_with_state_unknown(svc: Service) -> None:
    reply, req, prov = ok_prepare(svc)
    fresh = svc.make_broker()
    out = svc.launch(reply, req, prov, broker=fresh)
    assert out.reason == "execution_state_unknown" and svc.daemon.started == []


@pytest.mark.parametrize(
    "spec_over",
    [
        {"execution_id": "x"},
        {"schema_version": "other"},
        {"broker_request_hash": "0" * 64},
        {"broker_envelope_hash": "0" * 64},
        {"provision_receipt_hash": "0" * 64},
        {"daemon_id": "other"},
        {"boot_id": "other"},
        {"effective_deadline_boot_ns": 10**18},
        {"effective_deadline_boot_ns": 1},
        {"slot_bindings": []},
    ],
)
def test_start_refuses_a_spec_that_exceeds_the_request(
    svc: Service, spec_over: dict[str, Any]
) -> None:
    reply, req, prov = ok_prepare(svc)
    out = svc.launch(reply, req, prov, spec_over=spec_over)
    assert out.status == "refused" and out.reason == "spec_exceeds_request"
    assert svc.daemon.started == []
    assert FINAL_SPEC_SCHEMA == "real-final-spec-v1"


def test_start_refuses_a_spec_whose_hash_differs(svc: Service) -> None:
    reply, req, prov = ok_prepare(svc)
    out = svc.launch(reply, req, prov, rec_over={"final_spec_hash": "1" * 64})
    assert out.reason == "final_spec_hash_mismatch" and svc.daemon.started == []


def test_start_refuses_a_non_backend_peer(svc: Service) -> None:
    reply, req, prov = ok_prepare(svc)
    out = svc.launch(reply, req, prov, uid=BACKEND_UID + 1)
    assert out.reason == "peer_not_backend" and svc.daemon.started == []


@pytest.mark.parametrize("name, edit", TAMPER, ids=[t[0] for t in TAMPER])
def test_start_reinspects_and_refuses_on_any_change(
    svc: Service, name: str, edit: Callable[[dict[str, Any]], None]
) -> None:
    reply, req, prov = ok_prepare(svc)
    svc.daemon.tamper_container = edit
    out = svc.launch(reply, req, prov)
    assert out.status == "refused" and out.reason == "object_mismatch", name
    assert svc.daemon.started == []


def test_start_refuses_when_an_object_vanished(svc: Service) -> None:
    reply, req, prov = ok_prepare(svc)
    svc.daemon.containers.clear()
    out = svc.launch(reply, req, prov)
    assert out.status == "refused" and svc.daemon.started == []


def test_start_refuses_when_the_gate_cannot_be_closed(svc: Service) -> None:
    reply, req, prov = ok_prepare(svc)
    svc.gate.expected_deny_digest = "0" * 64
    out = svc.launch(reply, req, prov)
    assert out.reason == "phase_digest_mismatch" and svc.daemon.started == []


def test_start_with_an_unverifiable_entry_refuses(tmp_path: Path) -> None:
    s = Service(tmp_path)

    class Bad(NoEntryVerifier):
        def verify(self, request_: Any, entry_bindings: list[Any]) -> str | None:
            return "entry_mismatch"

    s.broker = s.make_broker(entries=Bad())
    reply, req, prov = ok_prepare(s)
    out = s.launch(reply, req, prov)
    assert out.reason == "entry_mismatch" and s.daemon.started == []


def test_sidecars_start_before_the_scanner(tmp_path: Path) -> None:
    from app.creation_broker.policy import network_name
    from app.creation_broker.records import NetworkSlot
    from tests.creation_broker_helpers import container

    s = Service(tmp_path, allow_sidecars=True)  # the broker's mechanics, not a launchable shape
    net = NetworkSlot(slot_id="net", mode="internal_only", name=network_name(EXEC), icc=False)
    side = container(kind="sidecar_container", slot_id="side", role="sidecar",
                     network_slot_ids=("net",))  # fmt: skip
    scan = container(network_slot_ids=("net",))
    req = request(slots=(net, scan, side), mode="internal_only")
    reply, _, prov = s.prepare(req)
    assert reply.status == "ok", reply.reason
    out = s.launch(reply, req, prov)
    assert out.status == "ok", out.reason
    names = {i: d for i, d in s.daemon.containers.items()}
    kinds = [names[i]["Config"]["Labels"]["cybersentinel.kind"] for i in s.daemon.started]
    assert kinds == ["sidecar_container", "scanner_container"]


def test_a_failed_start_midway_is_reported_and_removes_nothing(tmp_path: Path) -> None:
    from app.creation_broker.policy import network_name
    from app.creation_broker.records import NetworkSlot
    from tests.creation_broker_helpers import container

    s = Service(tmp_path, allow_sidecars=True)  # the broker's mechanics, not a launchable shape
    net = NetworkSlot(slot_id="net", mode="internal_only", name=network_name(EXEC), icc=False)
    side = container(kind="sidecar_container", slot_id="side", role="sidecar",
                     network_slot_ids=("net",))  # fmt: skip
    req = request(slots=(net, container(network_slot_ids=("net",)), side), mode="internal_only")
    reply, _, prov = s.prepare(req)
    s.daemon.fail_start_at = 1
    out = s.launch(reply, req, prov)
    assert out.status == "refused" and out.reason == "start_failed"
    assert len(s.daemon.started) == 1 and len(s.daemon.containers) == 2


# --- daemon allow-list --------------------------------------------------------------------------


def test_the_daemon_client_sends_only_allow_listed_requests(tmp_path: Path) -> None:
    d = UdsBrokerDaemon(tmp_path / "none.sock", "1.57")
    h = "a" * 64
    for method, target in [
        ("DELETE", f"/containers/{h}"),
        ("POST", f"/containers/{h}/kill"),
        ("POST", f"/containers/{h}/exec"),
        ("POST", "/images/create?fromImage=x"),
        ("POST", f"/containers/{h}/stop"),
        ("GET", "/containers/json?all=1&filters=a/b"),
        ("POST", "/containers/create?name=evil"),
        ("POST", "/containers/create?name=cs-A"),
        ("POST", "/containers/create?name=cs-a&x=1"),
        ("GET", f"/containers/{h}/archive"),
    ]:
        with pytest.raises(DaemonError, match="request_not_allowed"):
            d._call(method, target)
    with pytest.raises(ValueError):
        UdsBrokerDaemon(tmp_path / "x", "1.57/../x")


def test_the_daemon_client_round_trips_over_a_socket(tmp_path: Path) -> None:
    path = tmp_path / "d.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(path))
    srv.listen(1)
    seen: list[bytes] = []

    def serve() -> None:
        conn, _ = srv.accept()
        with conn:
            seen.append(conn.recv(65536))
            body = b'{"ID":"daemon-1"}'
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )

    t = threading.Thread(target=serve)
    t.start()
    try:
        assert UdsBrokerDaemon(path, "1.57").info() == {"ID": "daemon-1"}
    finally:
        t.join(5)
        srv.close()
    assert seen[0].startswith(b"GET /v1.57/info HTTP/1.1")


def test_the_daemon_client_maps_an_unreachable_daemon(tmp_path: Path) -> None:
    with pytest.raises(DaemonError, match="daemon_unavailable"):
        UdsBrokerDaemon(tmp_path / "missing.sock", "1.57").info()


# --- configuration ------------------------------------------------------------------------------

INSTALL_ID = "22222222-2222-4222-8222-222222222222"


def base_config(**over: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "installation_id": INSTALL_ID,
        "backend_uid": 995,
        "daemon_id": "daemon-1",
        "daemon_socket": "/run/user/999/docker.sock",
        "api_version": "1.57",
        "phase_socket": "/run/cybersentinel/phase-switch.sock",
        "state_dir": "/var/lib/cybersentinel-creation-broker",
        "k1_pin": "/etc/cybersentinel/pins/K1.pin",
        "k4_pin": "/etc/cybersentinel/pins/K4.pin",
        "k2": {"source": "credential", "value": "K2"},
        "nft_match": {"kind": "skuid", "value": "999"},
    }
    doc.update(over)
    return doc


def put_cfg(tmp: Path, doc: dict[str, Any], mode: int = 0o644) -> Path:
    return write_cfg(tmp, doc, mode)


def write_cfg(tmp: Path, doc: dict[str, Any], mode: int = 0o644) -> Path:
    p = tmp / "broker.json"
    p.write_text(json.dumps(doc))
    p.chmod(mode)
    return p


def load(tmp: Path, doc: dict[str, Any], **kw: Any) -> Any:
    return load_config(write_cfg(tmp, doc, **kw), root_uid=os.geteuid())


def test_the_default_configuration_denies(tmp_path: Path) -> None:
    cfg = load(tmp_path, base_config())
    pol = cfg.core.policy
    assert pol.real_enabled is False and pol.max_containers == 0 and not pol.approved_images
    assert cfg.core.build.runtime_name == "cs-runc"


def test_a_full_configuration_loads(tmp_path: Path) -> None:
    cfg = load(
        tmp_path,
        base_config(
            real_enabled=True,
            controls_hash="c" * 64,
            max_containers=2,
            approved_images=["sha256:" + "d" * 64],
            security_profiles={"scanner-v1": "cs-tool-v1"},
            entrypoints={"run-scan": ["/opt/scan", "--x"]},
            env_allowlist=["SCAN_MODE"],
            mount_handles={"runtime": {"mode": "ro", "path": "/srv/runtime"}},
            output_handles=["out1"],
            permission_profiles={"file": {"owner": "backend", "mode": "0600"}},
            max_cpu_millis=1000,
            max_memory_bytes=1 << 30,
            max_pids=64,
        ),
    )
    assert cfg.core.build.apparmor_by_profile == {"scanner-v1": "cs-tool-v1"}
    assert cfg.core.build.mount_paths == {"runtime": "/srv/runtime"}
    assert cfg.k2 == K2Source("credential", "K2")


@pytest.mark.parametrize(
    "over",
    [
        {"surprise": 1},
        {"installation_id": "x"},
        {"backend_uid": 0},
        {"api_version": "1.57/x"},
        {"real_enabled": "yes"},
        {"approved_images": ["latest"]},
        {"entrypoints": {"a": ["relative"]}},
        {"mount_handles": {"x": {"mode": "ro", "path": "relative"}}},
        {"k2": {"source": "env", "value": "K2"}},
        {"k2": {"source": "file", "value": "relative"}},
        {"nft_match": {"kind": "bogus", "value": "1"}},
        {"max_containers": 99},
        {"daemon_socket": "relative.sock"},
    ],
)
def test_an_invalid_configuration_refuses(tmp_path: Path, over: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        load(tmp_path, base_config(**over))


def test_a_missing_key_refuses(tmp_path: Path) -> None:
    doc = base_config()
    del doc["k4_pin"]
    with pytest.raises(ConfigError):
        load(tmp_path, doc)


def test_an_unsafe_configuration_file_refuses(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not writable"):
        load(tmp_path, base_config(), mode=0o666)
    p = write_cfg(tmp_path, base_config())
    with pytest.raises(ConfigError, match="root-owned"):
        load_config(p, root_uid=os.geteuid() + 1)
    link = tmp_path / "link.json"
    link.symlink_to(p)
    with pytest.raises(ConfigError):
        load_config(link, root_uid=os.geteuid())
    p.write_text("[]")
    with pytest.raises(ConfigError):
        load_config(p, root_uid=os.geteuid())


# --- K2 delivery --------------------------------------------------------------------------------


def key_bytes() -> bytes:
    return bytes(range(32))


def test_k2_loads_from_a_credential_directory(tmp_path: Path) -> None:
    (tmp_path / "K2").write_bytes(key_bytes())
    k = load_k2(K2Source("credential", "K2"), {"CREDENTIALS_DIRECTORY": str(tmp_path)})
    assert k.private_bytes_raw() == key_bytes()


def test_k2_credential_without_a_directory_has_no_fallback(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_k2(K2Source("credential", "K2"), {})


def test_k2_file_must_be_owner_only(tmp_path: Path) -> None:
    f = tmp_path / "K2.key"
    f.write_bytes(key_bytes())
    f.chmod(0o640)
    with pytest.raises(ConfigError, match="0600"):
        load_k2(K2Source("file", str(f)), {})
    f.chmod(0o600)
    assert load_k2(K2Source("file", str(f)), {}).private_bytes_raw() == key_bytes()


def test_k2_must_be_a_raw_32_byte_key(tmp_path: Path) -> None:
    f = tmp_path / "K2.key"
    f.write_bytes(b"short")
    f.chmod(0o600)
    with pytest.raises(ConfigError):
        load_k2(K2Source("file", str(f)), {})
    with pytest.raises(ConfigError):
        load_k2(K2Source("file", str(tmp_path / "absent")), {})


# --- server framing -----------------------------------------------------------------------------


def frame(doc: Any) -> bytes:
    body = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
    return struct.pack(">I", len(body)) + body


def serve_once(svc: Service, payload: bytes) -> dict[str, Any] | None:
    """Run the server's per-connection handler in this thread (the replay store is not shared)."""
    a, b = socket.socketpair()
    try:
        a.sendall(payload)
        BrokerServer(svc.broker, a)._serve_one(b)
        a.settimeout(5)
        head = a.recv(4)
        if len(head) < 4:
            return None
        (n,) = struct.unpack(">I", head)
        buf = b""
        while len(buf) < n:
            buf += a.recv(n - len(buf))
        out: dict[str, Any] = json.loads(buf)
        return out
    finally:
        a.close()
        b.close()


def test_the_server_refuses_malformed_requests(svc: Service) -> None:
    signed = svc.env.signer.sign(
        __import__("tests.creation_broker_helpers").creation_broker_helpers.provision_record(
            plain_request()
        )
    ).model_dump()
    for bad in (
        b"not json",
        json.dumps({"verb": "remove", "record": signed, "request": "x"}).encode(),
        json.dumps({"verb": "prepare", "record": signed}).encode(),
        json.dumps({"verb": "prepare", "record": signed, "request": "x", "extra": 1}).encode(),
        json.dumps({"verb": "prepare", "record": signed, "request": 5}).encode(),
        json.dumps({"verb": "start", "record": signed, "request": "x"}).encode(),
    ):
        reply = serve_once(svc, frame(bad))
        assert (
            reply is not None and reply["status"] == "refused" and reply["reason"] == "bad_request"
        )
    assert svc.ev.log == []


def test_the_server_drops_oversize_and_short_frames(svc: Service) -> None:
    reply = serve_once(svc, struct.pack(">I", MAX_FRAME + 1))
    assert reply is not None and reply["reason"] == "bad_request"
    assert serve_once(svc, struct.pack(">I", 0)) is not None


def test_the_server_runs_prepare_end_to_end_and_checks_the_peer_uid(svc: Service) -> None:
    from dataclasses import replace

    from tests.creation_broker_helpers import provision_record

    req = plain_request()
    signed = svc.env.signer.sign(provision_record(req))
    msg = frame(
        {"verb": "prepare", "record": signed.model_dump(), "request": req.model_dump_json()}
    )
    me = os.geteuid()
    svc.cfg = replace(svc.cfg, backend_uid=me + 1)
    svc.broker = svc.make_broker()
    out = serve_once(svc, msg)
    assert out is not None and out["reason"] == "peer_not_backend" and svc.ev.log == []
    svc.cfg = replace(svc.cfg, backend_uid=me)
    svc.broker = svc.make_broker()
    out = serve_once(svc, msg)
    assert out is not None and out["status"] == "ok" and out["receipt"] is not None
    receipt = SignedRecord.model_validate(out["receipt"])
    assert ProvisionReceipt.model_validate_json(receipt.record_json).execution_id == EXEC


def test_reply_and_request_codecs_round_trip() -> None:
    from app.creation_broker.broker import Reply

    raw = encode_reply(Reply("refused", "why"))
    assert json.loads(raw[4:]) == {"status": "refused", "reason": "why", "receipt": None,
                                   "started": None, "hello": None, "identity": None}  # fmt: skip
    assert decode_request(b"{}") is None


def test_read_frame_bounds(svc: Service) -> None:
    a, b = socket.socketpair()
    try:
        a.sendall(struct.pack(">I", 3) + b"abc")
        assert read_frame(b) == b"abc"
        a.sendall(struct.pack(">I", MAX_FRAME + 1))
        assert read_frame(b) == b""
        a.close()
        assert read_frame(b) is None
    finally:
        b.close()


# --- main ---------------------------------------------------------------------------------------


def test_main_refuses_to_start_on_missing_inputs(tmp_path: Path, capsys: Any) -> None:
    from app.creation_broker.main import EX_CONFIG, main

    assert main(["--config", str(tmp_path / "absent.json")]) == EX_CONFIG
    cfg = write_cfg(tmp_path, base_config(state_dir=str(tmp_path / "state")))
    assert main(["--config", str(cfg)]) == EX_CONFIG  # not root-owned (or no pins)
    assert "refusing to start" in capsys.readouterr().err


def test_the_replay_store_is_what_the_broker_uses(svc: Service) -> None:
    assert isinstance(svc.env.store, ReplayStore)
    assert NoSlotProvider().bind(plain_request("none"), None) == ()  # type: ignore[arg-type]


# -- c0 host boundary (ADR-020 §20): operator_attested_lab is required at prepare and start --


@pytest.mark.parametrize("host", [None, "none"])
def test_prepare_refuses_without_an_attested_host(svc: Service, host: str | None) -> None:
    from app.creation_broker.host_class import BOUNDARY_NONE, HostClass, NoHostClass
    from tests.broker_service_helpers import FakeHostClass

    port: Any = NoHostClass() if host is None else FakeHostClass(HostClass(BOUNDARY_NONE, "x"))
    svc.broker = svc.make_broker(host_class=port)
    reply, _, _ = svc.prepare()
    assert reply.status == "refused" and reply.reason == "host_boundary_unavailable"
    assert svc.daemon.containers == {}


def test_start_refuses_when_the_host_class_lapsed_after_prepare(svc: Service) -> None:
    from app.creation_broker.host_class import BOUNDARY_NONE, HostClass
    from tests.broker_service_helpers import FakeHostClass

    reply, req, prov = ok_prepare(svc)
    lapsed = svc.make_broker(
        host_class=FakeHostClass(HostClass(BOUNDARY_NONE, "host_class_expired"))
    )
    out = svc.launch(reply, req, prov, broker=lapsed)
    assert out.status == "refused" and out.reason == "host_boundary_unavailable"


@pytest.mark.parametrize(
    "spec_over",
    [
        {"host_boundary_class": "none"},
        {"host_class_digest": "e" * 64},
        {"host_class_digest": ""},
        {"engagement_lab_flag": False},
        {"engagement_lab_flag": None},
    ],
)
def test_start_refuses_a_spec_with_a_wrong_host_binding(
    svc: Service, spec_over: dict[str, Any]
) -> None:
    reply, req, prov = ok_prepare(svc)
    out = svc.launch(reply, req, prov, spec_over=spec_over)
    assert out.status == "refused" and out.reason == "host_boundary_mismatch"
