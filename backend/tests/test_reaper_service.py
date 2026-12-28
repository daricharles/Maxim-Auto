"""Host-free tests for the reaper service: dispatch, background work, directories, config, keys."""

from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from app.core.socket_activation import ActivationError, inherited_named_listeners
from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord
from app.phase_switch.models import ATTESTATION_DOMAIN, NoAssessmentAttestation
from app.reaper.engine import Reaper, Role
from app.reaper.models import SIGNING_DOMAIN, IntentAck
from app.reaper.ports import PortUnavailable
from app.reaper_service.config import ConfigError, load_config
from app.reaper_service.dirs import FsRuntimeDirs
from app.reaper_service.keys import KeyLoadError, load_signing_key
from app.reaper_service.phase import phase_issuer
from app.reaper_service.server import (
    MAX_FRAME,
    Background,
    Dispatcher,
    ReaperServer,
    encode_reply,
)
from tests.reaper_helpers import (
    BOOT,
    EXEC,
    EXEC2,
    INSTALL,
    NOW_NS,
    World,
    intent,
    res,
)


class Clock:
    boot_id = BOOT

    def __init__(self) -> None:
        self.ns = NOW_NS

    def boot_ns(self) -> int:
        return self.ns


class Notes:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def note(self, event: str, fields: dict[str, Any]) -> None:
        self.events.append((event, fields))


class StubPort:
    def __init__(self) -> None:
        self.published = 0
        self.fail = False

    def publish_snapshot(self) -> None:
        if self.fail:
            raise PortUnavailable("down")
        self.published += 1


class Svc:
    def __init__(self, tmp: Path) -> None:
        self.w = World(tmp / "ledger")
        self.k3 = RecordSigner.generate(ATTESTATION_DOMAIN)
        self.phase_verifier = RecordVerifier(self.k3.public_key, ATTESTATION_DOMAIN)
        self.clock = Clock()
        self.w.reaper = Reaper(
            ledger=self.w.ledger, signer=self.w.signer, installation_id=INSTALL, boot_id=BOOT,
            daemon=self.w.daemon, dirs=self.w.dirs, phase_issuer=phase_issuer(self.k3),
            accepted_classes=frozenset({"real"}),
        )  # fmt: skip
        self.d = Dispatcher(self.w.reaper, self.clock)
        self.port = StubPort()
        self.notes = Notes()
        self.bg = Background(self.w.reaper, self.port, self.clock, self.notes)  # type: ignore[arg-type]

    def call(self, role: Role, **doc: Any) -> dict[str, Any]:
        raw = encode_reply(self.d.handle(role, json.dumps(doc).encode()))
        out: dict[str, Any] = json.loads(raw[4:])
        return out


@pytest.fixture
def svc(tmp_path: Path) -> Svc:
    return Svc(tmp_path)


# --- dispatch ----------------------------------------------------------------------------------


def test_the_broker_registers_an_intent_and_gets_a_signed_ack(svc: Svc) -> None:
    out = svc.call(Role.BROKER, verb="register_intent", request=intent().model_dump_json())
    assert out["ok"] and out["ack"] is not None
    ack = svc.w.verifier.verify(SignedRecord.model_validate(out["ack"]), IntentAck, "ack")
    assert ack.execution_id == EXEC and svc.w.ledger.get_intent(EXEC) is not None


def test_each_peer_may_only_call_its_own_verbs(svc: Svc) -> None:
    broker_verbs: dict[str, dict[str, Any]] = {
        "register_intent": {"request": intent().model_dump_json()},
        "broker_status": {},
        "attest_no_assessment": {},
    }
    backend_verbs: dict[str, dict[str, Any]] = {
        "hello": {"generation": 1, "last_checkpoint": None},
        "liveness": {"generation": 0, "counter": 1},
        "execution_finished": {"execution_id": EXEC},
        "credentials_revoked": {"execution_id": EXEC},
        "stop": {"generation": 0, "reason": "x"},
        "reset_latch": {"backend_stopped": True},
        "status": {},
        "get_attestation": {"execution_id": EXEC},
    }
    for verb, args in broker_verbs.items():
        out = svc.call(Role.BACKEND, verb=verb, **args)
        assert out["reason"] == "method_not_permitted", verb
    for verb, args in backend_verbs.items():
        out = svc.call(Role.BROKER, verb=verb, **args)
        assert out["reason"] == "method_not_permitted", verb
    assert svc.w.ledger.get_intent(EXEC) is None and not svc.w.ledger.latch_set()


@pytest.mark.parametrize(
    "doc",
    [
        {},
        {"verb": "remove_everything"},
        {"verb": 5},
        {"verb": "status", "extra": 1},
        {"verb": "execution_finished"},
        {"verb": "execution_finished", "execution_id": "../etc"},
        {"verb": "liveness", "generation": True, "counter": 1},
        {"verb": "liveness", "generation": 0, "counter": -1},
        {"verb": "stop", "generation": 0, "reason": ""},
        {"verb": "reset_latch", "backend_stopped": "yes"},
        {"verb": "hello", "generation": 1, "last_checkpoint": {"epoch": "e"}},
    ],
)
def test_malformed_requests_are_refused_without_effect(svc: Svc, doc: dict[str, Any]) -> None:
    assert svc.call(Role.BACKEND, **doc)["reason"] == "bad_request"
    assert not svc.w.ledger.latch_set()
    assert svc.d.handle(Role.BACKEND, b"not json").reason == "bad_request"


def test_backend_hello_liveness_stop_and_status(svc: Svc) -> None:
    assert svc.call(Role.BACKEND, verb="hello", generation=1, last_checkpoint=None)["ok"]
    assert svc.call(Role.BACKEND, verb="liveness", generation=1, counter=1)["ok"]
    assert svc.call(Role.BACKEND, verb="liveness", generation=1, counter=1)["ok"] is False
    assert svc.call(Role.BACKEND, verb="status")["state"] == "ready"
    assert svc.call(Role.BROKER, verb="broker_status")["state"] == "ready"
    stopped = svc.call(Role.BACKEND, verb="stop", generation=1, reason="operator")
    assert stopped["ok"] and svc.w.ledger.latch_set()
    assert svc.call(Role.BROKER, verb="broker_status")["state"] == "latched"


def test_get_attestation_round_trip(svc: Svc) -> None:
    svc.call(Role.BROKER, verb="register_intent", request=intent().model_dump_json())
    out = svc.call(Role.BACKEND, verb="get_attestation", execution_id=EXEC)
    assert out["ok"] and out["attestation"] is not None
    unknown = svc.call(Role.BACKEND, verb="get_attestation", execution_id=EXEC2)
    assert unknown["reason"] == "unknown_execution"


# --- no-assessment attestation ------------------------------------------------------------------


def test_no_assessment_attestation_is_signed_in_its_own_domain_with_increasing_seq(
    svc: Svc,
) -> None:
    first = svc.call(Role.BROKER, verb="attest_no_assessment")
    second = svc.call(Role.BROKER, verb="attest_no_assessment")
    assert first["ok"] and second["ok"]
    a = svc.phase_verifier.verify(
        SignedRecord.model_validate(first["attestation"]), NoAssessmentAttestation,
        "no_assessment_attestation",
    )  # fmt: skip
    b = svc.phase_verifier.verify(
        SignedRecord.model_validate(second["attestation"]), NoAssessmentAttestation,
        "no_assessment_attestation",
    )  # fmt: skip
    assert b.attestation_seq == a.attestation_seq + 1
    assert a.ledger_epoch == svc.w.ledger.epoch and a.daemon_id == "daemon-1"
    assert a.expires_boot_ns - svc.clock.ns <= 30_000_000_000
    # the same key under the reaper's own domain does not verify it
    with pytest.raises(Exception):  # noqa: B017
        RecordVerifier(svc.k3.public_key, SIGNING_DOMAIN).verify(
            SignedRecord.model_validate(first["attestation"]), NoAssessmentAttestation,
            "no_assessment_attestation",
        )  # fmt: skip


def test_no_assessment_attestation_is_refused_while_anything_is_open(svc: Svc) -> None:
    svc.call(Role.BROKER, verb="register_intent", request=intent().model_dump_json())
    out = svc.call(Role.BROKER, verb="attest_no_assessment")
    assert out["ok"] is False and out["reason"] == "assessment_resources_registered"
    assert out["attestation"] is None


def test_no_assessment_attestation_needs_the_daemon_and_a_phase_signer(svc: Svc) -> None:
    svc.w.daemon.unavailable = True
    assert svc.call(Role.BROKER, verb="attest_no_assessment")["reason"] == "port_unavailable"
    svc.w.daemon.unavailable = False
    bare = Dispatcher(
        Reaper(ledger=svc.w.ledger, signer=svc.w.signer, installation_id=INSTALL, boot_id=BOOT,
               daemon=svc.w.daemon, dirs=svc.w.dirs),
        svc.clock,
    )  # fmt: skip
    out = bare.handle(Role.BROKER, b'{"verb":"attest_no_assessment"}')
    assert out.reason == "attestation_unavailable"


def test_the_attestation_counter_survives_a_ledger_reopen(tmp_path: Path) -> None:
    from app.reaper.ledger import Ledger

    d = tmp_path / "l"
    a = Ledger.open(d)
    assert (a.next_phase_attestation_seq(), a.next_phase_attestation_seq()) == (1, 2)
    a.close()
    b = Ledger.open(d)
    assert b.next_phase_attestation_seq() == 3


# --- background ---------------------------------------------------------------------------------


def test_background_runs_cleanup_paced_and_publishes_the_snapshot(svc: Svc) -> None:
    svc.call(Role.BROKER, verb="register_intent", request=intent().model_dump_json())
    svc.w.populate()
    svc.call(Role.BACKEND, verb="execution_finished", execution_id=EXEC)
    svc.call(Role.BACKEND, verb="credentials_revoked", execution_id=EXEC)
    svc.bg.step()
    assert svc.w.ledger.get_intent(EXEC)["state"] == "verified"  # type: ignore[index]
    assert svc.w.daemon.removed and svc.port.published == 1
    assert [e for e, _ in svc.notes.events if e == "cleanup_pass"]


def test_a_failing_pass_is_retried_only_after_the_pause(svc: Svc) -> None:
    svc.call(Role.BROKER, verb="register_intent", request=intent().model_dump_json())
    svc.call(Role.BACKEND, verb="execution_finished", execution_id=EXEC)
    svc.w.daemon.unavailable = True
    for _ in range(4):
        svc.bg.step()
    row = svc.w.ledger.get_intent(EXEC)
    assert row is not None and row["state"] == "pending" and row["attempts"] == 1
    svc.clock.ns += 11_000_000_000
    svc.bg.step()
    assert svc.w.ledger.get_intent(EXEC)["attempts"] == 2  # type: ignore[index]


def test_background_marks_an_elapsed_deadline_and_a_lost_heartbeat(svc: Svc) -> None:
    svc.call(Role.BROKER, verb="register_intent", request=intent().model_dump_json())
    svc.call(Role.BACKEND, verb="hello", generation=1, last_checkpoint=None)
    svc.call(Role.BACKEND, verb="liveness", generation=1, counter=1)
    svc.clock.ns += 20_000_000_000  # heartbeat lapse (15 s), deadline still far
    svc.bg.step()
    assert svc.w.ledger.get_intent(EXEC)["state"] in ("pending", "verified", "failed")  # type: ignore[index]
    assert svc.call(Role.BROKER, verb="broker_status")["state"] == "degraded"


def test_snapshot_failure_is_noted_and_backs_off(svc: Svc) -> None:
    svc.port.fail = True
    svc.bg.step()
    svc.bg.step()
    failures = [e for e, _ in svc.notes.events if e == "snapshot_failed"]
    assert len(failures) == 1  # the second step is inside the retry pause
    svc.port.fail = False
    svc.clock.ns += 6_000_000_000
    svc.bg.step()
    assert svc.port.published == 1


def test_startup_reconcile_queues_rows_from_an_earlier_boot(tmp_path: Path) -> None:
    s = Svc(tmp_path)
    s.call(Role.BROKER, verb="register_intent", request=intent().model_dump_json())
    other = Reaper(
        ledger=s.w.ledger, signer=s.w.signer, installation_id=INSTALL, boot_id="boot-2",
        daemon=s.w.daemon, dirs=s.w.dirs, accepted_classes=frozenset({"real"}),
    )  # fmt: skip
    bg = Background(other, s.port, s.clock, s.notes)  # type: ignore[arg-type]
    bg.step()
    assert s.w.ledger.get_intent(EXEC)["state"] != "registered"  # type: ignore[index]


# --- socket server ------------------------------------------------------------------------------


def frame(doc: Any) -> bytes:
    body = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
    return struct.pack(">I", len(body)) + body


def serve(svc: Svc, name: str, payload: bytes, uid: int | None = None) -> dict[str, Any] | None:
    me = os.geteuid()
    srv = ReaperServer(
        svc.d,
        {"backend": socket.socket(), "broker": socket.socket()},
        {"backend": me if uid is None else uid, "broker": me + 1},
        svc.bg,
    )
    a, b = socket.socketpair()
    try:
        a.sendall(payload)
        srv.serve_one(name, b)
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
        for s in srv._listeners.values():
            s.close()


def test_the_socket_decides_the_role_and_the_uid_must_match(svc: Svc) -> None:
    ok = serve(svc, "backend", frame({"verb": "status"}))
    assert ok is not None and ok["ok"] and ok["state"] == "ready"
    wrong_uid = serve(svc, "backend", frame({"verb": "status"}), uid=os.geteuid() + 1)
    assert wrong_uid is not None and wrong_uid["reason"] == "peer_denied"
    # the broker socket's uid is not this process: refused before anything is read
    denied = serve(svc, "broker", frame({"verb": "broker_status"}))
    assert denied is not None and denied["reason"] == "peer_denied"
    # a backend-socket caller cannot use a broker verb
    cross = serve(svc, "backend", frame({"verb": "attest_no_assessment"}))
    assert cross is not None and cross["reason"] == "method_not_permitted"


def test_the_server_refuses_oversize_empty_and_garbage_frames(svc: Svc) -> None:
    for payload in (struct.pack(">I", MAX_FRAME + 1), struct.pack(">I", 0), frame(b"garbage")):
        out = serve(svc, "backend", payload)
        assert out is not None and out["reason"] == "bad_request"


def test_the_server_needs_both_listeners(svc: Svc) -> None:
    s = socket.socket()
    try:
        with pytest.raises(ValueError):
            ReaperServer(svc.d, {"backend": s}, {"backend": 1}, svc.bg)
    finally:
        s.close()


def test_serve_forever_runs_a_step_before_the_first_connection(svc: Svc) -> None:
    me = os.geteuid()
    short = Path(tempfile.mkdtemp(prefix="rs"))
    lst: dict[str, socket.socket] = {}
    for name in ("backend", "broker"):
        s = socket.socket(socket.AF_UNIX)
        s.bind(str(short / f"{name}.sock"))
        s.listen(1)
        lst[name] = s
    stop = threading.Event()
    srv = ReaperServer(svc.d, lst, {"backend": me, "broker": me + 1}, svc.bg)
    answers: list[str] = []

    def client() -> None:
        try:
            c = socket.socket(socket.AF_UNIX)
            c.settimeout(5)
            c.connect(str(short / "backend.sock"))
            c.sendall(frame({"verb": "status"}))
            (n,) = struct.unpack(">I", c.recv(4))
            answers.append(json.loads(c.recv(n))["state"])
            c.close()
        finally:
            stop.set()

    # the ledger's connection belongs to this thread, so the server runs here and the client there
    t = threading.Thread(target=client)
    t.start()
    try:
        srv.serve_forever(stop)
    finally:
        t.join(5)
        for s in lst.values():
            s.close()
        shutil.rmtree(short, ignore_errors=True)
    assert answers == ["ready"]
    assert svc.port.published >= 1


# --- runtime directories ------------------------------------------------------------------------


@pytest.fixture
def dirs(tmp_path: Path) -> Iterator[tuple[FsRuntimeDirs, Path, dict[str, tuple[int, int]]]]:
    # a short path: a socket bound inside the directory must fit sockaddr_un
    short = Path(tempfile.mkdtemp(prefix="rt"))
    root = short / "r"
    root.mkdir(mode=0o700)
    ids: dict[str, tuple[int, int]] = {}
    table = tmp_path / "unix"
    table.write_text("Num RefCount Protocol Flags Type St Inode Path\n")
    yield FsRuntimeDirs(root, ids.get, unix_table=table), root, ids
    shutil.rmtree(short, ignore_errors=True)


def test_create_observe_and_remove_a_runtime_directory(
    dirs: tuple[FsRuntimeDirs, Path, dict[str, tuple[int, int]]],
) -> None:
    d, root, ids = dirs
    ids[EXEC] = d.create(EXEC)
    assert (root / EXEC).is_dir() and (root / EXEC).stat().st_mode & 0o777 == 0o700
    obs = d.observe(EXEC)
    assert obs.exists and obs.identity_matches and obs.entries == () and not obs.sockets_bound
    (root / EXEC / "proxy.sock").write_text("x")
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(root / EXEC / "ctl.sock"))
    try:
        obs = d.observe(EXEC)
        assert dict(obs.entries) == {"proxy.sock": "file", "ctl.sock": "socket"}
        d.remove_entry(EXEC, "proxy.sock")
        d.remove_entry(EXEC, "ctl.sock")
    finally:
        s.close()
    d.remove_dir(EXEC)
    assert not (root / EXEC).exists() and not d.observe(EXEC).exists


def test_a_replaced_directory_is_not_ours_and_is_never_touched(
    dirs: tuple[FsRuntimeDirs, Path, dict[str, tuple[int, int]]],
) -> None:
    d, root, ids = dirs
    ids[EXEC] = d.create(EXEC)
    (root / EXEC).rmdir()
    (root / EXEC).mkdir(mode=0o700)
    (root / EXEC / "keep.txt").write_text("x")
    assert d.observe(EXEC).identity_matches is False
    with pytest.raises(PortUnavailable):
        d.remove_entry(EXEC, "keep.txt")
    with pytest.raises(PortUnavailable):
        d.remove_dir(EXEC)
    assert (root / EXEC / "keep.txt").exists()


def test_an_uncommitted_directory_is_removed_only_with_the_identity_just_created(
    dirs: tuple[FsRuntimeDirs, Path, dict[str, tuple[int, int]]],
) -> None:
    d, root, _ids = dirs  # no ledger identity: the intent was never committed
    made = d.create(EXEC)
    with pytest.raises(PortUnavailable):
        d.remove_dir(EXEC)  # without the identity it is not ours to remove
    with pytest.raises(PortUnavailable):
        d.remove_dir(EXEC, (made[0], made[1] + 1))  # a different identity is refused
    assert (root / EXEC).is_dir()
    d.remove_dir(EXEC, made)
    assert not (root / EXEC).exists()
    d.remove_dir(EXEC, made)  # already gone: nothing to do


def test_symlinks_and_non_directories_are_never_followed(
    dirs: tuple[FsRuntimeDirs, Path, dict[str, tuple[int, int]]], tmp_path: Path
) -> None:
    d, root, ids = dirs
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "secret").write_text("x")
    (root / EXEC).symlink_to(target)
    obs = d.observe(EXEC)
    assert obs.exists and obs.identity_matches is False
    with pytest.raises(PortUnavailable):
        d.create(EXEC)
    ids[EXEC] = (0, 0)
    with pytest.raises(PortUnavailable):
        d.remove_dir(EXEC)
    assert (target / "secret").exists()


def test_only_plain_files_and_sockets_inside_the_directory_are_removed(
    dirs: tuple[FsRuntimeDirs, Path, dict[str, tuple[int, int]]], tmp_path: Path
) -> None:
    d, root, ids = dirs
    ids[EXEC] = d.create(EXEC)
    outside = tmp_path / "outside"
    outside.write_text("x")
    (root / EXEC / "link").symlink_to(outside)
    (root / EXEC / "sub").mkdir()
    for name in ("link", "sub"):
        with pytest.raises(PortUnavailable):
            d.remove_entry(EXEC, name)
    for bad in ("../x", "A", "a/b", ""):
        with pytest.raises(PortUnavailable):
            d.remove_entry(EXEC, bad)
    assert outside.exists()
    kinds = dict(d.observe(EXEC).entries)
    assert kinds == {"link": "symlink", "sub": "dir"}


def test_a_crashed_create_is_adopted_only_while_empty_and_private(
    dirs: tuple[FsRuntimeDirs, Path, dict[str, tuple[int, int]]],
) -> None:
    d, root, _ = dirs
    first = d.create(EXEC)
    assert d.create(EXEC) == first  # mkdir succeeded earlier, the ledger commit did not
    (root / EXEC / "x").write_text("x")
    with pytest.raises(PortUnavailable):
        d.create(EXEC)
    (root / EXEC2).mkdir(mode=0o755)
    with pytest.raises(PortUnavailable):
        d.create(EXEC2)


def test_a_bound_socket_keeps_the_directory_unclean(
    dirs: tuple[FsRuntimeDirs, Path, dict[str, tuple[int, int]]], tmp_path: Path
) -> None:
    d, root, ids = dirs
    ids[EXEC] = d.create(EXEC)
    (tmp_path / "unix").write_text(
        "Num RefCount Protocol Flags Type St Inode Path\n"
        f"0000: 00000002 00000000 00010000 0001 01 1 {root}/{EXEC}/ctl.sock\n"
    )
    assert d.observe(EXEC).sockets_bound is True
    (tmp_path / "unix").unlink()
    assert d.observe(EXEC).sockets_bound is True  # unreadable: assume bound


def test_the_root_must_be_private_and_ids_must_be_uuids(tmp_path: Path) -> None:
    root = tmp_path / "open"
    root.mkdir()
    root.chmod(0o777)
    d = FsRuntimeDirs(root, lambda _: None)
    with pytest.raises(PortUnavailable):
        d.create(EXEC)
    root.chmod(0o700)
    for bad in ("../x", "x", EXEC.replace("1", "G")):
        with pytest.raises(PortUnavailable):
            d.observe(bad)
    with pytest.raises(PortUnavailable):
        FsRuntimeDirs(tmp_path / "absent", lambda _: None).create(EXEC)


# --- configuration, keys, activation ------------------------------------------------------------


def good_cfg(**over: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "installation_id": INSTALL,
        "backend_uid": 995,
        "broker_uid": 991,
        "forwarder_socket": "/run/cybersentinel/forwarder.sock",
        "state_dir": "/var/lib/cybersentinel-reaper",
        "runtime_root": "/run/cybersentinel-reaper/executions",
        "k3": {"source": "credential", "value": "K3"},
        "deployment_fingerprint": "f" * 64,
    }
    doc.update(over)
    return doc


def put(tmp: Path, doc: Any, mode: int = 0o644) -> Path:
    p = tmp / "reaper.json"
    p.write_text(json.dumps(doc))
    p.chmod(mode)
    return p


def test_a_good_configuration_loads(tmp_path: Path) -> None:
    cfg = load_config(put(tmp_path, good_cfg()), root_uid=os.geteuid())
    assert cfg.backend_uid == 995 and cfg.k3_source == "credential"


@pytest.mark.parametrize(
    "over",
    [
        {"surprise": 1},
        {"installation_id": "x"},
        {"backend_uid": 0},
        {"broker_uid": 995},
        {"backend_uid": True},
        {"forwarder_socket": "rel"},
        {"k3": {"source": "env", "value": "K3"}},
        {"k3": {"source": "file", "value": "rel"}},
        {"k3": {"source": "credential", "value": "../K3"}},
    ],
)
def test_a_bad_configuration_refuses(tmp_path: Path, over: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        load_config(put(tmp_path, good_cfg(**over)), root_uid=os.geteuid())


def test_an_unsafe_configuration_file_refuses(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(put(tmp_path, good_cfg(), 0o666), root_uid=os.geteuid())
    with pytest.raises(ConfigError):
        load_config(put(tmp_path, good_cfg()), root_uid=os.geteuid() + 1)
    with pytest.raises(ConfigError):
        load_config(tmp_path / "absent.json", root_uid=os.geteuid())
    p = put(tmp_path, [])
    with pytest.raises(ConfigError):
        load_config(p, root_uid=os.geteuid())


def test_k3_loads_from_a_credential_or_an_owner_only_file(tmp_path: Path) -> None:
    raw = bytes(range(32))
    (tmp_path / "K3").write_bytes(raw)
    env = {"CREDENTIALS_DIRECTORY": str(tmp_path)}
    assert load_signing_key("credential", "K3", env).private_bytes_raw() == raw
    f = tmp_path / "k3.key"
    f.write_bytes(raw)
    f.chmod(0o640)
    with pytest.raises(KeyLoadError):
        load_signing_key("file", str(f), {})
    f.chmod(0o600)
    assert load_signing_key("file", str(f), {}).private_bytes_raw() == raw


def test_k3_has_no_fallback(tmp_path: Path) -> None:
    for kind, value, env in (
        ("credential", "K3", {}),
        ("credential", "../K3", {"CREDENTIALS_DIRECTORY": str(tmp_path)}),
        ("file", "relative", {}),
        ("file", str(tmp_path / "absent"), {}),
        ("other", "x", {}),
    ):
        with pytest.raises(KeyLoadError):
            load_signing_key(kind, value, env)
    short = tmp_path / "short"
    short.write_bytes(b"x")
    short.chmod(0o600)
    with pytest.raises(KeyLoadError):
        load_signing_key("file", str(short), {})


def test_named_listeners_refuse_anything_unexpected() -> None:
    pid = os.getpid()
    for env in (
        {},
        {"LISTEN_PID": str(pid + 1), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "backend:broker"},
        {"LISTEN_PID": str(pid), "LISTEN_FDS": "1", "LISTEN_FDNAMES": "backend"},
        {"LISTEN_PID": str(pid), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "backend:other"},
        {"LISTEN_PID": str(pid), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "backend:backend"},
        {"LISTEN_PID": str(pid), "LISTEN_FDS": "2"},
    ):
        with pytest.raises(ActivationError):
            inherited_named_listeners(("backend", "broker"), env, pid)


def test_main_refuses_to_start_on_missing_inputs(tmp_path: Path, capsys: Any) -> None:
    from app.reaper_service.main import EX_CONFIG, main

    assert main(["--config", str(tmp_path / "absent.json")]) == EX_CONFIG
    assert "refusing to start" in capsys.readouterr().err
    cfg = put(tmp_path, good_cfg(state_dir=str(tmp_path / "state")))
    assert main(["--config", str(cfg)]) == EX_CONFIG  # not root-owned, or no activation


def test_res_helper_is_importable() -> None:
    assert res(1).id == f"{1:064x}"
