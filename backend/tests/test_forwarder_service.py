# ruff: noqa: S103  (wrongly-moded files are created on purpose to prove refusal)
"""Forwarder service pieces (C-4): daemon client, config, pins, socket activation, audit sink and
the socket server, all over real Unix sockets in a temporary directory. No Docker, no host path."""

from __future__ import annotations

import base64
import json
import os
import socket
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from app.core.audit_journal import RateLimitedJournalSink
from app.core.boot_clock import BootClock
from app.core.socket_activation import ActivationError, inherited_listener
from app.creation_broker.signing import key_id
from app.forwarder import service as svc
from app.forwarder.config import ConfigError, load_config
from app.forwarder.daemon_client import UdsDaemonClient
from app.forwarder.main import EX_CONFIG, main
from app.forwarder.models import AuditEntry, DaemonUnavailable
from app.forwarder.service import ForwarderServer, format_response, read_request
from app.keytool.pins import PinError, load_pin
from tests.forwarder_helpers import CID, EPOCH, Rig, http
from tests.reaper_helpers import EXEC, INSTALL

MY_UID = os.getuid()


# -- a fake daemon speaking HTTP over a Unix socket ----------


class FakeDockerd:
    def __init__(self, path: Path, handler: Callable[[bytes], bytes]) -> None:
        self.path, self.handler = path, handler
        self.requests: list[bytes] = []
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(path))
        self._srv.listen(4)
        self._stop = False
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self) -> None:
        self._srv.settimeout(0.2)
        while not self._stop:
            try:
                c, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with c:
                data = b""
                c.settimeout(1)
                while b"\r\n\r\n" not in data:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                self.requests.append(data)
                try:
                    c.sendall(self.handler(data))
                except OSError:
                    pass

    def close(self) -> None:
        self._stop = True
        self._srv.close()


@pytest.fixture
def sockdir() -> Iterator[Path]:
    """A short private directory: AF_UNIX paths are limited to about 100 bytes."""
    d = Path(tempfile.mkdtemp(prefix="cs-"))
    yield d
    for p in d.iterdir():
        p.unlink()
    d.rmdir()


def dockerd(sockdir: Path, handler: Callable[[bytes], bytes]) -> Iterator[FakeDockerd]:
    d = FakeDockerd(sockdir / "docker.sock", handler)
    try:
        yield d
    finally:
        d.close()


def ok(body: bytes, extra: str = "") -> bytes:
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s\r\n" % (len(body), extra.encode()) + body


# -- UdsDaemonClient ----------


def test_client_reads_a_content_length_body(sockdir: Path) -> None:
    for d in dockerd(sockdir, lambda _r: ok(b'{"ID":"x"}')):
        r = UdsDaemonClient(d.path).request("GET", "/v1.57/info", max_body=1000)
        assert r.status == 200 and r.body == b'{"ID":"x"}'
        assert d.requests[0].startswith(b"GET /v1.57/info HTTP/1.1\r\nHost: docker\r\n")
        assert b"Connection: close" in d.requests[0]


def test_client_reads_chunked_and_close_delimited(sockdir: Path) -> None:
    chunked = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
    )
    for d in dockerd(sockdir, lambda _r: chunked):
        assert UdsDaemonClient(d.path).request("GET", "/v1.57/x", max_body=100).body == b"abcde"
    p2 = sockdir / "d2.sock"
    d2 = FakeDockerd(p2, lambda _r: b"HTTP/1.1 200 OK\r\n\r\nhello")
    try:
        assert UdsDaemonClient(p2).request("GET", "/v1.57/x", max_body=100).body == b"hello"
    finally:
        d2.close()


def test_client_caps_the_body_at_max_plus_one(sockdir: Path) -> None:
    for d in dockerd(sockdir, lambda _r: ok(b"x" * 5000)):
        r = UdsDaemonClient(d.path).request("GET", "/v1.57/x", max_body=100)
        assert len(r.body) == 101  # the core sees "too large" and refuses


def test_client_keeps_a_404_and_sends_a_body_length_on_writes(sockdir: Path) -> None:
    for d in dockerd(sockdir, lambda _r: b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"):
        c = UdsDaemonClient(d.path)
        assert c.request("DELETE", "/v1.57/networks/x", max_body=10).status == 404
        assert b"Content-Length: 0" in d.requests[0]


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"garbage",
        b"HTTP/1.1 abc OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 5000 + b"\r\n",
    ],
)
def test_client_refuses_malformed_replies(sockdir: Path, reply: bytes) -> None:
    for d in dockerd(sockdir, lambda _r: reply):
        with pytest.raises(DaemonUnavailable):
            UdsDaemonClient(d.path).request("GET", "/v1.57/x", max_body=100)


def test_client_unreachable_slow_and_bad_requests(sockdir: Path) -> None:
    with pytest.raises(DaemonUnavailable):
        UdsDaemonClient(sockdir / "missing.sock").request("GET", "/v1.57/x", max_body=10)

    def slow(_r: bytes) -> bytes:
        time.sleep(1.0)
        return ok(b"x")

    for d in dockerd(sockdir, slow):
        with pytest.raises(DaemonUnavailable):
            UdsDaemonClient(d.path, total_timeout_s=0.2).request("GET", "/v1.57/x", max_body=10)
        for method, target in (("PUT", "/v1.57/x"), ("GET", "/info"), ("POST", "x")):
            with pytest.raises(DaemonUnavailable):
                UdsDaemonClient(d.path).request(method, target, max_body=10)


# -- config, pins, boot clock ----------


def write_cfg(path: Path, **over: Any) -> Path:
    doc: dict[str, Any] = {
        "installation_id": INSTALL,
        "reaper_uid": 4242,
        "accepted_epoch": EPOCH,
        "daemon_socket": "/run/user/999/docker.sock",
        "pin_path": "/etc/cybersentinel/pins/forwarder/K3.pub.json",
    }
    doc.update(over)
    path.write_text(json.dumps(doc))
    os.chmod(path, 0o644)
    return path


def test_config_loads_and_validates(tmp_path: Path) -> None:
    cfg = load_config(write_cfg(tmp_path / "c.json"), root_uid=MY_UID)
    assert cfg.core.reaper_uid == 4242 and cfg.core.accepted_epoch == EPOCH
    assert cfg.core.api_version == "1.57" and str(cfg.daemon_socket).endswith("docker.sock")
    assert (
        load_config(
            write_cfg(tmp_path / "n.json", accepted_epoch=None), root_uid=MY_UID
        ).core.accepted_epoch
        is None
    )


@pytest.mark.parametrize(
    "over",
    [
        {"installation_id": "x"},
        {"reaper_uid": 0},
        {"reaper_uid": True},
        {"reaper_uid": "1"},
        {"accepted_epoch": "ABC"},
        {"daemon_socket": "relative.sock"},
        {"pin_path": 5},
        {"api_version": "v1"},
        {"extra": 1},
    ],
)
def test_config_rejects_bad_values(tmp_path: Path, over: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path / "c.json", **over), root_uid=MY_UID)


def test_config_rejects_unsafe_files(tmp_path: Path) -> None:
    p = write_cfg(tmp_path / "c.json")
    with pytest.raises(ConfigError):
        load_config(p, root_uid=MY_UID + 1)  # wrong owner
    os.chmod(p, 0o666)
    with pytest.raises(ConfigError):
        load_config(p, root_uid=MY_UID)  # writable by others
    link = tmp_path / "l.json"
    link.symlink_to(write_cfg(tmp_path / "t.json"))
    with pytest.raises(ConfigError):
        load_config(link, root_uid=MY_UID)
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.json", root_uid=MY_UID)
    bad = tmp_path / "b.json"
    bad.write_text("{not json")
    os.chmod(bad, 0o644)
    with pytest.raises(ConfigError):
        load_config(bad, root_uid=MY_UID)
    missing_key = tmp_path / "m.json"
    missing_key.write_text("{}")
    os.chmod(missing_key, 0o644)
    with pytest.raises(ConfigError):
        load_config(missing_key, root_uid=MY_UID)


def write_pin(path: Path, pub: bytes, domains: list[str], **over: Any) -> Path:
    doc = {
        "key_id": key_id(pub),
        "public_key": base64.b64encode(pub).decode(),
        "domains": domains,
        "created_at": "t",
    }
    doc.update(over)
    path.write_text(json.dumps(doc))
    os.chmod(path, 0o644)
    return path


def test_pin_loader(tmp_path: Path) -> None:
    rig = Rig()
    doms = ["a.v1", "b.v1"]
    p = write_pin(tmp_path / "p.json", rig.signer.public_key, doms)
    assert load_pin(p, required_domains=doms, root_uid=MY_UID) == rig.signer.public_key
    with pytest.raises(PinError):
        load_pin(p, required_domains=["a.v1", "c.v1"], root_uid=MY_UID)
    with pytest.raises(PinError):
        load_pin(p, required_domains=doms, root_uid=MY_UID + 1)
    bad = write_pin(tmp_path / "b.json", rig.signer.public_key, doms, key_id="0" * 64)
    with pytest.raises(PinError):
        load_pin(bad, required_domains=doms, root_uid=MY_UID)
    os.chmod(p, 0o666)
    with pytest.raises(PinError):
        load_pin(p, required_domains=doms, root_uid=MY_UID)
    with pytest.raises(PinError):
        load_pin(tmp_path / "nope.json", required_domains=doms, root_uid=MY_UID)
    junk = tmp_path / "j.json"
    junk.write_text("[]")
    os.chmod(junk, 0o644)
    with pytest.raises(PinError):
        load_pin(junk, required_domains=doms, root_uid=MY_UID)


def test_boot_clock(tmp_path: Path) -> None:
    f = tmp_path / "boot_id"
    f.write_text("0123abcd-0123-4abc-8def-0123456789ab\n")
    c = BootClock(f)
    assert c.boot_id == "0123abcd-0123-4abc-8def-0123456789ab"
    a = c.boot_ns()
    assert c.boot_ns() >= a
    f.write_text("not-a-uuid")
    with pytest.raises(ValueError):
        BootClock(f)
    assert BootClock().boot_id  # the real kernel id is readable here (read-only /proc)


# -- socket activation ----------


def test_socket_activation(sockdir: Path) -> None:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sockdir / "a.sock"))
    srv.listen(1)
    fd = os.dup(srv.fileno())
    env = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1", "LISTEN_FDNAMES": "x"}
    got = inherited_listener(env, fd=fd)
    assert got.fileno() == fd and not env  # the variables are consumed
    got.close()
    srv.close()


def test_socket_activation_refuses_everything_else(sockdir: Path) -> None:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sockdir / "b.sock"))
    srv.listen(1)
    me = str(os.getpid())
    for env in (
        {},
        {"LISTEN_PID": "1", "LISTEN_FDS": "1"},
        {"LISTEN_PID": me, "LISTEN_FDS": "2"},
        {"LISTEN_PID": me, "LISTEN_FDS": "x"},
    ):
        with pytest.raises(ActivationError):
            inherited_listener(env, fd=srv.fileno())
    unbound = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # not listening
    with pytest.raises(ActivationError):
        inherited_listener({"LISTEN_PID": me, "LISTEN_FDS": "1"}, fd=os.dup(unbound.fileno()))
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(1)
    with pytest.raises(ActivationError):
        inherited_listener({"LISTEN_PID": me, "LISTEN_FDS": "1"}, fd=os.dup(tcp.fileno()))
    with pytest.raises(ActivationError):
        inherited_listener({"LISTEN_PID": me, "LISTEN_FDS": "1"}, fd=999)
    tcp.close()
    unbound.close()
    srv.close()


# -- rate-limited journal sink ---------------------------------------------------------------------


def entry(reason: str | None) -> AuditEntry:
    return AuditEntry(1, 2, 3, "GET", "/info", reason, None, reason or "ok", 403)


def test_journal_sink_rate_limits_per_reason_and_reports_suppression() -> None:
    lines: list[str] = []
    now = [0]
    sink = RateLimitedJournalSink(lines.append, lambda: now[0], service="t", burst=3, per_second=1)
    for _ in range(10):
        sink.record(entry("not_allow_listed"))
    assert len(lines) == 3  # burst only
    sink.record(entry("peer_uid_denied"))  # another reason has its own bucket
    assert len(lines) == 4
    now[0] += 2_000_000_000  # two seconds: two tokens back
    sink.record(entry("not_allow_listed"))
    assert any("audit_suppressed" in x and '"count":7' in x for x in lines)
    for _ in range(50):
        sink.record(entry(None))  # successful actions are never dropped
    assert sum('"reason":null' in x for x in lines) == 50
    for x in lines:
        d = json.loads(x)
        assert d["service"] == "t" and d["kind"] in {"audit", "audit_suppressed"}


def test_journal_sink_rejects_non_entries_and_bad_limits() -> None:
    sink = RateLimitedJournalSink(lambda _l: None, lambda: 0, service="t")
    with pytest.raises(TypeError):
        sink.record({"reason": "x"})
    with pytest.raises(ValueError):
        RateLimitedJournalSink(lambda _l: None, lambda: 0, service="t", burst=0)
    with pytest.raises(ValueError):
        RateLimitedJournalSink(lambda _l: None, lambda: 0, service="t", per_second=0)


# -- the socket server ----------


class Served:
    def __init__(self, sockdir: Path, **kw: Any) -> None:
        self.rig = Rig()
        self.rig.restart(reaper_uid=MY_UID)
        self.rig.past_holdoff()
        self.path = sockdir / "fwd.sock"
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.path))
        self.listener.listen(16)
        self.notes: list[tuple[str, dict[str, object]]] = []
        self.server = ForwarderServer(
            self.rig.fw, self.listener, note=lambda k, f: self.notes.append((k, f)), **kw
        )
        self.stop = threading.Event()
        self.t = threading.Thread(target=self.server.serve_forever, args=(self.stop,), daemon=True)
        self.t.start()

    def ask(self, raw: bytes, *, shut: bool = True) -> bytes:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(5)
            c.connect(str(self.path))
            c.sendall(raw)
            out = b""
            while chunk := c.recv(65536):
                out += chunk
            return out

    def close(self) -> None:
        self.stop.set()
        self.t.join(3)
        self.listener.close()


@pytest.fixture
def served(sockdir: Path) -> Iterator[Served]:
    s = Served(sockdir)
    yield s
    s.close()


def status_of(reply: bytes) -> int:
    return int(reply.split(b" ", 2)[1])


def test_server_serves_a_read(served: Served) -> None:
    reply = served.ask(http("GET", "/info"))
    assert status_of(reply) == 200 and b'"ID"' in reply
    assert b"Connection: close" in reply and b"Content-Length:" in reply


def test_server_uses_the_real_peer_uid(sockdir: Path) -> None:
    s = Served(sockdir)
    try:
        s.rig.restart(reaper_uid=MY_UID + 1)
        s.server._fw = s.rig.fw
        r = s.ask(http("GET", "/info"))
        assert status_of(r) == 403 and b"Content-Length: 0" in r
        assert s.rig.fw.counters.by_reason.get("peer_uid_denied") == 1
        assert s.rig.daemon.calls == []
    finally:
        s.close()


def test_server_full_cleanup_flow_over_a_socket(served: Served) -> None:
    body = served.rig.snapshot_request()
    reply = served.ask(body)
    assert (
        status_of(reply) == 204 and b"Content-Length" not in reply and reply.endswith(b"\r\n\r\n")
    )
    auth = served.rig.auth(execution_id=EXEC)
    reply = served.ask(http("DELETE", f"/containers/{CID}?force=1", {"X-CS-Authorization": auth}))
    assert status_of(reply) == 204
    assert served.rig.daemon.acts() == [("DELETE", f"/v1.57/containers/{CID}?force=1")]
    again = served.ask(http("DELETE", f"/containers/{CID}?force=1", {"X-CS-Authorization": auth}))
    assert status_of(again) == 403  # replay refused, with an empty body


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x00" * 100,
        b"GET /info HTTP/1.1\r\nHost: x\r\n" + b"A: b\r\n" * 3000 + b"\r\n",
        http("POST", "/containers/create"),
        http(
            "POST", "/_cs/snapshot", {"Content-Type": "application/json", "Content-Length": "70000"}
        ),
        http(
            "POST",
            "/_cs/snapshot",
            {"Content-Type": "application/json", "Content-Length": "10"},
            b"short",
        ),
    ],
)
def test_server_refuses_bad_input_without_touching_the_daemon(
    served: Served, raw: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(svc, "BODY_TIMEOUT_S", 0.3)
    reply = served.ask(raw) if raw else b""
    if reply:
        assert status_of(reply) in (400, 403)
    assert served.rig.daemon.calls == []
    assert status_of(served.ask(http("GET", "/info"))) == 200  # the server is still healthy


def test_server_closes_slow_clients(sockdir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(svc, "HEAD_TIMEOUT_S", 0.3)
    s = Served(sockdir)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(3)
            c.connect(str(s.path))
            c.sendall(b"GET /inf")  # never finishes
            t0 = time.monotonic()
            out = b""
            while chunk := c.recv(1024):
                out += chunk
            assert time.monotonic() - t0 < 2
            assert status_of(out) == 400
        assert s.rig.daemon.calls == []
    finally:
        s.close()


def test_server_connection_caps(sockdir: Path) -> None:
    s = Served(sockdir, global_cap=2, peer_cap=2)
    try:
        held = []
        for _ in range(2):
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(str(s.path))
            c.sendall(b"GET /inf")  # holds a slot while the head times out
            held.append(c)
        time.sleep(0.2)
        extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        extra.settimeout(2)
        extra.connect(str(s.path))
        try:
            extra.sendall(http("GET", "/info"))
        except OSError:
            pass
        try:
            assert extra.recv(1024) == b""  # closed immediately: no work was done for it
        except ConnectionResetError:
            pass  # the same thing, seen as a reset because our request was never read
        assert s.server.stats.refused_caps >= 1
        extra.close()
        for c in held:
            c.close()
    finally:
        s.close()


def test_server_emits_counters_and_survives_a_transport_error(
    sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(svc, "COUNTERS_EVERY_S", 0.2)
    s = Served(sockdir)
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(str(s.path))
        c.sendall(http("GET", "/info"))
        c.close()  # the client leaves before reading the reply
        time.sleep(0.8)
        assert status_of(s.ask(http("GET", "/info"))) == 200
        assert any(k == "counters" for k, _ in s.notes)
    finally:
        s.close()


def test_read_request_and_format_response_helpers() -> None:
    a, b = socket.socketpair()
    b.sendall(
        http(
            "POST",
            "/_cs/snapshot",
            {"Content-Type": "application/json", "Content-Length": "4"},
            b"abcdEXTRA",
        )
    )
    got = read_request(a)
    assert got.endswith(b"abcdEXTRA")  # extra bytes are passed on so the core can refuse them
    a.close()
    b.close()
    from app.forwarder.models import Response

    assert format_response(Response(204)).startswith(b"HTTP/1.1 204 No Content\r\n")
    r = format_response(Response(403, b"", "x"))
    assert b"Content-Length: 0" in r and b"x" not in r.split(b"\r\n\r\n")[0].replace(
        b"Connection", b""
    )


# -- main refuses to start on any doubt ----------


def test_main_refuses_to_start(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--config", str(tmp_path / "missing.json")]) == EX_CONFIG
    assert "refusing to start" in capsys.readouterr().err
    cfg = write_cfg(tmp_path / "c.json", pin_path=str(tmp_path / "nope.json"))
    os.chmod(cfg, 0o644)
    assert main(["--config", str(cfg)]) == EX_CONFIG  # not root-owned (or pin missing): refused
