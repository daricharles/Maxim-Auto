"""The backend's creation-broker client (C-1) and the broker's ``hello`` verb. Host-free."""

from __future__ import annotations

import json
import os
import socket
import struct
import tempfile
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.broker import Reply
from app.creation_broker.config import ConfigError
from app.creation_broker.service import BrokerServer, decode_request, encode_reply
from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord
from app.reaper_service.wire import UdsRpc, WireError
from app.services.real_launch.broker_client import (
    MAX_REQUEST,
    BrokerBackendClient,
    parse_broker_reply,
)
from app.services.real_launch.clients import BrokerHello, ClientUnavailable
from tests.broker_service_helpers import Service, plain_request
from tests.creation_broker_helpers import BOOT, CONTROLS, EXEC, H, provision_record
from tests.test_creation_broker_service import base_config, load

pytestmark = pytest.mark.filterwarnings("ignore")


class Loop:
    """The client's ``Rpc`` wired to the real server handler, in this thread (SQLite guard)."""

    def __init__(self, svc: Service) -> None:
        self.svc = svc
        self.seen: list[dict[str, Any]] = []

    def call(self, doc: dict[str, Any]) -> dict[str, Any]:
        self.seen.append(doc)
        body = json.dumps(doc, separators=(",", ":")).encode()
        a, b = socket.socketpair()
        try:
            a.sendall(struct.pack(">I", len(body)) + body)
            BrokerServer(self.svc.broker, a)._serve_one(b)
            a.settimeout(5)
            (n,) = struct.unpack(">I", a.recv(4))
            buf = b""
            while len(buf) < n:
                buf += a.recv(n - len(buf))
        finally:
            a.close()
            b.close()
        return parse_broker_reply(buf)


def wired(tmp: Path, **policy_over: Any) -> tuple[Service, BrokerBackendClient, Loop]:
    svc = Service(tmp, **policy_over)
    svc.cfg = replace(svc.cfg, backend_uid=os.geteuid(), deployment_fingerprint=H)
    svc.broker = svc.make_broker()
    loop = Loop(svc)
    return svc, BrokerBackendClient(loop, receipt_verifier=RecordVerifier(svc.k5.public_key)), loop


@pytest.fixture
def rig(tmp_path: Path) -> tuple[Service, BrokerBackendClient, Loop]:
    return wired(tmp_path)


# --- the broker's hello ---------------------------------------------------------------------------


def test_hello_is_a_fresh_typed_snapshot(rig: tuple[Service, BrokerBackendClient, Loop]) -> None:
    svc, client, _ = rig
    first = client.hello()
    assert first == BrokerHello(
        boot_id=BOOT,
        observed_at_ms=svc.rig.clock.boot_ns() // 1_000_000,
        daemon_id="daemon-1",
        deployment_fingerprint=H,
        controls_hash=CONTROLS,
        replay_store_ok=True,
        real_enabled=True,
    )
    svc.daemon.info_doc["ID"] = "daemon-2"
    assert client.hello().daemon_id == "daemon-2"  # read from the daemon now, never remembered


def test_hello_reports_a_disabled_class_without_granting_anything(tmp_path: Path) -> None:
    svc, client, _ = wired(tmp_path, real_enabled=False)
    assert client.hello().real_enabled is False
    reply, _, _ = svc.prepare()
    assert reply.status == "refused" and svc.daemon.containers == {}


def test_hello_refuses_a_peer_that_is_not_the_backend(tmp_path: Path) -> None:
    svc, client, _ = wired(tmp_path)
    svc.cfg = replace(svc.cfg, backend_uid=os.geteuid() + 1)
    svc.broker = svc.make_broker()
    with pytest.raises(ClientUnavailable, match="peer_not_backend"):
        client.hello()


def test_hello_refuses_without_a_fingerprint_or_a_daemon(tmp_path: Path) -> None:
    svc, client, _ = wired(tmp_path)
    svc.cfg = replace(svc.cfg, deployment_fingerprint="")
    svc.broker = svc.make_broker()
    with pytest.raises(ClientUnavailable, match="deployment_fingerprint_unset"):
        client.hello()
    svc.cfg = replace(svc.cfg, deployment_fingerprint=H)
    svc.broker = svc.make_broker()
    svc.daemon.info_doc["ID"] = ""
    with pytest.raises(ClientUnavailable, match="daemon_unavailable"):
        client.hello()


def test_hello_takes_no_extra_keys_and_creates_nothing(
    rig: tuple[Service, BrokerBackendClient, Loop],
) -> None:
    svc, client, _ = rig
    assert decode_request(b'{"verb":"hello","record":{}}') is None
    assert decode_request(b'{"verb":"hello"}') == ("hello", None, "")
    client.hello()
    assert svc.daemon.containers == {} and svc.daemon.networks == {} and svc.ev.log == []


def test_the_broker_reply_codec_carries_hello() -> None:
    raw = encode_reply(Reply("ok", None, hello={"boot_id": "b"}))
    assert json.loads(raw[4:]) == {
        "status": "ok", "reason": None, "receipt": None, "started": None,
        "hello": {"boot_id": "b"}, "identity": None,
    }  # fmt: skip


def test_the_deployment_fingerprint_is_validated_in_config(tmp_path: Path) -> None:
    assert load(tmp_path, base_config(deployment_fingerprint=H)).core.deployment_fingerprint == H
    assert load(tmp_path, base_config()).core.deployment_fingerprint == ""
    for bad in ("x", H.upper(), 5, H[:-1]):
        with pytest.raises(ConfigError):
            load(tmp_path, base_config(deployment_fingerprint=bad))


# --- prepare / start ------------------------------------------------------------------------------


def test_prepare_returns_a_receipt_only_after_verifying_it(
    rig: tuple[Service, BrokerBackendClient, Loop],
) -> None:
    svc, client, _ = rig
    req = plain_request()
    signed = svc.env.signer.sign(provision_record(req))
    out = client.prepare(signed, req)
    assert out.ok and out.reason is None and out.receipt is not None
    assert out.receipt_record is not None and out.receipt_record.execution_id == EXEC
    assert out.receipt_record.all_slots_bound and svc.daemon.started == []


def test_a_receipt_signed_by_another_key_is_not_accepted(tmp_path: Path) -> None:
    svc, _, loop = wired(tmp_path)
    client = BrokerBackendClient(
        loop, receipt_verifier=RecordVerifier(RecordSigner.generate().public_key)
    )
    req = plain_request()
    out = client.prepare(svc.env.signer.sign(provision_record(req)), req)
    assert not out.ok and out.reason == "receipt_signature_invalid" and out.receipt is None


def test_a_receipt_for_another_request_is_not_accepted(
    rig: tuple[Service, BrokerBackendClient, Loop],
) -> None:
    svc, client, _ = rig
    req = plain_request()
    other = plain_request("none")
    out = client.prepare(svc.env.signer.sign(provision_record(req)), other)
    assert not out.ok  # the broker refuses or the receipt would not match; never a receipt
    assert out.receipt is None


def test_a_broker_refusal_is_a_result_not_an_exception(tmp_path: Path) -> None:
    svc, client, _ = wired(tmp_path, real_enabled=False)
    req = plain_request()
    out = client.prepare(svc.env.signer.sign(provision_record(req)), req)
    assert not out.ok and out.reason and out.receipt is None and svc.daemon.containers == {}


def test_start_runs_through_the_client(rig: tuple[Service, BrokerBackendClient, Loop]) -> None:
    svc, client, _ = rig
    req = plain_request()
    prep = client.prepare(svc.env.signer.sign(provision_record(req)), req)
    assert prep.ok

    class Via:  # adapt the helper's direct call to the client
        def start(self, signed: SignedRecord, text: str, uid: int) -> Any:
            return client.start(signed, text)

    result = svc.launch(Reply("ok", None, prep.receipt), req, provision_record(req), broker=Via())  # type: ignore[arg-type]
    assert result.ok and len(result.started) == 1 and svc.daemon.started


def test_a_start_refusal_names_a_reason(rig: tuple[Service, BrokerBackendClient, Loop]) -> None:
    svc, client, _ = rig
    signed = svc.env.signer.sign(provision_record(plain_request()))
    out = client.start(signed, "{}")
    assert not out.ok and out.reason and svc.daemon.started == []


# --- transport and reply shape ------------------------------------------------------------


class Canned:
    def __init__(self, reply: dict[str, Any] | Exception) -> None:
        self.reply = reply

    def call(self, doc: dict[str, Any]) -> dict[str, Any]:
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def _client(reply: dict[str, Any] | Exception) -> BrokerBackendClient:
    return BrokerBackendClient(Canned(reply), receipt_verifier=RecordVerifier(b"\x01" * 32))


def _ok(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "status": "ok", "reason": None, "receipt": None, "started": None, "hello": None,
        "identity": None,
    }  # fmt: skip
    base.update(over)
    return base


GOOD_HELLO: dict[str, Any] = {
    "boot_id": BOOT, "observed_at_ms": 5, "daemon_id": "d", "deployment_fingerprint": H,
    "controls_hash": CONTROLS, "replay_store_ok": True, "real_enabled": True,
}  # fmt: skip


def test_transport_failure_is_unavailable() -> None:
    with pytest.raises(ClientUnavailable):
        _client(WireError("down")).hello()
    with pytest.raises(ClientUnavailable):
        _client(WireError("down")).start(SignedRecord(record_json="{}", signature=""), "{}")


@pytest.mark.parametrize(
    "edit",
    [
        lambda h: h.pop("boot_id"),
        lambda h: h.update(extra=1),
        lambda h: h.update(boot_id=""),
        lambda h: h.update(boot_id=5),
        lambda h: h.update(observed_at_ms=True),
        lambda h: h.update(observed_at_ms=-1),
        lambda h: h.update(daemon_id=""),
        lambda h: h.update(deployment_fingerprint="abc"),
        lambda h: h.update(controls_hash="abc"),
        lambda h: h.update(replay_store_ok="yes"),
        lambda h: h.update(real_enabled=1),
    ],
)
def test_a_malformed_hello_is_unavailable(edit: Any) -> None:
    hello = dict(GOOD_HELLO)
    edit(hello)
    with pytest.raises(ClientUnavailable):
        _client(_ok(hello=hello)).hello()


def test_an_empty_controls_hash_is_reported_as_is() -> None:
    assert _client(_ok(hello={**GOOD_HELLO, "controls_hash": ""})).hello().controls_hash == ""


def test_a_hello_refusal_or_missing_hello_is_unavailable() -> None:
    with pytest.raises(ClientUnavailable):
        _client(_ok(status="refused", reason="x")).hello()
    with pytest.raises(ClientUnavailable):
        _client(_ok()).hello()


def test_prepare_and_start_replies_must_have_their_exact_shape() -> None:
    rec = SignedRecord(record_json="{}", signature="")
    req = plain_request()
    for bad in (_ok(), _ok(receipt={"x": 1}), _ok(receipt=rec.model_dump(), started=[])):
        with pytest.raises(ClientUnavailable):
            _client(bad).prepare(rec, req)
    for bad in (
        _ok(),
        _ok(started="a"),
        _ok(started=["not-an-id"]),
        _ok(started=["a" * 64] * 65),
        _ok(started=["a" * 64], hello=GOOD_HELLO),
    ):
        with pytest.raises(ClientUnavailable):
            _client(bad).start(rec, "{}")
    assert _client(_ok(started=["a" * 64])).start(rec, "{}").started == ("a" * 64,)


def test_an_oversized_request_is_never_sent() -> None:
    rec = SignedRecord(record_json="{}", signature="")
    with pytest.raises(ClientUnavailable):
        _client(_ok(started=[])).start(rec, "x" * MAX_REQUEST)


def test_parse_broker_reply_accepts_only_the_closed_shape() -> None:
    def enc(d: Any) -> bytes:
        return json.dumps(d).encode()

    assert parse_broker_reply(enc(_ok()))["status"] == "ok"
    assert parse_broker_reply(enc(_ok(status="refused", reason="r")))["reason"] == "r"
    for bad in (
        b"nope",
        enc([]),
        enc({"status": "ok"}),
        enc({**_ok(), "more": 1}),
        enc(_ok(status="maybe")),
        enc(_ok(reason="why")),
        enc(_ok(status="refused", reason=None)),
        enc(_ok(status="refused", reason="")),
        enc(_ok(status="refused", reason="r" * 129)),
        enc(_ok(status="refused", reason="r", hello={})),
        enc(_ok(status="refused", reason="r", started=[])),
    ):
        with pytest.raises(WireError):
            parse_broker_reply(bad)


def test_the_uds_client_talks_to_the_real_server(tmp_path: Path) -> None:
    svc, _, _ = wired(tmp_path)
    short = Path(tempfile.mkdtemp(prefix="cb"))
    path = short / "b.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    client = BrokerBackendClient(
        UdsRpc(path, timeout_s=5, parse=parse_broker_reply),
        receipt_verifier=RecordVerifier(svc.k5.public_key),
    )
    got: list[Any] = []
    t = threading.Thread(target=lambda: got.append(client.hello()))
    t.start()
    conn, _ = listener.accept()
    with conn:  # the replay store is bound to this thread, so serve here
        BrokerServer(svc.broker, listener)._serve_one(conn)
    t.join(5)
    listener.close()
    path.unlink()
    short.rmdir()
    assert got and got[0].daemon_id == "daemon-1" and got[0].deployment_fingerprint == H
