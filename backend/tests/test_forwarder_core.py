"""Forwarder core (spec §13.2, §8A): pure code, fake daemon and fake clock, no socket or Docker."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import pytest

from app.forwarder.core import Forwarder
from app.forwarder.models import REASONS, ForwarderConfig, status_for
from app.reaper.forwarder_messages import (
    Authorization,
    ForwarderMessageError,
    ForwarderVerifier,
    ReaperForwarderSigner,
)
from app.reaper.models import FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN, NO_ASSESSMENT_DOMAIN
from tests.forwarder_helpers import (
    CID,
    ENGINE,
    EPOCH,
    NID,
    OTHER_EPOCH,
    PREFIX,
    REAPER_UID,
    SECRET,
    Rig,
    b64,
    container_doc,
    http,
    network_doc,
)
from tests.reaper_helpers import EXEC, EXEC2, INSTALL

OTHER_INSTALL = "99999999-9999-4999-8999-999999999999"
LABEL_Q = quote(json.dumps({"label": [f"cybersentinel.installation_id={INSTALL}"]}), safe="")


# ---------------------------------------------------------------- allow-list and framing


@pytest.fixture
def rig() -> Rig:
    return Rig()


@pytest.mark.parametrize(
    "raw",
    [
        http("POST", "/containers/create"),
        http("POST", f"/containers/{CID}/exec"),
        http("POST", f"/containers/{CID}/start"),
        http("POST", f"/containers/{CID}/attach"),
        http("GET", f"/containers/{CID}/logs"),
        http("GET", f"/containers/{CID}/archive"),
        http("POST", "/networks/create"),
        http("POST", "/build"),
        http("POST", "/images/create"),
        http("GET", "/events"),
        http("GET", "/version"),
        http("PUT", f"/containers/{CID}/archive"),
        http("PATCH", "/info"),
        http("HEAD", "/info"),
        http("get", "/info"),
        http("OPTIONS", "/info"),
        http("GET", "/_cs/snapshot"),
        http("GET", "/"),
    ],
)
def test_unlisted_requests_are_refused_and_never_reach_the_daemon(rig: Rig, raw: bytes) -> None:
    resp = rig.send(raw)
    assert resp.status in (400, 403)
    assert resp.reason in {"not_allow_listed", "bad_request_framing"}
    assert rig.daemon.calls == []


@pytest.mark.parametrize(
    "target",
    [
        f"//containers/{CID}/json",
        f"/containers/./{CID}/json",
        f"/containers/../containers/{CID}/json",
        f"/containers/%2e%2e/containers/{CID}/json",
        f"/containers/{CID}%2Fjson",
        f"/containers/{CID}/json/",
        f"/containers/{CID.upper()}/json",
        f"/containers/{'b' * 63}/json",
        f"/containers/{'b' * 65}/json",
        "/containers/cs-name/json",
        f"/containers/{CID}/json#frag",
        f"/containers\\{CID}/json",
        f"/v1.57/containers/{CID}/json",
        f"/containers/{CID}/json?x=1",
    ],
)
def test_path_tricks_are_refused(rig: Rig, target: str) -> None:
    resp = rig.send(http("GET", target))
    assert resp.status in (400, 403)
    assert rig.daemon.calls == []


def test_inspect_by_exact_id_is_allowed(rig: Rig) -> None:
    assert rig.send(http("GET", f"/containers/{CID}/json")).status == 200
    assert rig.send(http("GET", f"/networks/{NID}")).status == 200
    assert [c[1] for c in rig.daemon.calls] == [
        f"{PREFIX}/containers/{CID}/json",
        f"{PREFIX}/networks/{NID}",
    ]


@pytest.mark.parametrize(
    "headers",
    [
        {"User-Agent": "x"},
        {"Transfer-Encoding": "chunked"},
        {"Upgrade": "websocket"},
        {"Expect": "100-continue"},
        {"TE": "trailers"},
        {"Connection": "Upgrade"},
        {"Connection": "keep-alive"},
        {"Content-Length": "5"},
        {"X-CS-Authorization": "abc"},
        {"Authorization": "x"},
        {"X-Forwarded-For": "1.2.3.4"},
    ],
)
def test_forbidden_headers_on_a_read(rig: Rig, headers: dict[str, str]) -> None:
    assert rig.send(http("GET", "/info", headers)).status in (400, 403)
    assert rig.daemon.calls == []


def test_duplicate_header_is_refused(rig: Rig) -> None:
    raw = b"GET /info HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: close\r\n\r\n"
    assert rig.send(raw).status == 400
    assert rig.daemon.calls == []


@pytest.mark.parametrize(
    "raw",
    [
        b"GET /info HTTP/1.0\r\nHost: a\r\nConnection: close\r\n\r\n",
        b"GET /info HTTP/1.1\nHost: a\nConnection: close\n\n",
        b"GET /info HTTP/1.1\r\nHost: a\r\n folded\r\nConnection: close\r\n\r\n",
        b"GET /info HTTP/1.1\r\nHost: a\rX: y\r\nConnection: close\r\n\r\n",
        b"GET /info HTTP/1.1\r\nHost: a\x00\r\nConnection: close\r\n\r\n",
        b"GET /info HTTP/1.1\r\nHost: a\r\nConnection: close\r\n",
        b"GET  /info HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        b"",
        b"\r\n\r\n",
        b"GET /info HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n" + b"X" * 8200,
        b"GET /" + b"a" * 3000 + b" HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        b"GET /info HTTP/1.1\r\nHost: a\r\n" + b"X-A: b\r\n" * 2000 + b"\r\n",
    ],
)
def test_malformed_framing_is_refused(rig: Rig, raw: bytes) -> None:
    resp = rig.send(raw)
    assert resp.status in (400, 403)
    assert rig.daemon.calls == []


def test_body_on_a_non_snapshot_row_is_refused(rig: Rig) -> None:
    raw = http("GET", "/info", {"Content-Length": "2"}, b"{}")
    assert rig.send(raw).status in (400, 403)
    assert rig.daemon.calls == []


def test_wrong_peer_uid_is_refused_before_parsing(rig: Rig) -> None:
    resp = rig.send(http("GET", "/info"), uid=REAPER_UID + 1)
    assert resp.status == 403 and resp.reason == "peer_uid_denied"
    assert rig.daemon.calls == []
    assert rig.send(b"\xff\xfe garbage", uid=0).reason == "peer_uid_denied"


def test_garbage_bytes_never_raise(rig: Rig) -> None:
    for raw in (b"\x00" * 50, b"\xff" * 9000, b"GET", b"POST /_cs/snapshot HTTP/1.1\r\n\r\n"):
        assert rig.send(raw).status in (400, 403)


# ---------------------------------------------------------------- reads


def test_info_passes_through_with_a_size_cap(rig: Rig) -> None:
    resp = rig.send(http("GET", "/info"))
    assert resp.status == 200 and json.loads(resp.body)["ID"] == ENGINE
    rig.daemon.big = True
    assert rig.send(http("GET", "/info")).reason == "size_exceeded"


def test_lists_require_the_installation_filter(rig: Rig) -> None:
    for path in ("/containers/json", "/networks"):
        assert rig.send(http("GET", path)).reason == "installation_label_missing"
    other = quote(json.dumps({"label": ["cybersentinel.installation_id=another-install"]}), safe="")
    assert rig.send(http("GET", f"/containers/json?filters={other}")).reason == (
        "installation_label_missing"
    )
    bad_key = quote(
        json.dumps({"label": [f"cybersentinel.installation_id={INSTALL}"], "volume": ["x"]}),
        safe="",
    )
    assert rig.send(http("GET", f"/containers/json?filters={bad_key}")).status in (400, 403)
    assert rig.daemon.calls == []


def test_list_with_valid_filter_is_forwarded_and_reduced(rig: Rig) -> None:
    rig.daemon.list_body = json.dumps(
        [
            {
                "Id": CID,
                "Names": ["/cs-test"],
                "Image": "x",
                "Command": f"run {SECRET}",
                "Labels": {"cybersentinel.installation_id": INSTALL, "other": SECRET},
                "Mounts": [{"Source": f"/host/{SECRET}"}],
                "State": "running",
                "Created": 5,
                "Ports": [],
            }
        ]
    ).encode()
    resp = rig.send(http("GET", f"/containers/json?all=1&limit=10&filters={LABEL_Q}"))
    assert resp.status == 200
    assert SECRET.encode() not in resp.body
    item = json.loads(resp.body)[0]
    assert set(item) <= {"Id", "Names", "Labels", "State", "Created"}
    assert "other" not in item["Labels"]
    method, target = rig.daemon.calls[0]
    assert method == "GET" and target.startswith(f"{PREFIX}/containers/json?")
    assert INSTALL in target


@pytest.mark.parametrize(
    "extra", ["limit=0", "limit=100000", "limit=abc", "all=yes", "size=1", "limit=1&limit=2"]
)
def test_list_bounds_and_unknown_keys(rig: Rig, extra: str) -> None:
    resp = rig.send(http("GET", f"/containers/json?{extra}&filters={LABEL_Q}"))
    assert resp.status in (400, 403)
    assert rig.daemon.calls == []


def test_network_list_is_reduced(rig: Rig) -> None:
    rig.daemon.list_body = json.dumps([network_doc()]).encode()
    resp = rig.send(http("GET", f"/networks?filters={LABEL_Q}"))
    assert resp.status == 200
    assert b"IPAM" not in resp.body and SECRET.encode() not in resp.body


def test_inspect_reduction_never_leaks_secrets(rig: Rig) -> None:
    resp = rig.send(http("GET", f"/containers/{CID}/json"))
    assert resp.status == 200
    for needle in (
        SECRET.encode(),
        b'"Env"',
        b'"Cmd"',
        b'"Entrypoint"',
        b'"Mounts"',
        b'"Binds"',
        b"LogPath",
    ):
        assert needle not in resp.body
    doc = json.loads(resp.body)
    assert doc["Config"]["Labels"] == container_doc()["Config"]["Labels"]
    assert doc["HostConfig"]["Annotations"] == {"io.cybersentinel.apparmor-profile": "cs-tool-v1"}
    assert doc["State"]["Pid"] == 123


def test_network_inspect_reduction(rig: Rig) -> None:
    resp = rig.send(http("GET", f"/networks/{NID}"))
    assert resp.status == 200
    assert SECRET.encode() not in resp.body and b"IPAM" not in resp.body
    assert json.loads(resp.body)["Internal"] is True
    assert "unrelated" not in json.loads(resp.body)["Labels"]


def test_inspect_unknown_object_is_404_and_oversize_is_refused(rig: Rig) -> None:
    assert rig.send(http("GET", f"/containers/{'c' * 64}/json")).status == 404
    rig.daemon.big = True
    assert rig.send(http("GET", f"/containers/{CID}/json")).reason == "size_exceeded"


def test_malformed_daemon_json_is_a_safe_refusal(rig: Rig) -> None:
    rig.daemon.add(CID, "container", {**container_doc(), "State": "oops"})
    resp = rig.send(http("GET", f"/containers/{CID}/json"))
    assert resp.status == 503 and resp.reason == "daemon_unavailable"
    # nothing usable (no Config, no labels): a destructive call is refused, the daemon not acted on
    rig.daemon.add(CID, "container", {"Id": CID})
    rig.ready()
    assert rig.destructive().reason == "kind_mismatch"
    assert rig.daemon.acts() == []


def test_daemon_unavailable_on_read(rig: Rig) -> None:
    rig.daemon.unavailable = True
    resp = rig.send(http("GET", "/info"))
    assert resp.status == 503 and resp.reason == "daemon_unavailable"


# ---------------------------------------------------------------- snapshots (S1) and §8A


def test_snapshot_accepted_then_advances(rig: Rig) -> None:
    assert rig.publish(seq=1).status == 204
    assert rig.publish(seq=2).status == 204


@pytest.mark.parametrize("second", [1, 0])
def test_same_or_lower_seq_is_regressed(rig: Rig, second: int) -> None:
    assert rig.publish(seq=1).status == 204
    assert rig.publish(seq=second).reason == "snapshot_regressed"


def test_two_snapshots_with_the_same_seq_accept_at_most_one(rig: Rig) -> None:
    assert rig.publish(seq=5, active_execution_ids=[EXEC]).status == 204
    assert rig.publish(seq=5, active_execution_ids=[EXEC2]).reason == "snapshot_regressed"


def test_snapshot_from_another_epoch_is_refused(rig: Rig) -> None:
    resp = rig.publish(ledger_epoch=OTHER_EPOCH, seq=9)
    assert resp.reason == "epoch_mismatch"


def test_no_epoch_pinned_refuses_snapshots_and_destructive_calls() -> None:
    rig = Rig(accepted_epoch=None)
    rig.past_holdoff()
    assert rig.publish().reason == "epoch_mismatch"
    assert rig.destructive().reason == "epoch_mismatch"
    assert rig.daemon.acts() == []


def test_snapshot_expired_and_wrong_boot(rig: Rig) -> None:
    raw = rig.snapshot_request()
    rig.clock.advance(61_000_000_000)
    assert rig.send(raw).reason == "snapshot_expired"
    assert rig.publish(issued_boot_id="other-boot").reason == "snapshot_expired"


def test_snapshot_wrong_installation_and_signature(rig: Rig) -> None:
    assert rig.publish(installation_id=OTHER_INSTALL).reason == "installation_label_missing"
    other = ReaperForwarderSigner.generate()
    body = (
        other.issue_snapshot(
            ledger_epoch=EPOCH,
            seq=1,
            installation_id=INSTALL,
            daemon_id=ENGINE,
            active_execution_ids=[EXEC],
            issued_boot_id=rig.clock.boot_id,
            now_boot_ns=rig.clock.boot_ns(),
        )
        .model_dump_json()
        .encode()
    )
    raw = http(
        "POST",
        "/_cs/snapshot",
        {"Content-Type": "application/json", "Content-Length": str(len(body))},
        body,
    )
    assert rig.send(raw).reason == "snapshot_signature_invalid"


def test_authorization_record_is_not_accepted_as_a_snapshot(rig: Rig) -> None:
    signed = rig.signer.issue_authorization(
        installation_id=INSTALL,
        ledger_epoch=EPOCH,
        execution_id=EXEC,
        daemon_id=ENGINE,
        action="remove",
        object_kind="container",
        object_id=CID,
        issued_boot_id=rig.clock.boot_id,
        now_boot_ns=rig.clock.boot_ns(),
    )
    body = signed.model_dump_json().encode()
    headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    assert rig.send(http("POST", "/_cs/snapshot", headers, body)).status in (400, 403)
    assert rig.fw.counters.by_reason.get("snapshot_missing_or_expired", 0) == 0


@pytest.mark.parametrize(
    "mutate",
    [
        lambda h, b: (h | {"Content-Type": "text/plain"}, b),
        lambda h, b: (h | {"Content-Length": str(len(b) + 1)}, b),
        lambda h, b: (h | {"Content-Length": str(len(b) - 1)}, b),
        lambda h, b: ({k: v for k, v in h.items() if k != "Content-Length"}, b),
        lambda h, b: (h | {"Transfer-Encoding": "chunked"}, b),
        lambda h, b: (h | {"Content-Length": "65537"}, b"x" * 65537),
        lambda h, b: (h | {"X-CS-Authorization": "abc"}, b),
        lambda h, b: (h | {"Content-Length": "0"}, b""),
        lambda h, b: (h | {"Content-Length": "7"}, b"not json"[:7]),
    ],
)
def test_snapshot_framing_failures(rig: Rig, mutate: Callable[..., Any]) -> None:
    good = rig.snapshot_request()
    head, _, body = good.partition(b"\r\n\r\n")
    headers = {}
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.decode().partition(": ")
        headers[k] = v
    headers, body = mutate(headers, body)
    resp = rig.send(http("POST", "/_cs/snapshot", headers, body, base=False))
    assert resp.status in (400, 403)
    assert rig.daemon.calls == []


def test_snapshot_wrong_peer(rig: Rig) -> None:
    assert rig.send(rig.snapshot_request(), uid=1).reason == "peer_uid_denied"


def test_restart_forgets_the_snapshot_and_restarts_holdoff(rig: Rig) -> None:
    rig.ready()
    assert rig.destructive().status == 204
    rig.restart()
    assert rig.destructive().reason == "holdoff_after_restart"
    rig.past_holdoff()
    assert rig.destructive().reason == "snapshot_missing_or_expired"


def test_new_epoch_needs_new_pin_and_old_messages_die() -> None:
    rig = Rig()
    rig.ready()
    old_auth = rig.auth()
    rig.restart(accepted_epoch=OTHER_EPOCH)
    rig.past_holdoff()
    assert rig.publish(seq=1).reason == "epoch_mismatch"
    assert rig.publish(ledger_epoch=OTHER_EPOCH, seq=1, active_execution_ids=[EXEC]).status == 204
    assert rig.destructive(auth=old_auth).reason == "epoch_mismatch"


# ---------------------------------------------------------------- destructive pipeline


def test_destructive_happy_paths_forward_exact_targets(rig: Rig) -> None:
    rig.ready()
    assert rig.destructive().status == 204
    assert (
        rig.destructive("POST", f"/containers/{CID}/kill?signal=SIGKILL", action="kill").status
        == 204
    )
    assert (
        rig.destructive(
            "DELETE", f"/networks/{NID}", action="remove", object_kind="network", object_id=NID
        ).status
        == 204
    )
    assert rig.daemon.acts() == [
        ("DELETE", f"{PREFIX}/containers/{CID}?force=1"),
        ("POST", f"{PREFIX}/containers/{CID}/kill?signal=SIGKILL"),
        ("DELETE", f"{PREFIX}/networks/{NID}"),
    ]


def test_destructive_response_has_no_daemon_body(rig: Rig) -> None:
    rig.ready()
    resp = rig.destructive()
    assert resp.body == b""


@pytest.mark.parametrize(
    "target",
    [
        "/containers/cs-name?force=1",
        f"/containers/{CID}",
        f"/containers/{CID}?force=0",
        f"/containers/{CID}?force=1&v=1",
        f"/containers/{CID}?force=1&link=1",
        f"/containers/{CID}?v=1",
    ],
)
def test_delete_variants_are_refused(rig: Rig, target: str) -> None:
    rig.ready()
    assert rig.destructive("DELETE", target).status in (400, 403)
    assert rig.daemon.acts() == []


@pytest.mark.parametrize("sig", ["SIGTERM", "9", "KILL", ""])
def test_kill_other_signals_are_refused(rig: Rig, sig: str) -> None:
    rig.ready()
    resp = rig.destructive("POST", f"/containers/{CID}/kill?signal={sig}", action="kill")
    assert resp.status in (400, 403)
    assert rig.daemon.acts() == []


def test_missing_authorization_header(rig: Rig) -> None:
    rig.ready()
    assert rig.destructive(auth="").reason == "no_authorization"
    assert rig.daemon.acts() == []


def test_garbled_authorization_header(rig: Rig) -> None:
    rig.ready()
    for junk in ("!!!", "AAAA", "x" * 4097):
        assert rig.destructive(auth=junk).status in (400, 403)
    assert rig.daemon.acts() == []


def test_holdoff_blocks_before_anything_else(rig: Rig) -> None:
    assert rig.publish().status == 204
    assert rig.destructive().reason == "holdoff_after_restart"
    assert rig.daemon.calls == []


def test_signature_from_another_key(rig: Rig) -> None:
    rig.ready()
    other = ReaperForwarderSigner.generate()
    forged = b64(
        other.issue_authorization(
            installation_id=INSTALL,
            ledger_epoch=EPOCH,
            execution_id=EXEC,
            daemon_id=ENGINE,
            action="remove",
            object_kind="container",
            object_id=CID,
            issued_boot_id=rig.clock.boot_id,
            now_boot_ns=rig.clock.boot_ns(),
        )
    )
    assert rig.destructive(auth=forged).reason == "auth_signature_invalid"


def test_snapshot_signed_authorization_is_refused(rig: Rig) -> None:
    rig.ready()
    snap = rig.signer.issue_snapshot(
        ledger_epoch=EPOCH,
        seq=50,
        installation_id=INSTALL,
        daemon_id=ENGINE,
        active_execution_ids=[EXEC],
        issued_boot_id=rig.clock.boot_id,
        now_boot_ns=rig.clock.boot_ns(),
    )
    assert rig.destructive(auth=b64(snap)).status in (400, 403)
    assert rig.daemon.acts() == []


def test_wrong_epoch_authorization(rig: Rig) -> None:
    rig.ready()
    assert rig.destructive(ledger_epoch=OTHER_EPOCH).reason == "epoch_mismatch"


def test_expired_wrong_boot_and_too_long(rig: Rig) -> None:
    rig.ready()
    a = rig.auth()
    rig.clock.advance(31_000_000_000)
    assert rig.destructive(auth=a).reason == "auth_expired"
    assert rig.publish(seq=2, active_execution_ids=[EXEC]).status == 204
    assert rig.destructive(issued_boot_id="other-boot").reason == "auth_expired"
    with pytest.raises(ValueError):
        rig.signer.issue_authorization(
            installation_id=INSTALL,
            ledger_epoch=EPOCH,
            execution_id=EXEC,
            daemon_id=ENGINE,
            action="remove",
            object_kind="container",
            object_id=CID,
            issued_boot_id="b",
            now_boot_ns=0,
            ttl_ns=31_000_000_000,
        )


def test_far_future_expiry_is_refused(rig: Rig) -> None:
    rig.ready()
    auth = rig.signer.sign_authorization(
        Authorization(
            installation_id=INSTALL,
            ledger_epoch=EPOCH,
            execution_id=EXEC,
            daemon_id=ENGINE,
            action="remove",
            object_kind="container",
            object_id=CID,
            nonce="a" * 32,
            issued_boot_id=rig.clock.boot_id,
            expires_boot_ns=rig.clock.boot_ns() + 3_600_000_000_000,
        )
    )
    assert rig.destructive(auth=b64(auth)).reason == "auth_expired"


@pytest.mark.parametrize(
    "target,over",
    [
        (f"/containers/{CID}?force=1", {"object_id": "c" * 64}),
        (f"/containers/{CID}?force=1", {"action": "kill"}),
        (f"/containers/{CID}?force=1", {"object_kind": "network", "object_id": CID}),
        (f"/networks/{NID}", {"object_kind": "container"}),
    ],
)
def test_authorization_must_bind_to_the_request(
    rig: Rig, target: str, over: dict[str, Any]
) -> None:
    rig.ready()
    assert rig.destructive("DELETE", target, **over).reason in {
        "auth_object_mismatch",
        "kind_mismatch",
    }
    assert rig.daemon.acts() == []


def test_no_snapshot_expired_snapshot_and_foreign_snapshot(rig: Rig) -> None:
    rig.past_holdoff()
    assert rig.destructive().reason == "snapshot_missing_or_expired"
    assert rig.publish().status == 204
    rig.clock.advance(61_000_000_000)
    assert rig.destructive().reason in {"snapshot_missing_or_expired"}
    assert rig.daemon.acts() == []


def test_authorization_for_another_installation(rig: Rig) -> None:
    rig.ready()
    resp = rig.destructive(installation_id=OTHER_INSTALL)
    assert resp.status == 403 and resp.reason in REASONS
    assert rig.daemon.acts() == []


def test_replay_is_refused(rig: Rig) -> None:
    rig.ready()
    a = rig.auth()
    assert rig.destructive(auth=a).status == 204
    assert rig.destructive(auth=a).reason == "auth_replayed"
    assert len(rig.daemon.acts()) == 1


def test_early_refusal_does_not_consume_the_nonce(rig: Rig) -> None:
    rig.past_holdoff()
    a = rig.auth()
    assert rig.destructive(auth=a).reason == "snapshot_missing_or_expired"
    assert rig.publish(active_execution_ids=[EXEC]).status == 204
    assert rig.destructive(auth=a).status == 204


def test_nonce_is_consumed_at_step_9_even_if_a_later_step_refuses(rig: Rig) -> None:
    rig.ready()
    rig.daemon.engine = "another-engine"
    a = rig.auth()
    assert rig.destructive(auth=a).reason == "engine_id_mismatch"
    rig.daemon.engine = ENGINE
    assert rig.destructive(auth=a).reason == "auth_replayed"


def test_execution_not_active_in_snapshot(rig: Rig) -> None:
    rig.past_holdoff()
    assert rig.publish(active_execution_ids=[EXEC2]).status == 204
    assert rig.destructive().reason == "execution_not_active"
    assert rig.daemon.acts() == []


def test_label_checks_on_the_object(rig: Rig) -> None:
    rig.ready()
    rig.daemon.add(CID, "container", container_doc(install=None))
    assert rig.destructive().reason == "installation_label_missing"
    rig.daemon.add(CID, "container", container_doc(install=OTHER_INSTALL))
    assert rig.destructive().reason in {"installation_label_missing", "installation_mismatch"}
    rig.daemon.add(CID, "container", container_doc(execution=EXEC2))
    assert rig.destructive().reason in {"execution_mismatch", "execution_not_active"}
    rig.daemon.add(CID, "container", container_doc(execution=None))
    assert rig.destructive().status == 403
    assert rig.daemon.acts() == []


def test_object_kind_mismatch_at_the_daemon(rig: Rig) -> None:
    rig.ready()
    # the id exists, but as a network, while the request addresses a container
    rig.daemon.objects.pop(CID)
    rig.daemon.add(CID, "network", network_doc(CID))
    assert rig.destructive().status in (403, 404)
    assert rig.daemon.acts() == []


def test_missing_object_is_object_absent_after_consuming_the_nonce(rig: Rig) -> None:
    rig.ready()
    rig.daemon.objects.pop(CID)
    a = rig.auth()
    resp = rig.destructive(auth=a)
    assert resp.status == 404 and resp.reason == "object_absent"
    assert rig.destructive(auth=a).reason == "auth_replayed"


def test_daemon_unavailable_during_destructive(rig: Rig) -> None:
    rig.ready()
    rig.daemon.unavailable = True
    resp = rig.destructive()
    assert resp.status == 503 and resp.reason == "daemon_unavailable"


def test_daemon_5xx_on_act_is_unavailable(rig: Rig) -> None:
    rig.ready()
    rig.daemon.act_status = 500
    assert rig.destructive().reason == "daemon_unavailable"


def test_replay_cache_full_refuses_and_expiry_frees_space() -> None:
    rig = Rig(replay_capacity=2)
    rig.ready()
    assert rig.destructive().status == 204
    assert rig.destructive().status == 204
    assert rig.destructive().reason == "replay_cache_full"
    assert len(rig.daemon.acts()) == 2
    rig.clock.advance(40_000_000_000)  # past expiry + margin
    assert rig.publish(seq=2, active_execution_ids=[EXEC, EXEC2]).status == 204
    assert rig.destructive().status == 204


def test_unexpected_exception_is_a_500_internal_error(rig: Rig) -> None:
    rig.ready()

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError(SECRET)

    rig.daemon.request = boom  # type: ignore[assignment]
    resp = rig.send(http("GET", "/info"))
    assert resp.status == 500 and resp.reason == "internal_error"
    assert SECRET.encode() not in resp.body
    assert all(SECRET not in repr(e) for e in rig.sink.entries)


# ---------------------------------------------------------------- audit and counters


def test_every_reason_is_known_and_statuses_are_mapped(rig: Rig) -> None:
    rig.ready()
    rig.send(http("POST", "/containers/create"))
    rig.destructive(auth="")
    rig.destructive(ledger_epoch=OTHER_EPOCH)
    for entry in rig.sink.entries:
        assert entry.reason is None or entry.reason in REASONS
    for r in REASONS:
        assert status_for(r) in (400, 403, 500, 503)
    assert "domain_not_accepted" in REASONS


def test_counters_and_audit_never_hold_request_material(rig: Rig) -> None:
    rig.ready()
    auth = rig.auth()
    rig.destructive(auth=auth)
    rig.destructive(auth=auth)
    assert rig.fw.counters.by_reason.get("auth_replayed") == 1
    blob = repr(rig.sink.entries)
    assert auth not in blob and "signature" not in blob.lower() and SECRET not in blob
    assert all(e.template != "" and auth not in e.template for e in rig.sink.entries)


def test_forwarder_without_sink_works() -> None:
    rig = Rig()
    fw = Forwarder(rig.config, rig.verifier, rig.daemon, rig.clock)
    assert fw.handle(http("GET", "/info"), REAPER_UID).status == 200


def test_verifier_pin_needs_both_domains(rig: Rig) -> None:
    with pytest.raises((ForwarderMessageError, ValueError)):
        ForwarderVerifier.from_pin(rig.signer.public_key, [FORWARDER_AUTHZ_DOMAIN])
    with pytest.raises((ForwarderMessageError, ValueError)):
        ForwarderVerifier.from_pin(
            rig.signer.public_key, [NO_ASSESSMENT_DOMAIN, INTENT_SNAPSHOT_DOMAIN]
        )


def test_config_validation() -> None:
    with pytest.raises(ValueError):
        ForwarderConfig(INSTALL, 1, EPOCH, api_version="v1.57")
    with pytest.raises(ValueError):
        ForwarderConfig(INSTALL, 1, EPOCH, replay_capacity=0)
