"""ADR-020 §36 (Item 8): the backend learns the rootless daemon identity from the broker, signed.

Host-free: the real broker handler and the real client talk over a socketpair. Nothing opens a
daemon socket, flips a flag, accepts a class or touches a database that is not a temporary one.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.daemon import DaemonError
from app.creation_broker.records import IDENTITY_TTL_MS, DaemonIdentityRecord
from app.creation_broker.signing import RecordSigner, RecordVerifier
from app.domain.controls_manifest import REAL_REQUIRED_CONTROLS
from app.domain.execution_classification import ELIGIBLE_EXECUTION_CLASSES, ExecutionClass
from app.domain.runtime import RuntimeKind
from app.reaper.engine import Reaper
from app.services.docker_endpoint import RuntimeUnavailableError
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.daemon_identity import PinnedDaemonIdentity
from app.services.runtime_factory import ContainerRuntimeFactory
from tests.creation_broker_helpers import H
from tests.test_broker_backend_client import Loop, wired
from tests.test_real_launch_handoff import _env

NONCE = "ab" * 32
OTHER = "cd" * 32


class Tamper(Loop):
    """The real loop, with a hook on the reply of the identity verb."""

    def __init__(self, svc: Any, hook: Any = None, after: Any = None) -> None:
        super().__init__(svc)
        self.hook, self.after = hook, after

    def call(self, doc: dict[str, Any]) -> dict[str, Any]:
        out = super().call(doc)
        if doc.get("verb") == "daemon_identity":
            if self.hook is not None:
                out = self.hook(out)
            if self.after is not None:
                self.after(self.svc)
        return out


def _client(tmp: Path, hook: Any = None, after: Any = None, **policy: Any) -> Any:
    svc, client, _ = wired(tmp, **policy)
    loop = Tamper(svc, hook, after)
    client._rpc = loop  # same client, same verifier; only the transport is wrapped
    return svc, client, loop


def _resign(out: dict[str, Any], signer: RecordSigner, **over: Any) -> dict[str, Any]:
    rec = DaemonIdentityRecord.model_validate_json(out["identity"]["record_json"])
    return {**out, "identity": signer.sign(rec.model_copy(update=over)).model_dump()}


# -- the broker's side ---------------------------------------------------------------------------


def test_a_valid_request_gets_a_signed_short_lived_rootless_identity(tmp_path: Path) -> None:
    _, client, _ = _client(tmp_path)
    rec = client.daemon_identity(NONCE)
    assert rec.daemon_id == "daemon-1" and rec.runtime_kind == "rootless"
    assert rec.deployment_fingerprint == H and rec.nonce == NONCE
    assert 0 < rec.expires_at - rec.issued_at <= IDENTITY_TTL_MS
    # it states a fact and carries nothing else: no scope, class, flag or socket path
    assert set(DaemonIdentityRecord.model_fields) == {
        "version", "kind", "installation_id", "deployment_fingerprint", "daemon_id",
        "runtime_kind", "boot_id", "nonce", "issued_at", "expires_at",
    }  # fmt: skip


@pytest.mark.parametrize(
    ("setup", "nonce", "uid_shift", "reason"),
    [
        (None, NONCE, 1, "peer_not_backend"),
        (None, "short", 0, "bad_nonce"),
        (None, NONCE.upper(), 0, "bad_nonce"),
        ("mismatch", NONCE, 0, "daemon_mismatch"),
        ("down", NONCE, 0, "daemon_unavailable"),
        ("noid", NONCE, 0, "daemon_unavailable"),
        ("nofp", NONCE, 0, "deployment_fingerprint_unset"),
    ],
)
def test_the_broker_refuses_with_a_named_reason(
    tmp_path: Path, setup: str | None, nonce: str, uid_shift: int, reason: str
) -> None:
    svc, _, _ = _client(tmp_path)
    if setup == "mismatch":
        svc.daemon.info_doc["ID"] = "another-daemon"
    elif setup == "down":
        svc.daemon.info = lambda: (_ for _ in ()).throw(DaemonError("down"))  # type: ignore[method-assign]
    elif setup == "noid":
        svc.daemon.info_doc["ID"] = ""
    elif setup == "nofp":
        from dataclasses import replace

        svc.cfg = replace(svc.cfg, deployment_fingerprint="")
        svc.broker = svc.make_broker()
    reply = svc.broker.daemon_identity(nonce, os.geteuid() + uid_shift)
    assert reply.status == "refused" and reply.reason == reason and reply.identity is None


# -- the backend's verification -------------------------------------------------------------------


def test_a_refusal_or_unreachable_broker_is_unavailable(tmp_path: Path) -> None:
    svc, client, _ = _client(tmp_path)
    svc.daemon.info_doc["ID"] = "another-daemon"
    with pytest.raises(ClientUnavailable, match="daemon_mismatch"):
        client.daemon_identity(NONCE)


def test_a_signature_from_another_key_is_refused(tmp_path: Path) -> None:
    other = RecordSigner.generate()
    _, client, _ = _client(tmp_path, hook=lambda out: _resign(out, other))
    with pytest.raises(ClientUnavailable, match="not verified"):
        client.daemon_identity(NONCE)


def test_the_pinned_key_cannot_be_replaced_by_a_verifier_for_another_key(tmp_path: Path) -> None:
    _, client, _ = _client(tmp_path)
    client._receipts = RecordVerifier(RecordSigner.generate().public_key)
    with pytest.raises(ClientUnavailable, match="not verified"):
        client.daemon_identity(NONCE)


def test_a_record_for_another_nonce_is_a_replay_and_is_refused(tmp_path: Path) -> None:
    first: list[dict[str, Any]] = []

    def capture(out: dict[str, Any]) -> dict[str, Any]:
        first.append(out)
        return out

    _, client, loop = _client(tmp_path, hook=capture)
    client.daemon_identity(NONCE)
    loop.hook = lambda _out: first[0]  # an old, validly signed reply answers a new question
    with pytest.raises(ClientUnavailable, match="another request"):
        client.daemon_identity(OTHER)


def test_an_unsigned_hello_or_a_missing_identity_cannot_stand_in(tmp_path: Path) -> None:
    svc, _, _ = _client(tmp_path)
    plain = svc.make_broker().hello(os.geteuid())
    assert plain.status == "ok"  # an unsigned hello is not an identity
    _, c2, _ = _client(tmp_path / "b", hook=lambda out: {**out, "identity": None})
    with pytest.raises(ClientUnavailable, match="unexpected shape"):
        c2.daemon_identity(NONCE)


def test_an_identity_reply_that_also_carries_other_fields_is_refused(tmp_path: Path) -> None:
    _, client, _ = _client(tmp_path, hook=lambda out: {**out, "started": []})
    with pytest.raises(ClientUnavailable, match="unexpected shape"):
        client.daemon_identity(NONCE)


def test_an_overlong_lifetime_is_refused(tmp_path: Path) -> None:
    svc, client, _ = _client(tmp_path)
    k5 = svc.k5

    def longer(out: dict[str, Any]) -> dict[str, Any]:
        rec = DaemonIdentityRecord.model_validate_json(out["identity"]["record_json"])
        return _resign(out, k5, expires_at=rec.issued_at + IDENTITY_TTL_MS + 1)

    client._rpc.hook = longer
    with pytest.raises(ClientUnavailable, match="lifetime"):
        client.daemon_identity(NONCE)


def test_a_stale_record_is_refused_against_a_fresh_broker_reading(tmp_path: Path) -> None:
    _, client, _ = _client(
        tmp_path, after=lambda svc: svc.rig.clock.advance((IDENTITY_TTL_MS + 5) * 1_000_000)
    )
    with pytest.raises(ClientUnavailable, match="stale"):
        client.daemon_identity(NONCE)


def test_a_record_from_another_boot_is_refused(tmp_path: Path) -> None:
    svc, client, _ = _client(tmp_path)
    k5 = svc.k5
    client._rpc.hook = lambda out: _resign(out, k5, boot_id="another-boot")
    with pytest.raises(ClientUnavailable, match="stale"):
        client.daemon_identity(NONCE)


# -- the pinned identity the claim uses -----------------------------------------------------------


def _pinned(client: Any, **over: Any) -> PinnedDaemonIdentity:
    kw: dict[str, Any] = {"expected_daemon_id": "daemon-1", "expected_fingerprint": H}
    kw.update(over)
    return PinnedDaemonIdentity(client, **kw)


def test_the_pinned_identity_returns_the_configured_daemon_and_uses_a_fresh_nonce(
    tmp_path: Path,
) -> None:
    _, client, loop = _client(tmp_path)
    pinned = _pinned(client)
    assert asyncio.run(pinned.verify()) == "daemon-1"
    assert asyncio.run(pinned.verify()) == "daemon-1"
    nonces = [d["nonce"] for d in loop.seen if d.get("verb") == "daemon_identity"]
    assert len(nonces) == 2 and nonces[0] != nonces[1] and all(len(n) == 64 for n in nonces)


@pytest.mark.parametrize(
    "over", [{"expected_daemon_id": "someone-else"}, {"expected_fingerprint": "0" * 64}]
)
def test_a_different_daemon_or_deployment_than_configured_is_unavailable(
    tmp_path: Path, over: dict[str, Any]
) -> None:
    _, client, _ = _client(tmp_path)
    with pytest.raises(RuntimeUnavailableError):
        asyncio.run(_pinned(client, **over).verify())


def test_an_unreachable_or_refusing_broker_is_unavailable_not_a_fallback(tmp_path: Path) -> None:
    svc, client, _ = _client(tmp_path)
    svc.daemon.info_doc["ID"] = "another-daemon"
    with pytest.raises(RuntimeUnavailableError):
        asyncio.run(_pinned(client).verify())


# -- the claim (real database, throw-away) --------------------------------------------------------


class _OwnSocket:
    """The backend's own runtime: it must never be asked for a `real` claim."""

    asked = 0

    async def verify_daemon(self) -> str:
        type(self).asked += 1
        return "test-daemon-id"


@pytest.mark.asyncio
async def test_a_real_claim_uses_the_verified_identity_and_never_the_own_socket(
    tmp_path: Path,
) -> None:
    db, _path, worker, exec_id, _tool = await _env(tmp_path, "claim_identity.db")
    _OwnSocket.asked = 0
    worker._runtime = _OwnSocket()  # type: ignore[assignment]
    try:
        claimed = await worker.claim_real(exec_id)
        assert claimed is not None and claimed.daemon_id == "test-daemon-id"
        assert _OwnSocket.asked == 0
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_without_an_identity_source_a_real_claim_refuses_and_stays_queued(
    tmp_path: Path,
) -> None:
    db, path, worker, exec_id, _tool = await _env(tmp_path, "claim_no_identity.db")
    _OwnSocket.asked = 0
    worker._runtime = _OwnSocket()  # type: ignore[assignment]
    worker._real_daemon_identity = None
    try:
        assert await worker.claim_real(exec_id) is None
        assert _OwnSocket.asked == 0  # no fallback to the backend's own socket
        from tests.test_launch_decisions_stage3 import _rows

        assert _rows(path, "SELECT status FROM assessment_executions")[0]["status"] == "queued"
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_an_unverifiable_identity_leaves_the_execution_queued(tmp_path: Path) -> None:
    db, path, worker, exec_id, _tool = await _env(tmp_path, "claim_unverified.db")

    async def down() -> str:
        raise RuntimeUnavailableError("broker unreachable")

    worker._real_daemon_identity = down
    try:
        assert await worker.claim_real(exec_id) is None
        from tests.test_launch_decisions_stage3 import _rows

        assert _rows(path, "SELECT status FROM assessment_executions")[0]["status"] == "queued"
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_row_frozen_to_another_daemon_is_not_claimed(tmp_path: Path) -> None:
    import sqlite3

    db, path, worker, exec_id, _tool = await _env(tmp_path, "claim_frozen.db")
    conn = sqlite3.connect(path)
    conn.execute("UPDATE assessment_executions SET daemon_id='some-other-daemon'")
    conn.commit()
    conn.close()
    try:
        assert await worker.claim_real(exec_id) is None  # the pin on the row still holds
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_the_simulation_claim_still_uses_the_backends_own_runtime(tmp_path: Path) -> None:
    db, path, worker, _exec_id, _tool = await _env(tmp_path, "claim_sim.db")
    import sqlite3

    conn = sqlite3.connect(path)
    conn.execute("UPDATE assessment_executions SET execution_class='simulation'")
    conn.commit()
    conn.close()
    _OwnSocket.asked = 0
    worker._runtime = _OwnSocket()  # type: ignore[assignment]

    async def never() -> str:
        raise AssertionError("a simulation claim must not ask the broker")

    worker._real_daemon_identity = never
    try:
        claimed = await worker.claim_next_queued()
        assert claimed is not None and _OwnSocket.asked == 1
        assert ELIGIBLE_EXECUTION_CLASSES == frozenset({ExecutionClass.SIMULATION})
    finally:
        await db.dispose()


# -- creation: the binding -------------------------------------------------------------------------


def test_a_rootless_binding_is_frozen_to_the_verified_identity_without_the_own_socket() -> None:
    async def identity() -> str:
        return "daemon-1"

    factory = ContainerRuntimeFactory(RuntimeKind.ROOTLESS, rootless_identity=identity)

    class Boom:
        async def verify(self) -> str:
            raise AssertionError("the backend's own socket must not be consulted")

    factory._endpoints[RuntimeKind.ROOTLESS] = Boom()  # type: ignore[assignment]
    binding = asyncio.run(factory.binding())
    assert (binding.kind, binding.daemon_id) == (RuntimeKind.ROOTLESS, "daemon-1")


def test_an_unverifiable_identity_freezes_no_daemon_and_does_not_fall_back() -> None:
    async def down() -> str:
        raise RuntimeUnavailableError("down")

    factory = ContainerRuntimeFactory(RuntimeKind.ROOTLESS, rootless_identity=down)

    class Boom:
        async def verify(self) -> str:
            raise AssertionError("no fallback to the backend's own socket")

    factory._endpoints[RuntimeKind.ROOTLESS] = Boom()  # type: ignore[assignment]
    assert asyncio.run(factory.binding()).daemon_id is None


def test_rootful_and_unconfigured_bindings_are_unchanged() -> None:
    async def identity() -> str:
        raise AssertionError("not for rootful")

    class Own:
        async def verify(self) -> str:
            return "own-daemon"

    for kind, ident in (
        (RuntimeKind.ROOTFUL, identity),
        (RuntimeKind.ROOTLESS, None),
    ):
        factory = ContainerRuntimeFactory(kind, rootless_identity=ident)
        factory._endpoints[kind] = Own()  # type: ignore[assignment]
        assert asyncio.run(factory.binding()).daemon_id == "own-daemon"


# -- wiring and what stays closed -------------------------------------------------------------


def test_the_production_factory_builds_the_pinned_identity(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from app.core.boot_clock import BootClock
    from app.services.real_launch.factory import build_real_launch_service
    from tests.test_real_launch_factory_and_finish import config, write_pin

    cfg = config(tmp_path, k2_pin=write_pin(tmp_path / "K2.pub.json"))
    boot = tmp_path / "boot_id"
    boot.write_text("01234567-89ab-cdef-0123-456789abcdef\n")
    svc = build_real_launch_service(
        cfg,
        session_factory=SimpleNamespace(),  # type: ignore[arg-type]
        clock=BootClock(boot),
        pin_root_uid=os.getuid(),
    )
    assert isinstance(svc.daemon_identity, PinnedDaemonIdentity)
    assert svc.daemon_identity._daemon_id == cfg.daemon_id


def test_nothing_that_was_closed_was_opened() -> None:
    import inspect

    assert all(REAL_REQUIRED_CONTROLS.values()) and len(REAL_REQUIRED_CONTROLS) == 23
    assert ELIGIBLE_EXECUTION_CLASSES == frozenset({ExecutionClass.SIMULATION})
    assert inspect.signature(Reaper.__init__).parameters["accepted_classes"].default == frozenset()
