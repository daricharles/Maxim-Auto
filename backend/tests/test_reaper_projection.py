"""Reaper attestation projection writer (ADR-017 §7). Temporary databases only."""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord
from app.db.models.cleanup import ExecutionCleanupTaskModel
from app.db.models.reaper_projection import ReaperAttestationProjectionModel
from app.db.session import DatabaseManager
from app.reaper.models import SIGNING_DOMAIN, Attestation, ClassWitness
from app.services.real_launch.projection import project_attestation
from tests.test_migration_0021_execution_classification import (
    _cancel_execution,
    _connect,
    _head_with_execution,
)

INSTALL = "install-1"
EPOCH = "epoch-1"
NOW = datetime(2026, 12, 25, tzinfo=UTC)
CLASSES = ("containers", "networks", "runtime_files", "credentials")


def witnesses(clean: bool = True, witness: str = "reaper") -> tuple[ClassWitness, ...]:
    return tuple(
        ClassWitness(resource_class=c, witness=witness, clean=clean, evidence="ok")  # type: ignore[arg-type]
        for c in CLASSES
    )


class Rig:
    def __init__(self, db: DatabaseManager, path: Path, exec_id: str) -> None:
        self.db = db
        self.path = path
        self.exec_id = exec_id
        self.signer = RecordSigner.generate(SIGNING_DOMAIN)
        self.verifier = RecordVerifier(self.signer.public_key, SIGNING_DOMAIN)

    def sign(self, signer: RecordSigner | None = None, **over: Any) -> SignedRecord:
        s = signer or self.signer
        base: dict[str, Any] = {
            "installation_id": INSTALL,
            "ledger_epoch": EPOCH,
            "execution_id": self.exec_id,
            "state": "pending",
            "reason": "resources_remaining",
            "witnesses": witnesses(),
            "attestation_seq": 1,
            "ledger_head_hash": "a" * 64,
            "key_id": self.verifier.key_id,
            "issued_boot_id": "boot-1",
        }
        base.update(over)
        return s.sign(Attestation(**base))

    async def project(self, signed: SignedRecord) -> Any:
        async with self.db.session_factory() as s:
            result = await project_attestation(
                s,
                signed,
                verifier=self.verifier,
                installation_id=INSTALL,
                ledger_epoch=EPOCH,
                now=NOW,
            )
            await s.commit()
        return result

    async def task_state(self) -> str:
        async with self.db.session_factory() as s:
            task = await s.get(ExecutionCleanupTaskModel, self.exec_id)
            assert task is not None
            return task.state

    async def rows(self) -> int:
        async with self.db.session_factory() as s:
            return len((await s.execute(select(ReaperAttestationProjectionModel))).scalars().all())


async def _rig(tmp_path: Path, *, finished: bool, runtime: str | None) -> AsyncIterator[Rig]:
    path, exec_id = await _head_with_execution(tmp_path)
    conn = _connect(path)
    try:
        if finished:
            _cancel_execution(conn, exec_id)
        if runtime is not None:
            conn.execute(
                "INSERT INTO execution_cleanup_tasks "
                "(execution_id, runtime_kind, state, attempts, created_at, updated_at) "
                "VALUES (?, ?, 'pending', 0, '2026-12-25 00:00:00', '2026-12-25 00:00:00')",
                (exec_id, runtime),
            )
        conn.commit()
    finally:
        conn.close()
    db = DatabaseManager(f"sqlite+aiosqlite:///{path}")
    try:
        yield Rig(db, path, exec_id)
    finally:
        await db.dispose()


@pytest_asyncio.fixture
async def rig(tmp_path: Path) -> AsyncIterator[Rig]:
    async for r in _rig(tmp_path, finished=True, runtime="rootless"):
        yield r


@pytest.mark.asyncio
async def test_pending_then_verified_projects_with_evidence(rig: Rig) -> None:
    first = await rig.project(rig.sign())
    assert (first.applied, first.state) == (True, "pending")
    done = await rig.project(
        rig.sign(state="verified", reason="all_classes_clean", attestation_seq=2)
    )
    assert (done.applied, done.state) == (True, "verified")
    assert await rig.task_state() == "verified"
    assert await rig.rows() == 2


@pytest.mark.asyncio
async def test_registered_projects_as_pending(rig: Rig) -> None:
    assert (await rig.project(rig.sign(state="registered", reason="r"))).applied
    assert await rig.task_state() == "pending"


@pytest.mark.asyncio
async def test_replay_and_lower_seq_change_nothing(rig: Rig) -> None:
    signed = rig.sign(attestation_seq=3)
    assert (await rig.project(signed)).applied
    for again in (signed, rig.sign(attestation_seq=2)):
        res = await rig.project(again)
        assert (res.applied, res.reason) == (False, "seq_not_increasing")
    assert await rig.rows() == 1


@pytest.mark.asyncio
async def test_verified_is_never_lowered(rig: Rig) -> None:
    await rig.project(rig.sign(state="verified", reason="all_classes_clean"))
    res = await rig.project(rig.sign(state="failed", reason="x", attestation_seq=2))
    assert (res.applied, res.reason) == (False, "would_lower_verified")
    assert await rig.task_state() == "verified"


@pytest.mark.asyncio
async def test_wrong_key_install_or_epoch_is_rejected(rig: Rig) -> None:
    other = RecordSigner.generate(SIGNING_DOMAIN)
    assert (await rig.project(rig.sign(other))).reason == "signature_invalid"
    assert (await rig.project(rig.sign(installation_id="other"))).reason == "installation_mismatch"
    assert (await rig.project(rig.sign(ledger_epoch="other"))).reason == "epoch_mismatch"
    assert (await rig.project(rig.sign(key_id="b" * 64))).reason == "key_id_mismatch"
    assert await rig.rows() == 0
    assert await rig.task_state() == "pending"


@pytest.mark.asyncio
async def test_domain_separation_rejects_other_domain(rig: Rig) -> None:
    foreign = RecordSigner(rig.signer.private_key, b"cybersentinel.creation-broker.v1\x00")
    assert (await rig.project(rig.sign(foreign))).reason == "signature_invalid"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ws", "reason"),
    [
        (witnesses()[:3], "verified_missing_classes"),
        (witnesses(clean=False), "verified_unwitnessed"),
        (witnesses(witness="none"), "verified_unwitnessed"),
    ],
)
async def test_verified_requires_every_class_witnessed_clean(
    rig: Rig, ws: tuple[ClassWitness, ...], reason: str
) -> None:
    res = await rig.project(rig.sign(state="verified", reason="all_classes_clean", witnesses=ws))
    assert (res.applied, res.reason) == (False, reason)
    assert await rig.task_state() == "pending"
    assert await rig.rows() == 0


@pytest.mark.asyncio
async def test_unfinished_execution_cannot_be_verified(tmp_path: Path) -> None:
    async for r in _rig(tmp_path, finished=False, runtime="rootless"):
        res = await r.project(r.sign(state="verified", reason="all_classes_clean"))
        assert (res.applied, res.reason) == (False, "execution_not_finished")
        assert (await r.project(r.sign(attestation_seq=2))).applied  # non-verified is fine


@pytest.mark.asyncio
async def test_requires_a_rootless_cleanup_task(tmp_path: Path) -> None:
    async for r in _rig(tmp_path, finished=True, runtime=None):
        assert (await r.project(r.sign())).reason == "no_cleanup_task"
    async for r in _rig(tmp_path / "b", finished=True, runtime="rootful"):
        assert (await r.project(r.sign())).reason == "runtime_not_rootless"


@pytest.mark.asyncio
async def test_unknown_execution_is_rejected(rig: Rig) -> None:
    ghost = rig.sign(execution_id="99999999-9999-4999-8999-999999999999")
    assert (await rig.project(ghost)).reason == "no_cleanup_task"


@pytest.mark.asyncio
async def test_projection_rows_are_immutable(rig: Rig) -> None:
    await rig.project(rig.sign())
    conn: sqlite3.Connection = _connect(rig.path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE reaper_attestation_projections SET reason='x'")
        with pytest.raises(sqlite3.IntegrityError, match="cannot be deleted"):
            conn.execute("DELETE FROM reaper_attestation_projections")
    finally:
        conn.close()
