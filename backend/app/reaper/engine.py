"""The reaper's decisions: intents, liveness, stop latch and cleanup passes.

Authority comes from the ledger the reaper itself wrote, never from a caller's
list. Each method names the peer role that may call it; a peer outside that set
is refused before anything else is read. Destructive work happens only through
``DaemonPort`` and ``RuntimeDirPort`` and is always followed by a re-list.
"""

from __future__ import annotations

import base64
import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

from pydantic import ValidationError

from app.creation_broker.canonical import sha256_hex
from app.creation_broker.signing import RecordSigner, SignedRecord, key_id
from app.reaper.ledger import Ledger, LedgerError, LedgerUnavailable
from app.reaper.models import (
    HEX64,
    LABEL_EXECUTION,
    LAPSE_MS,
    LEASE_TTL_NS,
    RETRY_BUDGET,
    Attestation,
    Checkpoint,
    ClassWitness,
    IntentAck,
    IntentRequest,
    LedgerState,
    Resource,
    RuntimeDirGrant,
    StagingGrant,
    StopState,
)
from app.reaper.ownership import dir_problem, ownership_problem
from app.reaper.ports import (
    DaemonPort,
    PortUnavailable,
    RuntimeDirPort,
    StagingPort,
    StagingRefused,
)


class Role(StrEnum):
    BACKEND = "backend"
    BROKER = "broker"
    OTHER = "other"


_PERMITTED: dict[str, frozenset[Role]] = {
    "register_intent": frozenset({Role.BROKER}),
    "hello": frozenset({Role.BACKEND}),
    "liveness": frozenset({Role.BACKEND}),
    "execution_finished": frozenset({Role.BACKEND}),
    "credentials_revoked": frozenset({Role.BACKEND}),
    "stop": frozenset({Role.BACKEND}),
    "reset_latch": frozenset({Role.BACKEND}),
    "status": frozenset({Role.BACKEND}),
    "broker_status": frozenset({Role.BROKER}),
    "record_creation_intent": frozenset({Role.BROKER}),
    "report_created": frozenset({Role.BROKER}),
    "observe_entries": frozenset({Role.BACKEND, Role.BROKER}),
    "harvest_list": frozenset({Role.BACKEND}),
    "scan_state": frozenset({Role.BACKEND}),
    "harvest_read": frozenset({Role.BACKEND}),
    "attest_no_assessment": frozenset({Role.BROKER}),
    "get_attestation": frozenset({Role.BACKEND}),
}


@dataclass(frozen=True)
class Reply:
    ok: bool
    reason: str | None = None
    ack: SignedRecord | None = None
    attestation: SignedRecord | None = None
    state: str | None = None
    data: dict[str, Any] | None = None


@dataclass(frozen=True)
class CleanupOutcome:
    state: str
    reason: str
    skipped: bool
    attestation: SignedRecord | None = None


class PhaseIssuer(Protocol):
    """Signs a no-assessment attestation for the phase switch (the signing lives in the service)."""

    def __call__(
        self,
        *,
        installation_id: str,
        ledger_epoch: str,
        daemon_id: str,
        attestation_seq: int,
        issued_boot_id: str,
        now_boot_ns: int,
        ledger_head_hash: str,
    ) -> SignedRecord: ...


MAX_AWAITING = 64  # bound on the ids one reply names

log = logging.getLogger("cybersentinel.reaper")


class _EngineMismatch(Exception):
    pass


_KIND_ORDER = {"container": 0, "network": 1}


class Reaper:
    def __init__(
        self,
        *,
        ledger: Ledger,
        signer: RecordSigner,
        installation_id: str,
        boot_id: str,
        daemon: DaemonPort,
        dirs: RuntimeDirPort,
        phase_issuer: PhaseIssuer | None = None,
        staging: StagingPort | None = None,
        accepted_classes: frozenset[str] = frozenset(),
    ) -> None:
        self._staging = staging
        self._accepted_classes = accepted_classes
        self.ledger = ledger
        self._phase_issuer = phase_issuer
        self._signer = signer
        self.installation_id = installation_id
        self.boot_id = boot_id
        self._daemon = daemon
        self._dirs = dirs
        self._key_id = key_id(signer.public_key)
        self._accepting = True
        self._counter = -1
        self._last_seen_ms: int | None = None

    # -- authorization -------------------------------------------------------

    @staticmethod
    def _denied(method: str, peer: Role) -> Reply | None:
        if peer not in _PERMITTED[method]:
            return Reply(False, "method_not_permitted")
        return None

    # -- intents -------------------------------------------------------------

    def register_intent(self, peer: Role, request_json: str, *, now_boot_ns: int) -> Reply:
        if (denied := self._denied("register_intent", peer)) is not None:
            return denied
        try:
            req = IntentRequest.model_validate_json(request_json)
        except ValidationError:
            return Reply(False, "request_schema_invalid")
        if not self.ledger.ready():
            return Reply(False, "ledger_unavailable")
        if self.ledger.latch_set():
            return Reply(False, "latched")
        if not self._accepting:
            return Reply(False, "not_accepting_intents")
        if "real" not in self._accepted_classes:
            # Every intent is for a real (container) run; fail closed (default: none accepted).
            return Reply(False, "class_not_accepted")
        if req.installation_id != self.installation_id:
            return Reply(False, "installation_mismatch")
        if req.boot_id != self.boot_id:
            return Reply(False, "boot_mismatch")
        if req.deadline_boot_ns <= now_boot_ns or req.deadline_boot_ns <= req.started_boot_ns:
            return Reply(False, "deadline_invalid")

        intent_hash = req.digest()
        existing = self.ledger.get_intent(req.execution_id)
        if existing is not None:
            if existing["intent_hash"] == intent_hash:
                return Reply(True, ack=SignedRecord.model_validate_json(existing["ack_json"]))
            self.ledger.record_event(req.execution_id, "conflicting_intent", intent_hash)
            return Reply(False, "conflicting_intent")

        try:
            if self._daemon.engine_id() != req.daemon_id:
                return Reply(False, "daemon_mismatch")
            st_dev, st_ino = self._dirs.create(req.execution_id)
        except PortUnavailable:
            return Reply(False, "port_unavailable")

        staged: StagingGrant | None = None
        if req.output_staging:
            if self._staging is None:
                self._rollback_dir(req.execution_id, (st_dev, st_ino))
                return Reply(False, "output_custody_unavailable")
            try:
                sd, si = self._staging.create(req.execution_id)
            except PortUnavailable:
                self._rollback_dir(req.execution_id, (st_dev, st_ino))
                return Reply(False, "port_unavailable")
            try:
                seen = self._staging.observe(req.execution_id)
            except PortUnavailable:
                self._staging.remove(req.execution_id, (sd, si))
                self._rollback_dir(req.execution_id, (st_dev, st_ino))
                return Reply(False, "port_unavailable")
            staged = StagingGrant(
                st_dev=sd, st_ino=si, dir_acl=seen.dir_acl, parent_acl=seen.parent_acl
            )

        try:
            with self.ledger.tx() as cur:
                seq = int(
                    cur.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM ledger_events").fetchone()[0]
                )
                ack = IntentAck(
                    ack_id=sha256_hex([intent_hash, self.ledger.epoch, seq]),
                    intent_hash=intent_hash,
                    execution_id=req.execution_id,
                    installation_id=req.installation_id,
                    daemon_id=req.daemon_id,
                    reaper_boot_id=self.boot_id,
                    ledger_epoch=self.ledger.epoch,
                    ledger_seq=seq,
                    issued_boot_ns=now_boot_ns,
                    runtime_dir=RuntimeDirGrant(st_dev=st_dev, st_ino=st_ino),
                    output_staging=staged,
                )
                signed = self._signer.sign(ack)
                written = self.ledger.insert_intent(
                    cur,
                    {
                        "execution_id": req.execution_id,
                        "intent_hash": intent_hash,
                        "installation_id": req.installation_id,
                        "runtime_kind": req.runtime_kind,
                        "daemon_id": req.daemon_id,
                        "engagement_id": req.engagement_id,
                        "boot_id": req.boot_id,
                        "deadline_boot_ns": req.deadline_boot_ns,
                        "ack_json": signed.model_dump_json(),
                    },
                )
                if written != seq:
                    raise LedgerError("sequence_mismatch")
                cur.execute(
                    "INSERT OR IGNORE INTO meta VALUES (?, ?)",
                    (f"names:{req.execution_id}", json.dumps(sorted(req.expected_names))),
                )
        except (LedgerError, LedgerUnavailable):
            self._rollback_staging(req.execution_id, staged)
            self._rollback_dir(req.execution_id, (st_dev, st_ino))
            return Reply(False, "ledger_unavailable")
        return Reply(True, ack=signed)

    def _rollback_dir(self, execution_id: str, identity: tuple[int, int]) -> None:
        """Remove the directory made for an intent that was refused; nothing else knows it."""
        try:
            if self.ledger.get_intent(execution_id) is not None:
                return
            self._dirs.remove_dir(execution_id, identity)
        except (PortUnavailable, LedgerUnavailable):
            log.warning("runtime directory rollback failed for an uncommitted intent")

    def _rollback_staging(self, execution_id: str, grant: StagingGrant | None) -> None:
        """No intent was committed, so nothing else will ever clean this directory: remove it."""
        if grant is None or self._staging is None:
            return
        if self.ledger.get_intent(execution_id) is not None:
            return
        try:
            self._staging.remove(execution_id, (grant.st_dev, grant.st_ino))
        except PortUnavailable:
            log.warning("staging rollback failed for an uncommitted intent")

    # -- creation reports ------------------------------------------------------

    def record_creation_intent(
        self, peer: Role, execution_id: str, slot_id: str, kind: str, name: str
    ) -> Reply:
        """The broker names an object before it creates it (ADR-017 §4). Evidence only."""
        if (denied := self._denied("record_creation_intent", peer)) is not None:
            return denied
        row = self.ledger.get_intent(execution_id)
        if row is None:
            return Reply(False, "unknown_execution")
        if row["state"] != "registered":
            return Reply(False, "not_accepting_creations")
        if kind not in ("container", "network") or not 0 < len(slot_id) <= 64:
            return Reply(False, "request_schema_invalid")
        if name not in self.ledger.expected_names(execution_id):
            return Reply(False, "name_not_declared")
        self.ledger.record_event(execution_id, "creation_intent", f"{slot_id}:{kind}:{name}")
        return Reply(True)

    def report_created(self, peer: Role, execution_id: str, objects: Mapping[str, str]) -> Reply:
        """The broker lists what it created. Evidence only: cleanup finds objects by label."""
        if (denied := self._denied("report_created", peer)) is not None:
            return denied
        if self.ledger.get_intent(execution_id) is None:
            return Reply(False, "unknown_execution")
        if len(objects) > 32 or any(
            not 0 < len(k) <= 64 or not HEX64.match(v) for k, v in objects.items()
        ):
            return Reply(False, "request_schema_invalid")
        self.ledger.record_event(
            execution_id, "created_reported", json.dumps(dict(sorted(objects.items())))
        )
        return Reply(True)

    def observe_entries(self, peer: Role, execution_id: str) -> Reply:
        """Independent evidence about the runtime-directory entries (ADR-020 §7.8.4).

        Read-only. It reports what the reaper observed with ``lstat`` in the directory it created
        and still holds the identity of; it does not compare anything and grants nothing. Only
        while the execution is open (``registered``).
        """
        if (denied := self._denied("observe_entries", peer)) is not None:
            return denied
        row = self.ledger.get_intent(execution_id)
        if row is None:
            return Reply(False, "unknown_execution")
        if row["state"] != "registered":
            return Reply(False, "not_open")
        try:
            obs = self._dirs.observe_entries(execution_id)
        except PortUnavailable:
            return Reply(False, "port_unavailable")
        return Reply(
            True,
            data={
                "identity_matches": obs.identity_matches,
                "dir_acl": obs.dir_acl,
                "parent_acl": obs.parent_acl,
                "entries": [
                    {
                        "name": e.name, "kind": e.kind, "owner": e.owner, "mode": e.mode,
                        "nlink": e.nlink, "size": e.size, "has_acl": e.has_acl, "acl": e.acl,
                    }
                    for e in obs.entries
                ],
            },
        )  # fmt: skip

    # -- output harvest (U-1) ----------------------------------------------------

    def _harvest_gate(self, method: str, peer: Role, execution_id: str) -> Reply | None:
        if (denied := self._denied(method, peer)) is not None:
            return denied
        if self._staging is None:
            return Reply(False, "output_custody_unavailable")
        row = self.ledger.get_intent(execution_id)
        if row is None:
            return Reply(False, "unknown_execution")
        if row["state"] != "registered":
            return Reply(False, "not_open")  # after finish/stop the directory is on its way out
        obs = self._staging.observe(execution_id)
        if not obs.exists:
            return Reply(False, "no_staging")
        if not obs.identity_matches:
            return Reply(False, "staging_identity_changed")
        return None

    def scan_state(self, peer: Role, execution_id: str) -> Reply:
        """Whether the execution's containers are still running, read from the daemon (read-only).

        ``exited`` is returned only when the daemon lists at least one container and every one of
        them reports not running; anything else (running, no container, no state, daemon outage)
        is never a confirmation. The backend has no daemon access, so this is its only evidence
        that a scan has stopped before it harvests.
        """
        if (denied := self._denied("scan_state", peer)) is not None:
            return denied
        row = self.ledger.get_intent(execution_id)
        if row is None:
            return Reply(False, "unknown_execution")
        if row["state"] != "registered":
            return Reply(False, "not_open")
        try:
            containers = [
                r for r in self._daemon.list_by_execution(execution_id) if r.kind == "container"
            ]
        except PortUnavailable:
            return Reply(False, "port_unavailable")
        if not containers or any(c.running is None for c in containers):
            state = "unknown"
        elif any(c.running for c in containers):
            state = "running"
        else:
            state = "exited"
        return Reply(True, data={"state": state, "containers": len(containers)})

    def harvest_list(self, peer: Role, execution_id: str) -> Reply:
        """What the tool left in its staging directory, validated; nothing is copied or trusted.

        Only regular files qualify. Links, special files, ACLs and odd names are reported as
        rejections (a recorded parser error, never a silent drop); a cap breach refuses the lot.
        """
        if (refused := self._harvest_gate("harvest_list", peer, execution_id)) is not None:
            return refused
        assert self._staging is not None  # noqa: S101 (the gate checked it)
        try:
            manifest = self._staging.manifest(execution_id)
        except StagingRefused as exc:
            return Reply(False, exc.reason)
        except PortUnavailable:
            return Reply(False, "port_unavailable")
        return Reply(
            True,
            data={
                "files": [
                    {"path": f.path, "size": f.size, "sha256": f.sha256} for f in manifest.files
                ],
                "rejected": [{"path": r.path, "reason": r.reason} for r in manifest.rejected],
            },
        )

    def harvest_read(
        self, peer: Role, execution_id: str, path: str, offset: int, length: int
    ) -> Reply:
        if (refused := self._harvest_gate("harvest_read", peer, execution_id)) is not None:
            return refused
        assert self._staging is not None  # noqa: S101
        try:
            chunk = self._staging.read(execution_id, path, offset, length)
        except StagingRefused as exc:
            return Reply(False, exc.reason)
        except PortUnavailable:
            return Reply(False, "port_unavailable")
        return Reply(
            True, data={"data": base64.b64encode(chunk).decode("ascii"), "length": len(chunk)}
        )

    def sweep_staging_orphans(self) -> list[str]:
        """Record, never delete, staging directories that no intent accounts for."""
        if self._staging is None:
            return []
        known = {r["execution_id"] for r in self.ledger.all_intents()}
        seen = {d for _, k, d in self.ledger.events() if k == "orphan_staging"}
        out: list[str] = []
        for name in self._staging.names():
            if name not in known and name not in seen:
                self.ledger.record_event(None, "orphan_staging", name)
                out.append(name)
        return out

    # -- triggers ------------------------------------------------------------

    def _trigger(self, execution_id: str, reason: str) -> bool:
        row = self.ledger.get_intent(execution_id)
        if row is None:
            return False
        if row["state"] == "registered":
            self.ledger.transition(execution_id, "pending", reason)
        return True

    def execution_finished(self, peer: Role, execution_id: str) -> Reply:
        if (denied := self._denied("execution_finished", peer)) is not None:
            return denied
        if not self._trigger(execution_id, "execution_finished"):
            return Reply(False, "unknown_execution")
        return Reply(True)

    def credentials_revoked(self, peer: Role, execution_id: str) -> Reply:
        if (denied := self._denied("credentials_revoked", peer)) is not None:
            return denied
        if self.ledger.get_intent(execution_id) is None:
            return Reply(False, "unknown_execution")
        self.ledger.record_credential_evidence(execution_id, "credentials_revoked")
        return Reply(True)

    def sweep_deadlines(self, now_boot_ns: int) -> list[str]:
        """Deadline reached, or recorded in an earlier boot (so elapsed): cleanup trigger."""
        triggered: list[str] = []
        for row in self.ledger.intents_in("registered"):
            elapsed = row["boot_id"] != self.boot_id or row["deadline_boot_ns"] <= now_boot_ns
            if elapsed:
                self._trigger(row["execution_id"], "deadline")
                triggered.append(row["execution_id"])
        return triggered

    def startup_reconcile(self, now_boot_ns: int) -> list[str]:
        """Run before accepting intents: every unsettled row is queued for a pass."""
        self.sweep_deadlines(now_boot_ns)
        return [r["execution_id"] for r in self.ledger.intents_in("pending")]

    # -- liveness ------------------------------------------------------------

    def hello(self, peer: Role, generation: int, last_checkpoint: Checkpoint | None) -> Reply:
        if (denied := self._denied("hello", peer)) is not None:
            return denied
        mine = self.ledger.checkpoint()
        if last_checkpoint is not None and (
            last_checkpoint.epoch != mine.epoch
            or last_checkpoint.seq > mine.seq
            # The same position with a different head is a different history (ADR-020 §22.18).
            or (last_checkpoint.seq == mine.seq and last_checkpoint.head_hash != mine.head_hash)
        ):
            return Reply(False, "rollback_suspected")
        current = self.ledger.generation
        if generation < current:
            return Reply(False, "stale_generation")
        if generation > current:
            self.ledger.set_generation(generation)
            # A restarted backend holds no broker tokens (ADR-019): evidence for every open row.
            for row in self.ledger.all_intents():
                if (
                    row["state"] != "verified"
                    and self.ledger.credential_evidence(row["execution_id"]) is None
                ):
                    self.ledger.record_credential_evidence(row["execution_id"], "backend_restarted")
            self._accepting = True
            self._counter = -1
            self._last_seen_ms = None
        elif not self._accepting:
            return Reply(False, "needs_higher_generation")
        # The ledger position the backend persists to detect a later rollback (backend role only).
        # Read again: the generation bump above may have appended to the ledger.
        now = self.ledger.checkpoint()
        return Reply(
            True,
            state=self.status_name(),
            data={"checkpoint": {"epoch": now.epoch, "seq": now.seq, "head_hash": now.head_hash}},
        )

    def liveness(self, peer: Role, generation: int, counter: int, now_ms: int) -> Reply:
        if (denied := self._denied("liveness", peer)) is not None:
            return denied
        if generation != self.ledger.generation:
            return Reply(False, "stale_generation")
        if counter <= self._counter:
            return Reply(False, "counter_not_increasing")
        self._counter = counter
        self._last_seen_ms = now_ms
        return Reply(True)

    def check_liveness(self, now_ms: int) -> list[str]:
        """Heartbeat lost: stop everything in the ledger and refuse new intents.

        Not a user stop: the latch stays clear (ADR-017 §8).
        """
        if self._last_seen_ms is None or now_ms - self._last_seen_ms < LAPSE_MS:
            return []
        if not self._accepting:
            return []
        self._accepting = False
        self.ledger.record_event(None, "heartbeat_lost", str(now_ms - self._last_seen_ms))
        out: list[str] = []
        for row in self.ledger.intents_in("registered"):
            self._trigger(row["execution_id"], "heartbeat_lost")
            out.append(row["execution_id"])
        return out

    # -- stop latch ----------------------------------------------------------

    def stop(self, peer: Role, generation: int, reason: str) -> Reply:
        if (denied := self._denied("stop", peer)) is not None:
            return denied
        if generation < self.ledger.generation:
            return Reply(False, "stale_generation")
        self.ledger.set_latch(reason)  # before any kill (ADR-017 §9)
        for row in self.ledger.intents_in("registered"):
            self._trigger(row["execution_id"], "emergency_stop")
        return Reply(True, state=self.stop_state(), data=self._stop_data())

    def awaiting_credentials(self) -> list[str]:
        """Open intents whose backend has not yet said its credentials are revoked (bounded)."""
        return sorted(
            r["execution_id"]
            for r in self.ledger.all_intents()
            if r["state"] not in ("verified", "failed")
            and self.ledger.credential_evidence(r["execution_id"]) is None
        )[:MAX_AWAITING]

    def _stop_data(self) -> dict[str, Any] | None:
        data: dict[str, Any] = {}
        if older := self.older_failed():
            data["older_failed"] = older
        if awaiting := self.awaiting_credentials():
            data["awaiting_credentials"] = awaiting
        return data or None

    def older_failed(self) -> list[str]:
        """Intents that failed *before* the current latch was set: not this stop's work."""
        seq = self.ledger.latch_seq()
        if seq is None:
            return []
        return sorted(
            r["execution_id"]
            for r in self.ledger.all_intents()
            if r["state"] == "failed" and r["state_seq"] < seq
        )

    def stop_state(self) -> StopState:
        """The stop's own progress. An intent that failed before the latch does not make this stop
        ``stop_failed``, but it is unresolved, so the answer is never ``stopped`` (and the latch
        cannot be reset) until an operator has dealt with it (``operator_retry``)."""
        older = set(self.older_failed())
        states = {r["state"] for r in self.ledger.all_intents() if r["execution_id"] not in older}
        if "failed" in states:
            return "stop_failed"
        if "ownership_unknown" in states:
            return "stop_unconfirmed"
        if states - {"verified"}:
            return "stopping"
        return "stop_unconfirmed" if older else "stopped"

    def reset_latch(self, peer: Role, *, backend_stopped: bool) -> Reply:
        """Needs both sides stopped. There is no override."""
        if (denied := self._denied("reset_latch", peer)) is not None:
            return denied
        if self.stop_state() != "stopped" or not backend_stopped:
            return Reply(False, "stop_not_complete")
        self.ledger.clear_latch()
        return Reply(True)

    def status_name(self) -> str:
        if self.ledger.latch_set():
            return "latched"
        if not self._accepting or not self.ledger.ready():
            return "degraded"
        return "ready"

    def status(self, peer: Role) -> Reply:
        if (denied := self._denied("status", peer)) is not None:
            return denied
        if not self.ledger.latch_set():
            return Reply(True, state=self.status_name())
        # Latched: the backend also needs this stop's own progress (and any older failures).
        data: dict[str, Any] = {"stop_state": self.stop_state(), **(self._stop_data() or {})}
        return Reply(True, state=self.status_name(), data=data)

    def broker_status(self, peer: Role) -> Reply:
        """What the creation broker may learn: ``ready``, ``degraded`` or ``latched``."""
        if (denied := self._denied("broker_status", peer)) is not None:
            return denied
        return Reply(True, state=self.status_name())

    def attest_no_assessment(self, peer: Role, *, now_boot_ns: int) -> Reply:
        """K3 attestation for the phase switch's ``relax``: nothing assessment-class is open.

        Refused while any intent is not ``verified`` (``failed`` and ``ownership_unknown`` count as
        open), while the ledger or the daemon is unreachable, or without a phase-domain signer.
        """
        if (denied := self._denied("attest_no_assessment", peer)) is not None:
            return denied
        if self._phase_issuer is None:
            return Reply(False, "attestation_unavailable")
        if not self.ledger.ready():
            return Reply(False, "ledger_unavailable")
        if self.ledger.active_execution_ids():
            return Reply(False, "assessment_resources_registered")
        try:
            daemon_id = self._daemon.engine_id()
        except PortUnavailable:
            return Reply(False, "port_unavailable")
        try:
            return Reply(
                True,
                attestation=self._phase_issuer(
                    installation_id=self.installation_id,
                    ledger_epoch=self.ledger.epoch,
                    daemon_id=daemon_id,
                    attestation_seq=self.ledger.next_phase_attestation_seq(),
                    issued_boot_id=self.boot_id,
                    now_boot_ns=now_boot_ns,
                    ledger_head_hash=self.ledger.checkpoint().head_hash,
                ),
            )
        except (LedgerError, LedgerUnavailable):
            return Reply(False, "ledger_unavailable")

    # -- cleanup -------------------------------------------------------------

    def run_cleanup_pass(
        self, execution_id: str, *, now_ns: int, owner: str = "reaper"
    ) -> CleanupOutcome:
        row = self.ledger.get_intent(execution_id)
        if row is None:
            return CleanupOutcome("unknown", "unknown_execution", True)
        state = row["state"]
        if state == "verified":
            return CleanupOutcome(state, row["reason"], True)
        if state in ("registered", "failed"):
            return CleanupOutcome(state, "not_triggered", True)
        if state == "ownership_unknown":
            try:
                self.ledger.transition(execution_id, "pending", "evidence_recorded")
            except LedgerError as exc:
                return CleanupOutcome(state, exc.reason, True)
        if not self.ledger.take_lease(execution_id, owner, now_ns, LEASE_TTL_NS):
            return CleanupOutcome("pending", "lease_held", True)
        try:
            fresh = self.ledger.get_intent(execution_id)
            if fresh is None:
                return CleanupOutcome("unknown", "unknown_execution", True)
            return self._pass(fresh)
        finally:
            self.ledger.release_lease(execution_id)

    def _check_engine(self, row: dict[str, Any]) -> None:
        if self._daemon.engine_id() != row["daemon_id"]:
            raise _EngineMismatch

    def _pass(self, row: dict[str, Any]) -> CleanupOutcome:
        eid = row["execution_id"]
        try:
            self._check_engine(row)
            found = self._daemon.list_by_execution(eid)
            owned = [r for r in found if ownership_problem(r, row) is None]
            unknown = [r for r in found if ownership_problem(r, row) is not None]
            obs = self._dirs.observe(eid)
            dproblem = dir_problem(obs)

            removed: list[Resource] = []
            for res in sorted(owned, key=lambda r: _KIND_ORDER[r.kind]):
                self._check_engine(row)
                current = self._daemon.inspect(res.id)  # labels re-read before the kill
                if current is None:
                    continue
                if ownership_problem(current, row) is not None:
                    unknown.append(current)
                    continue
                self._daemon.remove(current)
                removed.append(current)

            if dproblem is None and obs.exists:
                for name, _kind in obs.entries:
                    self._dirs.remove_entry(eid, name)
                self._dirs.remove_dir(eid)

            sproblem: str | None = None
            if self._staging is not None:
                sobs = self._staging.observe(eid)
                if sobs.exists and not sobs.identity_matches:
                    sproblem = "staging_identity_changed"
                elif sobs.exists:
                    self._staging.remove(eid)

            self._check_engine(row)
            after = self._daemon.list_by_execution(eid)
            still_owned = [r for r in after if ownership_problem(r, row) is None]
            still_unknown = [r for r in after if ownership_problem(r, row) is not None]
            gone = all(self._daemon.inspect(r.id) is None for r in removed)
            obs2 = self._dirs.observe(eid)
            staging_clean = self._staging is None or not self._staging.observe(eid).exists
        except _EngineMismatch:
            return self._settle(row, "pending", "daemon_mismatch", [])
        except PortUnavailable:
            return self._settle(row, "pending", "forwarder_unavailable", [])

        creds = self.ledger.credential_evidence(eid)
        owned_containers = [r for r in still_owned if r.kind == "container"]
        owned_networks = [r for r in still_owned if r.kind == "network"]
        witnesses = [
            ClassWitness(
                resource_class="containers",
                witness="daemon_reported",
                clean=not owned_containers and gone,
                evidence="relist_and_inspect_404",
            ),
            ClassWitness(
                resource_class="networks",
                witness="daemon_reported",
                clean=not owned_networks and gone,
                evidence="relist_and_inspect_404",
            ),
            ClassWitness(
                resource_class="runtime_files",
                witness="reaper",
                clean=not obs2.exists and not obs2.sockets_bound and staging_clean,
                evidence="fstatat_and_proc_net_unix"
                + ("" if self._staging is None else "+staging"),
            ),
            ClassWitness(
                resource_class="credentials",
                witness="backend" if creds else "none",
                clean=creds is not None,
                evidence=creds or "none",
            ),
        ]
        if unknown or still_unknown:
            return self._settle(row, "ownership_unknown", "unowned_resource", witnesses)
        if dproblem is not None:
            return self._settle(row, "ownership_unknown", dproblem, witnesses)
        if sproblem is not None:
            return self._settle(row, "ownership_unknown", sproblem, witnesses)
        if still_owned or not gone:
            return self._settle(row, "pending", "resources_remaining", witnesses)
        if obs2.exists or obs2.sockets_bound:
            return self._settle(row, "pending", "runtime_dir_remaining", witnesses)
        if not staging_clean:
            return self._settle(row, "pending", "staging_remaining", witnesses)
        if creds is None:
            return self._settle(row, "pending", "credentials_unwitnessed", witnesses)
        return self._settle(row, "verified", "all_classes_clean", witnesses)

    def _settle(
        self, row: dict[str, Any], state: str, reason: str, witnesses: list[ClassWitness]
    ) -> CleanupOutcome:
        eid = row["execution_id"]
        bump = state == "pending"
        if bump and row["attempts"] + 1 >= RETRY_BUDGET:
            state, reason = "failed", f"{reason}:retry_budget_exhausted"
        # The witnesses go into the same atomic, hash-chained state event, so a state can never
        # exist without the observations that justified it, and ``get_attestation`` can serve them.
        self.ledger.transition(
            eid, state, reason, bump_attempts=bump, detail=_witness_detail(witnesses)
        )
        return CleanupOutcome(state, reason, False, self._attest(eid, state, reason, witnesses))

    def _stored_witnesses(self, execution_id: str) -> list[ClassWitness]:
        """The witnesses recorded with the current state; empty when absent or unreadable.

        Empty is the fail-closed answer: the backend refuses a ``verified`` claim without one
        clean, witnessed entry per resource class.
        """
        detail = self.ledger.state_event_detail(execution_id)
        if detail is None or "|" not in detail:
            return []
        rest = detail.split("|", 1)[1]
        if not rest.startswith(_WITNESS_PREFIX):
            return []
        try:
            raw = json.loads(rest[len(_WITNESS_PREFIX) :])
            if not isinstance(raw, list):
                return []
            return [ClassWitness.model_validate(item) for item in raw]
        except (ValueError, TypeError):
            return []

    # -- attestations & sweeps -----------------------------------------------

    def _attest(
        self, execution_id: str, state: str, reason: str, witnesses: list[ClassWitness]
    ) -> SignedRecord:
        att = Attestation(
            installation_id=self.installation_id,
            ledger_epoch=self.ledger.epoch,
            execution_id=execution_id,
            state=_as_state(state),
            reason=reason[:128],
            witnesses=tuple(witnesses),
            attestation_seq=self.ledger.next_attestation_seq(execution_id),
            ledger_head_hash=self.ledger.checkpoint().head_hash,
            key_id=self._key_id,
            issued_boot_id=self.boot_id,
        )
        return self._signer.sign(att)

    def get_attestation(self, peer: Role, execution_id: str) -> Reply:
        if (denied := self._denied("get_attestation", peer)) is not None:
            return denied
        row = self.ledger.get_intent(execution_id)
        if row is None:
            return Reply(False, "unknown_execution")
        return Reply(
            True,
            attestation=self._attest(
                execution_id, row["state"], row["reason"], self._stored_witnesses(execution_id)
            ),
        )

    def sweep_orphans(self) -> list[str]:
        """Record, never delete, labelled resources the ledger cannot account for.

        No intent: an orphan (§8). An intent that is already ``verified``: a late
        resource, recorded as a new linked anomaly rather than reopening it (§6).
        """
        recorded: list[str] = []
        states = {r["execution_id"]: r["state"] for r in self.ledger.all_intents()}
        seen = {d for _, k, d in self.ledger.events() if k in ("orphan_resource", "late_resource")}
        for res in self._daemon.list_all_labeled():
            owner = res.labels.get(LABEL_EXECUTION, "")
            if res.id in seen:
                continue
            if owner in states:
                if states[owner] != "verified":
                    continue
                self.ledger.record_event(owner, "late_resource", res.id)
            else:
                self.ledger.record_event(None, "orphan_resource", res.id)
            recorded.append(res.id)
        return recorded

    def operator_retry(self, execution_id: str, operator: str) -> Reply:
        """Explicit, audited retry of a ``failed`` row. Not reachable from any peer: the only
        caller is the root-only host command ``app.reaper_service.operator_retry``."""
        return retry_failed(self.ledger, execution_id, operator)


def retry_failed(ledger: Ledger, execution_id: str, operator: str) -> Reply:
    row = ledger.get_intent(execution_id)
    if row is None:
        return Reply(False, "unknown_execution")
    if row["state"] != "failed":
        return Reply(False, "not_failed")
    ledger.record_event(execution_id, "operator_retry", operator[:64])
    ledger.transition(execution_id, "pending", "operator_retry")
    return Reply(True)


_WITNESS_PREFIX = "witnesses="


def _witness_detail(witnesses: list[ClassWitness]) -> str:
    """Canonical JSON of the witnesses, recorded in the state event's ``detail``."""
    return _WITNESS_PREFIX + json.dumps(
        [w.model_dump() for w in witnesses], sort_keys=True, separators=(",", ":")
    )


def _as_state(value: str) -> LedgerState:
    allowed: tuple[LedgerState, ...] = (
        "registered",
        "pending",
        "failed",
        "ownership_unknown",
        "verified",
    )
    for item in allowed:
        if item == value:
            return item
    raise LedgerError("unknown_state")
