"""The backend's client of the reaper (ADR-017, ADR-020 §6.8): readiness view and lifecycle verbs.

Transport is the reaper's backend socket (mode 0600, the backend's account only). ``hello`` is a
fresh snapshot stamped with the *reaper's* boot clock; any transport failure, refusal, malformed
reply or ledger-epoch mismatch raises ``ClientUnavailable`` so readiness denies. The pinned
``expected_epoch`` is the same value the operator aligned into the forwarder's and the phase
switch's ``accepted_epoch``; a reaper whose ledger has a different epoch is not trusted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from app.creation_broker.signing import SignedRecord
from app.reaper.models import EPOCH_RE, HEX64, Checkpoint
from app.reaper_service.wire import Rpc, WireError
from app.services.real_launch.clients import ClientUnavailable, ReaperHello

_ENGINE = re.compile(r"^.{1,256}$")


@dataclass(frozen=True, slots=True)
class ReaperReply:
    ok: bool
    reason: str | None
    state: str | None = None
    attestation: SignedRecord | None = None
    older_failed: tuple[str, ...] = ()  # intents that failed before this stop (need an operator)
    stop_state: str | None = None  # the stop's own progress, when the reaper is latched
    awaiting_credentials: tuple[str, ...] = ()  # open intents without a credentials_revoked
    checkpoint: Checkpoint | None = None  # the reaper's ledger position (``hello`` only)
    checkpoint_invalid: bool = False  # a checkpoint was present but not well formed


def _ids(data: object, key: str) -> tuple[str, ...]:
    """A bounded list of execution ids from a reply's ``data``; anything else is empty."""
    value = data.get(key) if isinstance(data, dict) else None
    if (
        isinstance(value, list)
        and len(value) <= 64
        and all(isinstance(i, str) and len(i) <= 64 for i in value)
    ):
        return tuple(value)
    return ()


def _checkpoint(data: object) -> tuple[Checkpoint | None, bool]:
    """``(checkpoint, invalid)``: absent is ``(None, False)``; present but malformed is invalid."""
    if not isinstance(data, dict) or "checkpoint" not in data:
        return None, False
    raw = data["checkpoint"]
    if not isinstance(raw, dict) or set(raw) != {"epoch", "seq", "head_hash"}:
        return None, True
    epoch, seq, head = raw["epoch"], raw["seq"], raw["head_hash"]
    if (
        not isinstance(epoch, str)
        or not EPOCH_RE.match(epoch)
        or isinstance(seq, bool)
        or not isinstance(seq, int)
        or seq < 0
        or not isinstance(head, str)
        or not HEX64.match(head)
    ):
        return None, True
    return Checkpoint(epoch, seq, head), False


class ReaperBackendClient:
    def __init__(self, rpc: Rpc, *, expected_epoch: str) -> None:
        if not EPOCH_RE.match(expected_epoch):
            raise ValueError("expected_epoch must be 32 lowercase hex characters")
        self._rpc, self._epoch = rpc, expected_epoch

    def _raw(self, **doc: Any) -> dict[str, Any]:
        try:
            return self._rpc.call(doc)
        except WireError as exc:
            raise ClientUnavailable(str(exc)) from exc

    def _reply(self, **doc: Any) -> ReaperReply:
        out = self._raw(**doc)
        reason, state = out.get("reason"), out.get("state")
        if (reason is not None and not isinstance(reason, str)) or (
            state is not None and not isinstance(state, str)
        ):
            raise ClientUnavailable("the reaper's reply is malformed")
        att: SignedRecord | None = None
        if out.get("attestation") is not None:
            try:
                att = SignedRecord.model_validate(out["attestation"])
            except ValidationError as exc:
                raise ClientUnavailable("the reaper's attestation is malformed") from exc
        data = out.get("data")
        failed = _ids(data, "older_failed")
        awaiting = _ids(data, "awaiting_credentials")
        progress = data.get("stop_state") if isinstance(data, dict) else None
        checkpoint, invalid = _checkpoint(data)
        return ReaperReply(
            bool(out["ok"]),
            reason,
            state,
            att,
            failed,
            progress if isinstance(progress, str) and len(progress) <= 32 else None,
            awaiting,
            checkpoint,
            invalid,
        )

    # -- readiness ---------------------------------------------------------------------------

    def hello(self) -> ReaperHello:
        out = self._raw(verb="describe")
        data = out.get("data")
        if not out["ok"] or not isinstance(data, dict):
            raise ClientUnavailable(f"the reaper refused: {out.get('reason')}")
        try:
            if data["ledger_epoch"] != self._epoch:
                raise ClientUnavailable("ledger_epoch_mismatch")
            boot, daemon, fp = data["boot_id"], data["daemon_id"], data["deployment_fingerprint"]
            at = data["observed_at_ms"]
            flags = [data["ready"], data["stop_latched"], data["attestation_ok"]]
            classes = data["accepted_classes"]
            if (
                not isinstance(boot, str) or not 0 < len(boot) <= 64
                or not isinstance(daemon, str) or not _ENGINE.match(daemon)
                or not isinstance(fp, str) or not HEX64.match(fp)
                or isinstance(at, bool) or not isinstance(at, int) or at < 0
                or not all(isinstance(f, bool) for f in flags)
                or not isinstance(classes, list) or not all(isinstance(c, str) for c in classes)
            ):  # fmt: skip
                raise ClientUnavailable("the reaper's hello is malformed")
        except KeyError as exc:
            raise ClientUnavailable("the reaper's hello is incomplete") from exc
        return ReaperHello(
            boot_id=boot,
            observed_at_ms=at,
            daemon_id=daemon,
            deployment_fingerprint=fp,
            ready=flags[0],
            stop_latched=flags[1],
            attestation_ok=flags[2],
            accepted_classes=frozenset(classes),
        )

    def observe_entries(self, execution_id: str) -> dict[str, Any]:
        """The reaper's read-only observation of the runtime-directory entries (§7.8.4)."""
        out = self._raw(verb="observe_entries", execution_id=execution_id)
        data = out.get("data")
        if not out["ok"] or not isinstance(data, dict):
            raise ClientUnavailable(f"the reaper refused: {out.get('reason')}")
        return data

    def scan_state(self, execution_id: str) -> str:
        """``running`` | ``exited`` | ``unknown``, as the reaper read it from the daemon."""
        out = self._raw(verb="scan_state", execution_id=execution_id)
        data = out.get("data")
        state = data.get("state") if isinstance(data, dict) else None
        if not out["ok"] or state not in ("running", "exited", "unknown"):
            raise ClientUnavailable(f"the reaper refused: {out.get('reason')}")
        return str(state)

    def harvest_list(self, execution_id: str) -> dict[str, Any]:
        """The reaper's validated manifest of the staged output (U-1)."""
        out = self._raw(verb="harvest_list", execution_id=execution_id)
        data = out.get("data")
        if not out["ok"] or not isinstance(data, dict):
            raise ClientUnavailable(f"the reaper refused: {out.get('reason')}")
        return data

    def harvest_read(
        self, execution_id: str, path: str, offset: int, length: int
    ) -> dict[str, Any]:
        out = self._raw(
            verb="harvest_read", execution_id=execution_id, path=path, offset=offset, length=length
        )
        data = out.get("data")
        if not out["ok"] or not isinstance(data, dict):
            raise ClientUnavailable(f"the reaper refused: {out.get('reason')}")
        return data

    # -- lifecycle verbs (each returns the reaper's verdict; it never raises on a refusal) ----

    def handshake(self, generation: int, last_checkpoint: Checkpoint | None) -> ReaperReply:
        cp = (
            None
            if last_checkpoint is None
            else {
                "epoch": last_checkpoint.epoch,
                "seq": last_checkpoint.seq,
                "head_hash": last_checkpoint.head_hash,
            }
        )
        return self._reply(verb="hello", generation=generation, last_checkpoint=cp)

    def liveness(self, generation: int, counter: int) -> ReaperReply:
        return self._reply(verb="liveness", generation=generation, counter=counter)

    def execution_finished(self, execution_id: str) -> ReaperReply:
        return self._reply(verb="execution_finished", execution_id=execution_id)

    def credentials_revoked(self, execution_id: str) -> ReaperReply:
        return self._reply(verb="credentials_revoked", execution_id=execution_id)

    def stop(self, generation: int, reason: str) -> ReaperReply:
        return self._reply(verb="stop", generation=generation, reason=reason)

    def reset_latch(self, *, backend_stopped: bool) -> ReaperReply:
        return self._reply(verb="reset_latch", backend_stopped=backend_stopped)

    def status(self) -> ReaperReply:
        return self._reply(verb="status")

    def get_attestation(self, execution_id: str) -> ReaperReply:
        return self._reply(verb="get_attestation", execution_id=execution_id)
