"""The two-verb state machine (spec B.4, B.6, B.8). Pure; the driver and clock are injected.

``relax`` needs **both** a K2-signed request and a K3-signed no-assessment attestation, plus the
component's own re-read of the real ``nft`` state. ``deny_all`` is always applied. Every failure,
restart, timer expiry or unknown state leaves **deny-all**; the real state beats memory.
"""

from __future__ import annotations

import json
import logging
import struct
from dataclasses import dataclass, field
from typing import Literal, Protocol

from pydantic import ValidationError

from app.creation_broker.signing import RecordSigner, RecordVerifier, SignatureError, SignedRecord
from app.phase_switch.models import (
    MAX_FRAME,
    MAX_MESSAGE_TTL_NS,
    NoAssessmentAttestation,
    PhaseAck,
    PhaseRequest,
)
from app.phase_switch.nft import MatchKey, NftDriver, NftError

log = logging.getLogger("cybersentinel.phase_switch")
HOLDOFF_NS = 30_000_000_000
DEFAULT_MAX_RELAXED_NS = 900_000_000_000  # provisional (owner decision 2026-12-26)
REPLAY_CAPACITY = 1024
REPLAY_MARGIN_NS = 5_000_000_000

REASONS = frozenset(
    {
        "peer_uid_denied",
        "bad_message",
        "request_signature_invalid",
        "attestation_signature_invalid",
        "attestation_missing",
        "wrong_verb",
        "holdoff_after_restart",
        "request_expired",
        "attestation_expired",
        "binding_mismatch",
        "epoch_mismatch",
        "request_replayed",
        "sequence_regressed",
        "replay_cache_full",
        "execution_mismatch",
        "already_relaxed",
        "window_closed",
        "nft_state_unknown",
        "nft_error",
        "deny_all_unverified",
        "internal_error",
        "timer_expired",
        "external_change",
    }
)


class Clock(Protocol):
    boot_id: str

    def boot_ns(self) -> int: ...


@dataclass(frozen=True)
class AuditEntry:
    event: Literal["phase_switch_requested", "phase_switch_applied", "phase_switch_refused"]
    now_boot_ns: int
    caller_uid: int
    verb: str
    request_nonce: str
    reason: str | None
    table_digest: str


class AuditSink(Protocol):
    def record(self, entry: AuditEntry) -> None: ...


@dataclass(frozen=True)
class PhaseConfig:
    installation_id: str
    broker_uid: int
    match: MatchKey
    accepted_epoch: str | None  # operator-pinned ledger epoch; None refuses every relax
    daemon_id: str | None = None  # optional root-configured pin of the daemon engine id
    max_relaxed_ns: int = DEFAULT_MAX_RELAXED_NS  # the service's own configuration, never a message
    holdoff_ns: int = HOLDOFF_NS

    def __post_init__(self) -> None:
        if self.max_relaxed_ns <= 0:
            raise ValueError("the relaxed duration must be positive")


@dataclass(frozen=True)
class Result:
    status: Literal["applied", "refused"]
    reason: str | None = None
    ack: SignedRecord | None = None


class _Refuse(Exception):
    def __init__(self, reason: str) -> None:
        if reason not in REASONS:
            raise ValueError(reason)
        super().__init__(reason)
        self.reason = reason


@dataclass
class _Relaxed:
    execution_id: str
    until_ns: int


@dataclass
class PhaseSwitch:
    cfg: PhaseConfig
    k2: RecordVerifier  # phase-request domain only
    k3: RecordVerifier  # no-assessment domain only
    k4: RecordSigner  # phase-ack domain
    nft: NftDriver
    clock: Clock
    sink: AuditSink | None = None
    _started_ns: int = 0
    _relaxed: _Relaxed | None = None
    _unsafe: bool = False
    _nonces: dict[str, int] = field(default_factory=dict)
    _last_req_seq: int = 0
    _last_att_seq: int = 0

    # -- lifecycle -------------------------------------------------------------------------------

    def start(self) -> None:
        """Boot: assert deny-all, or refuse to start. Never leaves a relaxed state."""
        self._started_ns = self.clock.boot_ns()
        try:
            self.nft.apply_deny_all()
            if self.nft.read_state().mode != "deny_all":
                raise NftError("deny-all not confirmed")
        except NftError as exc:
            raise RuntimeError("cannot establish deny-all; refusing to start") from exc
        self._relaxed = None
        self._unsafe = False

    def tick(self) -> None:
        """Called periodically: expire the relaxed state and correct any drift."""
        now = self.clock.boot_ns()
        if self._relaxed is not None and now >= self._relaxed.until_ns:
            self._force_deny(now, "timer_expired")
            return
        self._reconcile(now)

    # -- state -----------------------------------------------------------------------------------

    def _audit(
        self, event: str, now: int, uid: int, verb: str, nonce: str, reason: str | None
    ) -> None:
        if self.sink is None:
            return
        try:
            state_digest = self.nft.read_state().table_digest
        except NftError:
            state_digest = "0" * 64
        self.sink.record(
            AuditEntry(event, now, uid, verb, nonce, reason, state_digest)  # type: ignore[arg-type]
        )

    def _force_deny(self, now: int, why: str) -> bool:
        """Restore deny-all and confirm it. Returns whether deny-all is confirmed."""
        self._relaxed = None
        try:
            self.nft.apply_deny_all()
            ok = self.nft.read_state().mode == "deny_all"
        except NftError:
            ok = False
        self._unsafe = not ok
        reason = None if why == "deny_all" else why
        if not ok:
            reason = "deny_all_unverified"
        event = "phase_switch_applied" if ok else "phase_switch_refused"
        self._audit(event, now, 0, "deny_all", "", reason)
        return ok

    def _reconcile(self, now: int) -> str | None:
        """The real ``nft`` state wins over memory. Returns a drift reason if it had to correct one.

        An ordinary expiry is not drift. An unreadable, missing, unknown or externally relaxed
        table is: it is restored to deny-all, and the caller refuses to relax in the same call.
        """
        try:
            st = self.nft.read_state()
        except NftError:
            self._force_deny(now, "nft_error")
            return "nft_error"
        if st.mode == "deny_all":
            self._relaxed = None
            self._unsafe = False
            return None
        if st.mode == "relaxed" and self._relaxed is not None:
            if now < self._relaxed.until_ns:
                return None
            self._force_deny(now, "timer_expired")
            return None
        reason = "external_change" if st.mode == "relaxed" else "nft_state_unknown"
        self._force_deny(now, reason)
        return reason

    # -- verbs -----------------------------------------------------------------------------------

    def relax(
        self, request: SignedRecord, attestation: SignedRecord | None, peer_uid: int
    ) -> Result:
        now = self.clock.boot_ns()
        nonce = ""
        try:
            drift = self._reconcile(now)
            if peer_uid != self.cfg.broker_uid:
                raise _Refuse("peer_uid_denied")
            req = self._verify_request(request)
            nonce = req.nonce
            self._audit("phase_switch_requested", now, peer_uid, "relax", nonce, None)
            if req.verb != "relax":
                raise _Refuse("wrong_verb")
            if attestation is None:
                raise _Refuse("attestation_missing")
            att = self._verify_attestation(attestation)
            if self._unsafe:
                raise _Refuse("deny_all_unverified")
            if now - self._started_ns < self.cfg.holdoff_ns:
                raise _Refuse("holdoff_after_restart")
            self._fresh(req.issued_boot_id, req.expires_boot_ns, now, "request_expired")
            self._fresh(att.issued_boot_id, att.expires_boot_ns, now, "attestation_expired")
            self._bind(req, att)
            if self._relaxed is not None:
                raise _Refuse(
                    "already_relaxed"
                    if self._relaxed.execution_id == req.execution_id
                    else "execution_mismatch"
                )
            if drift is not None:  # the table was not in a known state: restored, not trusted yet
                raise _Refuse(drift)
            if self.nft.read_state().mode != "deny_all":
                raise _Refuse("nft_state_unknown")
            self._replay(req, att, now)
            remaining = req.window_end_boot_ns - now
            if remaining <= 0:
                raise _Refuse("window_closed")
            duration = min(self.cfg.max_relaxed_ns, remaining)
            self._apply_relaxed(now, duration, req)
            ack = self._ack(req.nonce, "build", now)
            self._audit("phase_switch_applied", now, peer_uid, "relax", nonce, None)
            return Result("applied", None, ack)
        except _Refuse as r:
            self._audit("phase_switch_refused", now, peer_uid, "relax", nonce, r.reason)
            return Result("refused", r.reason)
        except NftError:
            self._force_deny(now, "nft_error")
            self._audit("phase_switch_refused", now, peer_uid, "relax", nonce, "nft_error")
            return Result("refused", "nft_error")
        except Exception:
            log.exception("phase switch relax failed; restoring deny-all")
            self._force_deny(now, "internal_error")
            self._audit("phase_switch_refused", now, peer_uid, "relax", nonce, "internal_error")
            return Result("refused", "internal_error")

    def deny_all(self, request: SignedRecord | None, peer_uid: int) -> Result:
        """Always applied for the broker (and idempotent). Only a valid request earns an ack."""
        now = self.clock.boot_ns()
        if peer_uid != self.cfg.broker_uid:
            self._audit("phase_switch_refused", now, peer_uid, "deny_all", "", "peer_uid_denied")
            return Result("refused", "peer_uid_denied")
        nonce = ""
        ack_nonce: str | None = None
        reason: str | None = None
        try:
            try:
                req = self._verify_request(request) if request is not None else None
            except _Refuse as r:
                req, reason = None, r.reason
            if req is not None:
                nonce = req.nonce
                try:
                    if req.verb != "deny_all":
                        raise _Refuse("wrong_verb")
                    self._fresh(req.issued_boot_id, req.expires_boot_ns, now, "request_expired")
                    self._bind_request(req)
                    if req.nonce in self._nonces:
                        raise _Refuse("request_replayed")
                    if len(self._nonces) < REPLAY_CAPACITY:  # a full cache never blocks deny-all
                        self._nonces[req.nonce] = req.expires_boot_ns + REPLAY_MARGIN_NS
                    ack_nonce = req.nonce
                except _Refuse as r:
                    reason = r.reason
            self._audit("phase_switch_requested", now, peer_uid, "deny_all", nonce, None)
            ok = self._force_deny(now, "deny_all")
            if not ok:
                return Result("refused", "deny_all_unverified")
            ack = self._ack(ack_nonce, "deny_all", now) if ack_nonce is not None else None
            return Result("applied", reason, ack)
        except Exception:
            log.exception("phase switch deny_all failed")
            self._force_deny(now, "internal_error")
            return Result("refused", "internal_error")

    # -- checks ----------------------------------------------------------------------------------

    def _verify_request(self, signed: SignedRecord) -> PhaseRequest:
        try:
            return self.k2.verify(signed, PhaseRequest, "phase_request")
        except (SignatureError, ValidationError):
            raise _Refuse("request_signature_invalid") from None

    def _verify_attestation(self, signed: SignedRecord) -> NoAssessmentAttestation:
        try:
            return self.k3.verify(signed, NoAssessmentAttestation, "no_assessment_attestation")
        except (SignatureError, ValidationError):
            raise _Refuse("attestation_signature_invalid") from None

    def _fresh(self, boot_id: str, expires: int, now: int, reason: str) -> None:
        if boot_id != self.clock.boot_id or expires <= now or expires - now > MAX_MESSAGE_TTL_NS:
            raise _Refuse(reason)

    def _bind_request(self, req: PhaseRequest) -> None:
        if req.installation_id != self.cfg.installation_id:
            raise _Refuse("binding_mismatch")
        if self.cfg.daemon_id is not None and req.daemon_id != self.cfg.daemon_id:
            raise _Refuse("binding_mismatch")

    def _bind(self, req: PhaseRequest, att: NoAssessmentAttestation) -> None:
        self._bind_request(req)
        if att.installation_id != self.cfg.installation_id or att.daemon_id != req.daemon_id:
            raise _Refuse("binding_mismatch")
        if self.cfg.accepted_epoch is None or att.ledger_epoch != self.cfg.accepted_epoch:
            raise _Refuse("epoch_mismatch")

    def _replay(self, req: PhaseRequest, att: NoAssessmentAttestation, now: int) -> None:
        """The nonce and both sequences are consumed here, after every earlier check passed."""
        self._nonces = {n: e for n, e in self._nonces.items() if e > now}
        if req.nonce in self._nonces:
            raise _Refuse("request_replayed")
        if req.request_seq <= self._last_req_seq or att.attestation_seq <= self._last_att_seq:
            raise _Refuse("sequence_regressed")
        if len(self._nonces) >= REPLAY_CAPACITY:
            raise _Refuse("replay_cache_full")
        self._nonces[req.nonce] = req.expires_boot_ns + REPLAY_MARGIN_NS
        self._last_req_seq = req.request_seq
        self._last_att_seq = att.attestation_seq

    def _apply_relaxed(self, now: int, duration: int, req: PhaseRequest) -> None:
        self.nft.apply_relaxed()
        if self.nft.read_state().mode != "relaxed":
            raise NftError("relaxed state not confirmed")
        self._relaxed = _Relaxed(req.execution_id, now + duration)

    def _ack(self, nonce: str, phase: Literal["build", "deny_all"], now: int) -> SignedRecord:
        st = self.nft.read_state()
        return self.k4.sign(
            PhaseAck(
                request_nonce=nonce,
                phase_applied=phase,
                applied_boot_ns=now,
                table_digest=st.table_digest,
            )
        )

    # -- framing ---------------------------------------------------------------------------------

    def handle_frame(self, raw: bytes, peer_uid: int) -> bytes:
        """4-byte big-endian length, then a closed JSON object. Never raises for bad input."""
        try:
            verb, request, attestation = _decode_frame(raw)
        except ValueError:
            now = self.clock.boot_ns()
            self._audit("phase_switch_refused", now, peer_uid, "?", "", "bad_message")
            return _encode_reply(Result("refused", "bad_message"))
        if verb == "relax":
            if request is None:
                return _encode_reply(Result("refused", "bad_message"))
            return _encode_reply(self.relax(request, attestation, peer_uid))
        return _encode_reply(self.deny_all(request, peer_uid))


def _decode_frame(raw: bytes) -> tuple[str, SignedRecord | None, SignedRecord | None]:
    if len(raw) < 4:
        raise ValueError("short frame")
    (n,) = struct.unpack(">I", raw[:4])
    if n > MAX_FRAME or len(raw) != 4 + n:
        raise ValueError("bad length")
    try:
        doc = json.loads(raw[4:])
    except ValueError as exc:
        raise ValueError("not JSON") from exc
    if not isinstance(doc, dict) or set(doc) - {"verb", "request", "attestation"}:
        raise ValueError("unexpected fields")
    verb = doc.get("verb")
    if verb not in ("relax", "deny_all"):
        raise ValueError("unknown verb")
    try:
        req = SignedRecord.model_validate(doc["request"]) if doc.get("request") else None
        att = SignedRecord.model_validate(doc["attestation"]) if doc.get("attestation") else None
    except ValidationError as exc:
        raise ValueError("bad record") from exc
    return verb, req, att


def encode_frame(
    verb: str, request: SignedRecord | None, attestation: SignedRecord | None
) -> bytes:
    body = json.dumps(
        {
            "verb": verb,
            "request": request.model_dump() if request else None,
            "attestation": attestation.model_dump() if attestation else None,
        },
        separators=(",", ":"),
    ).encode("ascii")
    return struct.pack(">I", len(body)) + body


def _encode_reply(res: Result) -> bytes:
    body = json.dumps(
        {
            "status": res.status,
            "reason": res.reason,
            "ack": res.ack.model_dump() if res.ack else None,
        },
        separators=(",", ":"),
    ).encode("ascii")
    return struct.pack(">I", len(body)) + body
