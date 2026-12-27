"""The broker's side of the phase switch (backlog B; ADR-020 §18.1).

The broker may ask the root-owned phase switch for two verbs, always K2-signed:

* ``relax`` (build phase only) with the reaper's K3 "no assessment resource registered" attestation;
* ``deny_all``.

Before the broker creates or starts any assessment-class resource it calls
``require_deny_all``. That always performs a fresh ``deny_all`` exchange and accepts only a K4
acknowledgement that (a) verifies under the pinned K4 key in the phase-ack domain, (b) carries this
request's nonce, (c) says ``deny_all``, (d) matches the table digest of the deny-all ruleset the
broker expects, and (e) was applied *after* the last ``relax`` the broker saw and inside the time
the exchange took. Anything else raises ``PhaseError`` and nothing is created.

Request sequence numbers come from the boot clock, so they increase across broker restarts within a
boot without any stored counter (the switch itself resets on reboot).
"""

from __future__ import annotations

import json
import socket
import struct
import time
from dataclasses import dataclass
from typing import Protocol

from pydantic import ValidationError

from app.creation_broker.signing import RecordSigner, RecordVerifier, SignatureError, SignedRecord
from app.phase_switch.core import encode_frame
from app.phase_switch.models import (
    MAX_FRAME,
    PhaseAck,
    issue_request,
)


class PhaseError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class PhaseTransport(Protocol):
    def exchange(self, frame: bytes) -> bytes: ...


class BootClockLike(Protocol):
    boot_id: str

    def boot_ns(self) -> int: ...


class UdsPhaseTransport:
    """One request, one reply, over the phase switch's socket. Bounded in time and size."""

    def __init__(self, path: str, *, timeout_s: float = 5.0) -> None:
        self._path, self._timeout = path, timeout_s

    def exchange(self, frame: bytes) -> bytes:
        deadline = time.monotonic() + self._timeout
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(self._timeout)
                s.connect(self._path)
                s.sendall(frame)
                head = self._recv(s, 4, deadline)
                (n,) = struct.unpack(">I", head)
                if n > MAX_FRAME:
                    raise PhaseError("phase_reply_too_large")
                return head + self._recv(s, n, deadline)
        except (OSError, TimeoutError) as exc:
            raise PhaseError("phase_switch_unreachable") from exc

    @staticmethod
    def _recv(s: socket.socket, n: int, deadline: float) -> bytes:
        buf = b""
        while len(buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            s.settimeout(left)
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise PhaseError("phase_reply_short")
            buf += chunk
        return buf


@dataclass
class PhaseGate:
    installation_id: str
    request_signer: RecordSigner  # K2, phase-request domain
    ack_verifier: RecordVerifier  # K4, phase-ack domain
    transport: PhaseTransport
    clock: BootClockLike
    expected_deny_digest: str  # digest of the deny-all ruleset for the configured match
    last_relax_applied_ns: int = 0

    def _seq(self) -> int:
        return max(1, self.clock.boot_ns() // 1000)

    def _reply(self, raw: bytes) -> tuple[str, str | None, SignedRecord | None]:
        try:
            (n,) = struct.unpack(">I", raw[:4])
            if len(raw) != 4 + n:
                raise ValueError
            doc = json.loads(raw[4:])
            ack = SignedRecord.model_validate(doc["ack"]) if doc.get("ack") else None
            return str(doc["status"]), doc.get("reason"), ack
        except (ValueError, KeyError, TypeError, struct.error, ValidationError) as exc:
            raise PhaseError("phase_reply_invalid") from exc

    def _verify_ack(self, signed: SignedRecord | None, nonce: str, phase: str) -> PhaseAck:
        if signed is None:
            raise PhaseError("phase_ack_missing")
        try:
            ack = self.ack_verifier.verify(signed, PhaseAck, "phase_ack")
        except SignatureError as exc:
            raise PhaseError("phase_ack_invalid") from exc
        if ack.request_nonce != nonce or ack.phase_applied != phase:
            raise PhaseError("phase_ack_mismatch")
        return ack

    def deny_all(self, *, execution_id: str, daemon_id: str, window_end_boot_ns: int) -> PhaseAck:
        sent = self.clock.boot_ns()
        req = issue_request(
            self.request_signer,
            installation_id=self.installation_id,
            daemon_id=daemon_id,
            execution_id=execution_id,
            verb="deny_all",
            issued_boot_id=self.clock.boot_id,
            now_boot_ns=sent,
            request_seq=self._seq(),
            window_end_boot_ns=window_end_boot_ns,
        )
        nonce = json.loads(req.record_json)["nonce"]
        status, reason, signed = self._reply(
            self.transport.exchange(encode_frame("deny_all", req, None))
        )
        if status != "applied":
            raise PhaseError(reason or "phase_not_applied")
        ack = self._verify_ack(signed, nonce, "deny_all")
        if ack.table_digest != self.expected_deny_digest:
            raise PhaseError("phase_digest_mismatch")
        if not sent <= ack.applied_boot_ns <= self.clock.boot_ns():
            raise PhaseError("phase_ack_stale")
        if ack.applied_boot_ns <= self.last_relax_applied_ns:
            raise PhaseError("phase_ack_older_than_relax")
        return ack

    def require_deny_all(
        self, *, execution_id: str, daemon_id: str, window_end_boot_ns: int
    ) -> PhaseAck:
        """The only gate before an assessment-class resource is created or started."""
        return self.deny_all(
            execution_id=execution_id, daemon_id=daemon_id, window_end_boot_ns=window_end_boot_ns
        )

    def relax(
        self,
        *,
        execution_id: str,
        daemon_id: str,
        window_end_boot_ns: int,
        attestation: SignedRecord,
    ) -> PhaseAck:
        """Build phase only. The caller must follow it with ``require_deny_all``."""
        sent = self.clock.boot_ns()
        req = issue_request(
            self.request_signer,
            installation_id=self.installation_id,
            daemon_id=daemon_id,
            execution_id=execution_id,
            verb="relax",
            issued_boot_id=self.clock.boot_id,
            now_boot_ns=sent,
            request_seq=self._seq(),
            window_end_boot_ns=window_end_boot_ns,
        )
        nonce = json.loads(req.record_json)["nonce"]
        # Remember the attempt before sending: a lost reply must still count as a possible relax.
        self.last_relax_applied_ns = max(self.last_relax_applied_ns, sent)
        status, reason, signed = self._reply(
            self.transport.exchange(encode_frame("relax", req, attestation))
        )
        if status != "applied":
            raise PhaseError(reason or "phase_not_applied")
        ack = self._verify_ack(signed, nonce, "build")
        if not sent <= ack.applied_boot_ns <= self.clock.boot_ns():
            raise PhaseError("phase_ack_stale")
        self.last_relax_applied_ns = max(self.last_relax_applied_ns, ack.applied_boot_ns)
        return ack
