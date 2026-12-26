"""Fakes for the phase-switch tests: a fake nft driver, a fake clock, a memory audit sink."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord, public_key_bytes
from app.phase_switch.core import AuditEntry, PhaseConfig, PhaseSwitch, Result
from app.phase_switch.models import (
    ATTESTATION_DOMAIN,
    PHASE_ACK_DOMAIN,
    PHASE_REQUEST_DOMAIN,
    issue_attestation,
    issue_request,
)
from app.phase_switch.nft import MatchKey, NftError, NftState, digest, render_ruleset
from tests.reaper_helpers import EXEC, EXEC2, INSTALL

EPOCH = "0123456789abcdef0123456789abcdef"
DAEMON = "daemon-1"
BROKER_UID = 4242
HEAD = "a" * 64
T0 = 1_000_000_000_000
SEC = 1_000_000_000
MATCH = MatchKey("skuid", "1234")
__all__ = ["EXEC", "EXEC2", "INSTALL"]


class FakeClock:
    def __init__(self) -> None:
        self.boot_id = "boot-1"
        self.ns = T0

    def boot_ns(self) -> int:
        return self.ns

    def advance(self, ns: int) -> None:
        self.ns += ns


class FakeNft:
    """Holds the 'real' table state. Tests can tamper with it or make operations fail."""

    def __init__(self) -> None:
        self.mode = "deny_all"
        self.present = True
        self.fail_apply_relaxed = False
        self.fail_apply_deny = False
        self.fail_read = False
        self.ignore_relaxed = False  # apply "succeeds" but the real state does not change
        self.ignore_deny = False
        self.applied: list[str] = []

    def read_state(self) -> NftState:
        if self.fail_read:
            raise NftError("read failed")
        if not self.present:
            return NftState("unknown", digest("missing"))
        return NftState(self.mode, digest(render_ruleset(MATCH, self.mode)))  # type: ignore[arg-type]

    def apply_deny_all(self) -> None:
        self.applied.append("deny_all")
        if self.fail_apply_deny:
            raise NftError("apply failed")
        if not self.ignore_deny:
            self.mode, self.present = "deny_all", True

    def apply_relaxed(self) -> None:
        self.applied.append("relaxed")
        if self.fail_apply_relaxed:
            raise NftError("apply failed")
        if not self.ignore_relaxed:
            self.mode = "relaxed"


@dataclass
class MemorySink:
    entries: list[AuditEntry] = field(default_factory=list)

    def record(self, entry: AuditEntry) -> None:
        self.entries.append(entry)


class Rig:
    def __init__(self, **cfg: Any) -> None:
        self.k2 = Ed25519PrivateKey.generate()
        self.k3 = Ed25519PrivateKey.generate()
        self.k4 = Ed25519PrivateKey.generate()
        self.req_signer = RecordSigner(self.k2, PHASE_REQUEST_DOMAIN)
        self.att_signer = RecordSigner(self.k3, ATTESTATION_DOMAIN)
        self.k4_pub = public_key_bytes(self.k4.public_key())
        self.clock = FakeClock()
        self.nft = FakeNft()
        self.sink = MemorySink()
        self.cfg = PhaseConfig(
            installation_id=INSTALL,
            broker_uid=BROKER_UID,
            match=MATCH,
            accepted_epoch=EPOCH,
            **cfg,
        )
        self.seq = 0
        self.aseq = 0
        self.ps = self.build()
        self.ps.start()

    def build(self) -> PhaseSwitch:
        return PhaseSwitch(
            self.cfg,
            RecordVerifier(public_key_bytes(self.k2.public_key()), PHASE_REQUEST_DOMAIN),
            RecordVerifier(public_key_bytes(self.k3.public_key()), ATTESTATION_DOMAIN),
            RecordSigner(self.k4, PHASE_ACK_DOMAIN),
            self.nft,
            self.clock,
            self.sink,
        )

    def restart(self) -> None:
        self.ps = self.build()
        self.ps.start()

    def past_holdoff(self) -> None:
        self.clock.advance(self.cfg.holdoff_ns + 1)

    def request(self, verb: str = "relax", **over: Any) -> SignedRecord:
        self.seq += 1
        f: dict[str, Any] = {
            "installation_id": INSTALL,
            "daemon_id": DAEMON,
            "execution_id": EXEC,
            "verb": verb,
            "issued_boot_id": self.clock.boot_id,
            "now_boot_ns": self.clock.boot_ns(),
            "request_seq": self.seq,
            "window_end_boot_ns": self.clock.boot_ns() + 3600 * SEC,
        }
        f.update(over)
        return issue_request(self.req_signer, **f)

    def attestation(self, **over: Any) -> SignedRecord:
        self.aseq += 1
        f: dict[str, Any] = {
            "installation_id": INSTALL,
            "ledger_epoch": EPOCH,
            "daemon_id": DAEMON,
            "attestation_seq": self.aseq,
            "issued_boot_id": self.clock.boot_id,
            "now_boot_ns": self.clock.boot_ns(),
            "ledger_head_hash": HEAD,
        }
        f.update(over)
        return issue_attestation(self.att_signer, **f)

    def relax(self, uid: int = BROKER_UID, **over: Any) -> Result:
        return self.ps.relax(self.request(**over), self.attestation(), uid)

    def reasons(self) -> list[str | None]:
        return [e.reason for e in self.sink.entries if e.event == "phase_switch_refused"]
