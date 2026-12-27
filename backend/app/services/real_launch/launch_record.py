"""The backend's launch record builder (ADR-020 §6.5, §7.2.6, §8.2).

A launch record authorizes ``start_execution`` and nothing else. It is built only after
the fence has committed, from values the fence already verified, and binds:
the fence decision, the final specification, the receipt, and the provision record.
The builder re-checks that these all describe one execution and one request, so a
caller cannot attach a receipt or specification from a different launch. It never
starts anything and never widens: its lifetime is capped by the narrowed deadline, the
receipt's expiry and the broker's launch validity.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.creation_broker.canonical import sha256_hex
from app.creation_broker.receipt import ReceiptError, verify_receipt
from app.creation_broker.records import LaunchRecord, ProvisionReceipt, ProvisionRecord
from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.services.real_launch.builder import (
    NS_PER_MS,
    RealRequestBundle,
    RealRequestDenied,
    requests_agree,
)

LAUNCH_VALIDITY_MS = 30_000  # equals the broker's default launch validity


class FinalSpecLike(Protocol):
    """The fields a launch record needs from either the simulation or the real final spec."""

    @property
    def request_hash(self) -> str: ...
    @property
    def envelope_hash(self) -> str: ...
    @property
    def execution_id(self) -> str: ...
    @property
    def execution_class(self) -> ExecutionClass: ...
    @property
    def adapter_id(self) -> str: ...
    @property
    def adapter_version(self) -> str: ...
    @property
    def network_mode(self) -> RecordedNetworkMode: ...
    @property
    def runtime_kind(self) -> str: ...
    @property
    def daemon_id(self) -> str: ...
    @property
    def boot_id(self) -> str: ...
    @property
    def effective_deadline_boot_ns(self) -> int: ...
    @property
    def final_spec_hash(self) -> str: ...


class FenceNotRecorded(Exception):
    """The fence decision could not be persisted; no launch record may be signed."""


@dataclass(frozen=True, slots=True)
class FenceDecisionRef:
    """What the backend recorded for the permitted fence (the append-only decision row)."""

    decision_id: str
    execution_id: str
    provision_request_hash: str
    provision_receipt_hash: str
    final_spec_hash: str

    def decision_hash(self) -> str:
        """Backend-defined digest of the facts the launch record must bind.

        The broker cannot recompute it (it has no backend database); it compares it for
        equality in its replay store and keeps it as evidence.
        """
        return sha256_hex(
            {
                "decision_id": self.decision_id,
                "execution_id": self.execution_id,
                "outcome": "launch_permitted",
                "provision_request_hash": self.provision_request_hash,
                "provision_receipt_hash": self.provision_receipt_hash,
                "final_spec_hash": self.final_spec_hash,
            }
        )


@dataclass(frozen=True, slots=True)
class BuiltLaunchRecord:
    record: LaunchRecord
    signed: SignedRecord
    record_hash: str


def _spec_problem(spec: FinalSpecLike, bundle: RealRequestBundle) -> str | None:
    b, k = bundle.backend_request, bundle.broker_request
    if spec.execution_class is not ExecutionClass.REAL:
        return "spec_class_not_real"
    checks = (
        (spec.execution_id, b.execution_id),
        (spec.request_hash, b.request_hash),
        (spec.envelope_hash, b.envelope_hash),
        (spec.adapter_id, b.adapter_id),
        (spec.adapter_version, b.adapter_version),
        (spec.network_mode, b.network_mode),
        (spec.runtime_kind, b.runtime_kind),
        (spec.daemon_id, b.daemon_id),
        (spec.boot_id, b.boot_id),
    )
    if any(left != right for left, right in checks):
        return "spec_request_mismatch"
    if spec.effective_deadline_boot_ns // NS_PER_MS > k.lifetime_deadline:
        return "spec_exceeds_request"  # the fence may only narrow the deadline
    return None


def build_launch_record(
    signer: RecordSigner,
    bundle: RealRequestBundle,
    *,
    spec: FinalSpecLike,
    fence: FenceDecisionRef,
    provision_record: ProvisionRecord,
    signed_receipt: SignedRecord,
    receipt_verifier: RecordVerifier,
    now_ms: int,
    nonce: str,
) -> BuiltLaunchRecord:
    """Build and sign a launch record, or raise ``RealRequestDenied`` with a stable reason."""
    if problems := requests_agree(bundle):
        raise RealRequestDenied(problems[0])
    k = bundle.broker_request
    if problem := _spec_problem(spec, bundle):
        raise RealRequestDenied(problem)

    if (
        provision_record.execution_id != k.execution_id
        or provision_record.request_hash != k.request_hash()
        or provision_record.boot_id != k.boot_id
    ):
        raise RealRequestDenied("provision_record_mismatch")
    if nonce == provision_record.nonce:
        raise RealRequestDenied("nonce_reused")

    try:
        receipt: ProvisionReceipt = verify_receipt(
            signed_receipt,
            k,
            verifier=receipt_verifier,
            boot_id=k.boot_id,
            now_ms=now_ms,
            daemon_id=k.daemon_id,
        )
    except ReceiptError as exc:
        raise RealRequestDenied(f"receipt_{exc.reason}") from exc

    if (
        fence.execution_id != k.execution_id
        or fence.provision_request_hash != k.request_hash()
        or fence.provision_receipt_hash != receipt.receipt_hash()
        or fence.final_spec_hash != spec.final_spec_hash
    ):
        raise RealRequestDenied("fence_mismatch")

    deadline = min(k.lifetime_deadline, spec.effective_deadline_boot_ns // NS_PER_MS)
    expires = min(now_ms + LAUNCH_VALIDITY_MS, deadline, receipt.expires_at)
    if expires <= now_ms:
        raise RealRequestDenied("no_time")

    record = LaunchRecord(
        execution_id=k.execution_id,
        execution_class="real",
        deployment_fingerprint=k.deployment_fingerprint,
        controls_hash=k.controls_hash,
        lifetime_deadline=deadline,
        boot_id=k.boot_id,
        issued_at=now_ms,
        expires_at=expires,
        nonce=nonce,
        fence_decision_id=fence.decision_id,
        fence_decision_hash=fence.decision_hash(),
        final_spec_hash=spec.final_spec_hash,
        provision_receipt_hash=receipt.receipt_hash(),
        provision_record_hash=provision_record.digest(),
    )
    return BuiltLaunchRecord(record, signer.sign(record), record.digest())
