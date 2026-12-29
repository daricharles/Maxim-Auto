"""Read-only fence assessment for ``real`` (ADR-020 §8.2, §7.2.6).

The domain fence evaluator stays the authority on live facts, narrowing and the ``real``
guard: its reasons are reported **unfiltered**, so ``real_not_supported`` and
``controls_unmet`` remain in force. This module adds only what is specific to a real
launch (receipt verification, entry evidence, spec derivation) and reports every layer
together. A spec is attached only when *every* layer allows, so a denied report can never
be used to build a launch record.

The domain evaluator derives only the timeout and the deadline for ``real`` (ADR-020 §34): it
validates the recorded slots by kind and uses the same remaining-time formula as
``derive_real_final_spec``, which alone builds the real spec from the receipt, the entry evidence
and the host class. A failure inside the domain evaluation still denies (last-resort default).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime

from app.creation_broker.host_class import HostClass, lab_gate
from app.creation_broker.receipt import ReceiptError, verify_receipt
from app.creation_broker.signing import RecordVerifier, SignedRecord
from app.domain.hostname_attestation import (
    AttestationExpectation,
    AttestationFact,
    attestation_reasons,
)
from app.domain.launch_decision import (
    FenceFacts,
    HostnameScopeBasis,
    evaluate_fence,
    narrow_authority,
)
from app.services.real_launch.builder import NS_PER_MS, RealRequestBundle
from app.services.real_launch.final_spec import (
    EntryEvidence,
    HostBinding,
    RealFinalLaunchSpec,
    RealSpecDenied,
    derive_real_final_spec,
)
from app.services.real_launch.readiness import Verdict

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RealFenceFacts:
    base: FenceFacts
    bundle: RealRequestBundle | None = None
    signed_receipt: SignedRecord | None = None
    receipt_verifier: RecordVerifier | None = None
    entry_evidence: tuple[EntryEvidence, ...] | None = None
    now_ms: int | None = None
    host: HostClass | None = None
    engagement_lab_flag: bool | None = None  # owner-set; None (unset/unreadable) denies
    # Model B (ADR-020 §7.7): re-read at the fence; the prelaunch hash lives in the expectation.
    attestation: AttestationFact | None = None
    attestation_expect: AttestationExpectation | None = None
    now_wall: datetime | None = None


@dataclass(frozen=True, slots=True)
class RealFenceReport:
    allowed: bool
    readiness: tuple[str, ...]
    domain: tuple[str, ...]
    real: tuple[str, ...]
    spec: RealFinalLaunchSpec | None = field(default=None, repr=False)

    @property
    def reasons(self) -> tuple[str, ...]:
        return (
            *(f"readiness:{r}" for r in self.readiness),
            *(f"domain:{r}" for r in self.domain),
            *(f"real:{r}" for r in self.real),
        )


def combine_fence(
    *, ready: bool, domain_allowed: bool, real_reasons: tuple[str, ...], spec_present: bool
) -> bool:
    return bool(ready and domain_allowed and not real_reasons and spec_present)


def assess_real_fence(facts: RealFenceFacts, *, readiness: Verdict) -> RealFenceReport:
    try:
        evaluation = evaluate_fence(facts.base).evaluation
        domain_reasons, domain_allowed = evaluation.reason_codes, evaluation.allowed
    except (KeyError, IndexError, TypeError):
        log.exception("real_fence_domain_evaluation_error")
        domain_reasons, domain_allowed = ("domain_evaluation_error",), False

    real_reasons: list[str] = []
    spec: RealFinalLaunchSpec | None = None
    host_binding: HostBinding | None = None
    if facts.host is None:
        real_reasons.append("host_class_unavailable")
        if facts.engagement_lab_flag is None:
            real_reasons.append("lab_flag_unset")
    else:
        gate = lab_gate(facts.host, engagement_lab_flag=facts.engagement_lab_flag)
        real_reasons.extend(gate.reasons)
        if gate.allowed:
            host_binding = HostBinding(facts.host.boundary, facts.host.digest, True)
    if (
        facts.bundle is not None
        and facts.bundle.backend_request.hostname_scope_basis
        is HostnameScopeBasis.ATTESTED_DEDICATED_IP
    ):
        if facts.attestation_expect is None or facts.now_wall is None:
            real_reasons.append("attestation_facts_missing")
        elif facts.attestation_expect.bound_hash is None:
            real_reasons.append("attestation_not_bound_at_prelaunch")
        else:
            real_reasons.extend(
                attestation_reasons(facts.attestation, facts.attestation_expect, now=facts.now_wall)
            )
    prior = facts.base.prelaunch
    required = (
        facts.bundle,
        facts.signed_receipt,
        facts.receipt_verifier,
        facts.entry_evidence,
        facts.now_ms,
        prior,
        facts.base.now_boot_ns,
        facts.base.authority_live_boot_ns,
        facts.base.current_boot_id,
    )
    if any(v is None for v in required):
        real_reasons.append("facts_missing")
    else:
        assert facts.bundle and facts.signed_receipt and facts.receipt_verifier  # noqa: S101
        assert facts.entry_evidence is not None and facts.now_ms is not None  # noqa: S101
        assert prior is not None  # noqa: S101
        assert facts.base.now_boot_ns is not None  # noqa: S101
        assert facts.base.authority_live_boot_ns is not None  # noqa: S101
        assert facts.base.current_boot_id is not None  # noqa: S101
        bundle = facts.bundle
        if bundle.backend_request.request_hash != prior.request_hash:
            real_reasons.append("request_artifact_mismatch")
        try:
            receipt = verify_receipt(
                facts.signed_receipt,
                bundle.broker_request,
                verifier=facts.receipt_verifier,
                boot_id=facts.base.current_boot_id,
                now_ms=facts.now_ms,
                daemon_id=bundle.broker_request.daemon_id,
            )
        except ReceiptError as exc:
            real_reasons.append(f"receipt_{exc.reason}")
        else:
            effective = min(
                prior.lifetime_deadline_boot_ns,
                narrow_authority(
                    prior.authority_valid_until_boot_ns, facts.base.authority_live_boot_ns
                ),
            )
            if prior.pins_valid_until_boot_ns is not None:
                effective = min(effective, prior.pins_valid_until_boot_ns)
            try:
                spec = derive_real_final_spec(
                    bundle,
                    receipt,
                    facts.entry_evidence,
                    now_boot_ns=facts.base.now_boot_ns,
                    effective_deadline_boot_ns=effective,
                    host=host_binding,
                )
            except RealSpecDenied as exc:
                real_reasons.append(exc.reason)

    allowed = combine_fence(
        ready=readiness.ready,
        domain_allowed=domain_allowed,
        real_reasons=tuple(real_reasons),
        spec_present=spec is not None,
    )
    return RealFenceReport(
        allowed=allowed,
        readiness=readiness.reasons,
        domain=domain_reasons,
        real=tuple(real_reasons),
        spec=spec if allowed else None,
    )


__all__ = [
    "NS_PER_MS",
    "RealFenceFacts",
    "RealFenceReport",
    "assess_real_fence",
    "combine_fence",
]
