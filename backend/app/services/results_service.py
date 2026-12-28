"""Read-only results services: execution logs, evidence integrity and assessment reports.

Everything returned here is derived from persisted records and hash-verified evidence
bytes. Nothing is simulated or synthesised: when no evidence exists, the result says so.

Security invariants:
- Evidence is read only through `LocalEvidenceStore.read_and_verify`; a digest mismatch
  never returns content.
- Host storage paths are never exposed.
- Reports omit `tool_config`, worker/container/daemon identifiers and any credentials.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.exceptions import NotFoundError, ValidationAppError
from app.domain.execution_classification import ExecutionClass, presented_class
from app.domain.executions import AssessmentExecutionRecord
from app.domain.findings import EvidenceArtifactRecord, FindingRecord
from app.domain.hostname_attestation import NOTICE as HOSTNAME_ATTESTATION_NOTICE
from app.domain.launch_decision import HostnameScopeBasis
from app.domain.scanners import MOCK_SCANNER_ID
from app.repositories.execution_repository import ExecutionRepository
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
from app.services.evidence_store import LocalEvidenceStore

REPORT_SCHEMA_VERSION = "1.0"
MAX_LOG_BYTES = 64 * 1024
# Scanner stdout is persisted as `structured_output` when it parses, else `stdout_raw`.
_LOG_KINDS: tuple[str, ...] = ("structured_output", "stdout_raw", "stderr_raw")
_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_MAX_ITEMS = 1000


@dataclass(frozen=True, slots=True)
class LogStream:
    kind: str
    evidence_id: str
    size_bytes: int
    sha256_digest: str
    integrity_verified: bool
    truncated: bool
    content: str | None


@dataclass(frozen=True, slots=True)
class ExecutionLogs:
    execution_id: str
    streams: tuple[LogStream, ...]


@dataclass(frozen=True, slots=True)
class EvidenceIntegrity:
    evidence_id: str
    execution_id: str
    sha256_digest: str
    size_bytes: int
    verified: bool
    detail: str


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


LlmLookup = Callable[[Sequence[str]], Awaitable[Mapping[str, Mapping[str, Any]]]]
ScopeLookup = Callable[[Sequence[str]], Awaitable[Mapping[str, str]]]


class ResultsService:
    """Builds logs, integrity checks and reports from persisted execution results."""

    def __init__(
        self,
        *,
        execution_repository: ExecutionRepository,
        finding_repository: SQLAlchemyFindingRepository,
        evidence_repository: SQLAlchemyEvidenceRepository,
        evidence_store: LocalEvidenceStore,
        llm_lookup: LlmLookup | None = None,
        scope_lookup: ScopeLookup | None = None,
    ) -> None:
        self._llm_lookup = llm_lookup
        self._scope_lookup = scope_lookup
        self._executions = execution_repository
        self._findings = finding_repository
        self._evidence = evidence_repository
        self._store = evidence_store

    def verify_one(self, record: EvidenceArtifactRecord) -> EvidenceIntegrity:
        try:
            self._store.read_and_verify(
                storage_relpath=record.storage_relpath,
                expected_sha256=record.sha256_digest,
            )
        except ValidationAppError:
            return self._integrity(record, False, "SHA-256 mismatch or unsafe evidence path.")
        except OSError:
            return self._integrity(record, False, "Evidence file is missing or unreadable.")
        return self._integrity(record, True, "Stored bytes match the recorded SHA-256 digest.")

    @staticmethod
    def _integrity(record: EvidenceArtifactRecord, ok: bool, detail: str) -> EvidenceIntegrity:
        return EvidenceIntegrity(
            evidence_id=record.id,
            execution_id=record.execution_id,
            sha256_digest=record.sha256_digest,
            size_bytes=record.size_bytes,
            verified=ok,
            detail=detail,
        )

    async def verify_evidence(self, execution_id: str, evidence_id: str) -> EvidenceIntegrity:
        if await self._executions.get_visible_by_id(execution_id) is None:
            raise NotFoundError("Evidence not found for this execution.")
        record = await self._evidence.get_by_id(evidence_id)
        if record is None or record.execution_id != execution_id:
            raise NotFoundError("Evidence not found for this execution.")
        return self.verify_one(record)

    async def get_logs(self, execution_id: str) -> ExecutionLogs:
        if await self._executions.get_visible_by_id(execution_id) is None:
            raise NotFoundError("Execution not found.")
        records, _ = await self._evidence.list_by_execution(execution_id, limit=100)
        streams: list[LogStream] = []
        for kind in _LOG_KINDS:
            for record in (r for r in records if r.artifact_kind == kind):
                streams.append(self._read_stream(record))
        return ExecutionLogs(execution_id=execution_id, streams=tuple(streams))

    def _read_stream(self, record: EvidenceArtifactRecord) -> LogStream:
        try:
            data = self._store.read_and_verify(
                storage_relpath=record.storage_relpath,
                expected_sha256=record.sha256_digest,
            )
        except (ValidationAppError, OSError):
            return LogStream(
                kind=record.artifact_kind,
                evidence_id=record.id,
                size_bytes=record.size_bytes,
                sha256_digest=record.sha256_digest,
                integrity_verified=False,
                truncated=False,
                content=None,
            )
        truncated = len(data) > MAX_LOG_BYTES
        text = data[:MAX_LOG_BYTES].decode("utf-8", errors="replace")
        return LogStream(
            kind=record.artifact_kind,
            evidence_id=record.id,
            size_bytes=record.size_bytes,
            sha256_digest=record.sha256_digest,
            integrity_verified=True,
            truncated=truncated,
            content=text,
        )

    async def build_report(
        self,
        *,
        assessment: Any,
        engagement: Any,
        target: Any,
    ) -> dict[str, Any]:
        """Assemble a JSON-serialisable report strictly from persisted records."""
        executions, _ = await self._executions.list_by_assessment(assessment.id, limit=_MAX_ITEMS)
        findings, _ = await self._findings.list_by_assessment(assessment.id, limit=_MAX_ITEMS)
        evidence: list[EvidenceArtifactRecord] = []
        for execution in executions:
            items, _ = await self._evidence.list_by_execution(execution.id, limit=100)
            evidence.extend(items)

        # The class comes from the persisted execution row (ADR-020 section 11), never from
        # findings, so a zero-finding simulation is still labelled simulated. Legacy rows are
        # labelled only by the read-time inference of D11 (presentation, never written).
        labels = {
            e.id: presented_class(
                recorded=e.execution_class,
                tool_id=e.tool_id,
                mock_tool_id=MOCK_SCANNER_ID,
                has_non_simulated_finding=any(
                    f.execution_id == e.id and not f.is_simulated for f in findings
                ),
            )
            for e in executions
        }
        all_simulated = bool(labels) and all(
            label is ExecutionClass.SIMULATION for label, _ in labels.values()
        )
        any_simulated = any(label is ExecutionClass.SIMULATION for label, _ in labels.values())

        bases = (
            dict(await self._scope_lookup([e.id for e in executions]))
            if self._scope_lookup and executions
            else {}
        )
        attested = any(b == HostnameScopeBasis.ATTESTED_DEDICATED_IP.value for b in bases.values())

        by_severity: dict[str, list[dict[str, Any]]] = {s: [] for s in _SEVERITY_ORDER}
        for finding in findings:
            by_severity[finding.severity.value].append(self._finding_entry(finding))
        counts = Counter(f.severity.value for f in findings)

        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "generated_at": datetime.now(UTC).isoformat(),
            "overview": {
                "assessment_id": assessment.id,
                "name": assessment.name,
                "description": assessment.description,
                "status": assessment.status.value,
                "created_at": _iso(assessment.created_at),
                "execution_attempts": len(executions),
                "latest_outcome": executions[0].status.value if executions else None,
                "finding_total": len(findings),
                "simulated_finding_total": sum(1 for f in findings if f.is_simulated),
                "simulated": all_simulated,
                "execution_classes": sorted({label.value for label, _ in labels.values()}),
            },
            "target_and_scope": {
                "engagement_id": engagement.id,
                "engagement_name": engagement.name,
                "target_id": target.id,
                "target_name": target.name,
                "target_type": target.target_type.value,
                "target_value": target.value,
            },
            "authorization_and_policy": {
                "checkpoint_a_outcome": assessment.checkpoint_a_outcome.value,
                "checkpoint_a_reason_codes": [
                    c.value for c in assessment.checkpoint_a_reason_codes
                ],
                "checkpoint_a_snapshot_id": assessment.checkpoint_a_snapshot_id,
                "checkpoints_b": [
                    {
                        "execution_id": e.id,
                        "outcome": e.checkpoint_b_outcome.value,
                        "reason_codes": [c.value for c in e.checkpoint_b_reason_codes],
                        "snapshot_id": e.checkpoint_b_snapshot_id,
                    }
                    for e in executions
                ],
            },
            "tools": [
                {"tool_id": tid, "tool_version": ver}
                for tid, ver in sorted({(e.tool_id, e.tool_version) for e in executions})
            ],
            "llm": await self._llm_section(executions),
            "executions": [
                {**self._execution_entry(e, *labels[e.id]), **self._scope_fields(bases.get(e.id))}
                for e in executions
            ],
            "findings_by_severity": by_severity,
            "severity_counts": {s: counts.get(s, 0) for s in _SEVERITY_ORDER},
            "evidence": [self._evidence_entry(r) for r in evidence],
            "notice": self._notice(
                simulated=any_simulated or any(f.is_simulated for f in findings),
                attested=attested,
            ),
        }

    @staticmethod
    def _notice(*, simulated: bool, attested: bool) -> str | None:
        parts: list[str] = []
        if simulated:
            parts.append(
                "Simulated executions come from the deterministic mock scanner and do not "
                "describe real vulnerabilities."
            )
        if attested:  # ADR-020 §7.7: the owner's attestation, never described as enforcement
            parts.append(HOSTNAME_ATTESTATION_NOTICE)
        return " ".join(parts) or None

    @staticmethod
    def _scope_fields(basis: str | None) -> dict[str, Any]:
        out: dict[str, Any] = {"hostname_scope_basis": basis}
        if basis == HostnameScopeBasis.ATTESTED_DEDICATED_IP.value:
            out["hostname_scope_notice"] = HOSTNAME_ATTESTATION_NOTICE
        return out

    async def _llm_section(self, executions: Sequence[AssessmentExecutionRecord]) -> list[Any]:
        """Provider and model per execution: names and kinds only, never URLs or credentials."""
        ids = sorted({e.llm_provider_id for e in executions if e.llm_provider_id})
        known = dict(await self._llm_lookup(ids)) if self._llm_lookup and ids else {}
        section: list[dict[str, Any]] = []
        for provider_id in ids:
            info = known.get(provider_id, {})
            models = sorted(
                {
                    e.llm_model_id or str(info.get("default_model") or "")
                    for e in executions
                    if e.llm_provider_id == provider_id
                }
                - {""}
            )
            section.append(
                {
                    "provider_id": provider_id,
                    "name": info.get("name"),
                    "kind": info.get("kind"),
                    "locality": info.get("locality"),
                    "models": models,
                    "execution_ids": [e.id for e in executions if e.llm_provider_id == provider_id],
                }
            )
        return section

    @staticmethod
    def _execution_entry(
        e: AssessmentExecutionRecord, execution_class: ExecutionClass, class_basis: str
    ) -> dict[str, Any]:
        return {
            "execution_class": execution_class.value,
            "class_basis": class_basis,
            "network_mode": e.network_mode.value,
            "execution_id": e.id,
            "attempt_number": e.attempt_number,
            "tool_id": e.tool_id,
            "tool_version": e.tool_version,
            "llm_provider_id": e.llm_provider_id,
            "llm_model_id": e.llm_model_id,
            "status": e.status.value,
            "exit_code": e.exit_code,
            "cleanup_status": e.cleanup_status.value,
            "timeout_seconds": e.timeout_seconds,
            "started_at": _iso(e.started_at),
            "finished_at": _iso(e.finished_at),
            "cancellation_reason": e.cancellation_reason,
        }

    @staticmethod
    def _finding_entry(f: FindingRecord) -> dict[str, Any]:
        return {
            "id": f.id,
            "execution_id": f.execution_id,
            "title": f.title,
            "description": f.description,
            "severity": f.severity.value,
            "affected_asset": f.affected_asset,
            "source_tool": f.scanner_id,
            "source_tool_version": f.scanner_version,
            "is_simulated": f.is_simulated,
            "evidence_id": f.evidence_id,
            "verification_status": "simulated" if f.is_simulated else "unverified",
        }

    def _evidence_entry(self, r: EvidenceArtifactRecord) -> dict[str, Any]:
        integrity = self.verify_one(r)
        return {
            "id": r.id,
            "execution_id": r.execution_id,
            "artifact_kind": r.artifact_kind,
            "content_type": r.content_type,
            "size_bytes": r.size_bytes,
            "hash_algorithm": r.hash_algorithm,
            "sha256_digest": r.sha256_digest,
            "integrity_verified": integrity.verified,
        }


__all__ = [
    "MAX_LOG_BYTES",
    "REPORT_SCHEMA_VERSION",
    "EvidenceIntegrity",
    "ExecutionLogs",
    "LogStream",
    "ResultsService",
]
