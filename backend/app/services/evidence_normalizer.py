"""Common evidence ingestion and SARIF 2.1.0 / JSON normalization pipeline (Milestone 3).

Security and evidence-integrity invariants:
- Original raw output bytes are ALWAYS preserved verbatim in `LocalEvidenceStore`
  with exact-byte SHA-256 digests BEFORE any parsing or normalization is attempted.
- Parser failures NEVER discard raw evidence; they record structured parse errors.
- Every normalized finding carries immutable provenance (`tool_id`, `tool_version`,
  `tool_commit_sha`, `execution_id`, `run_id`, `evidence_id`, `evidence_sha256`).
- Primary tool evidence (`evidence_source="primary_tool_evidence"`) is strictly
  separated from LLM-generated commentary (`evidence_source="llm_commentary"`).
- Cross-tool duplicate detection links likely overlapping findings without ever
  automatically marking them as independently verified (`independently_verified=False`).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from app.domain.scanners import FindingSeverity
from app.services.evidence_store import LocalEvidenceStore, StoredEvidenceBytes

MAX_NORMALIZED_FINDINGS = 250
_NORM_SPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class NormalizedFinding:
    """Common normalized finding produced from SARIF 2.1.0 or structured JSON tool output."""

    stable_key: str
    tool_id: str
    tool_version: str
    tool_commit_sha: str | None
    execution_id: str
    run_id: str | None
    title: str
    description: str
    severity: FindingSeverity
    confidence: str
    verification_status: str
    affected_asset: str
    evidence_id: str
    evidence_sha256: str
    evidence_source: str  # "primary_tool_evidence" | "llm_commentary"
    is_simulated: bool
    rule_id: str | None = None
    metadata: Mapping[str, Any] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.metadata is None:
            object.__setattr__(self, "metadata", {})


@dataclass(frozen=True, slots=True)
class EvidenceIngestionResult:
    """Result of preserving raw tool output and normalizing structured findings."""

    evidence_id: str
    stored: StoredEvidenceBytes
    artifact_kind: str
    content_type: str
    findings: tuple[NormalizedFinding, ...]
    parse_errors: tuple[str, ...]
    llm_commentary: tuple[str, ...]


def _map_sarif_severity(level: str | None, properties: Mapping[str, Any]) -> FindingSeverity:
    raw_score = properties.get("security-severity")
    if raw_score is not None:
        try:
            score = float(raw_score)
            if score >= 9.0:
                return FindingSeverity.CRITICAL
            if score >= 7.0:
                return FindingSeverity.HIGH
            if score >= 4.0:
                return FindingSeverity.MEDIUM
            if score > 0.0:
                return FindingSeverity.LOW
            return FindingSeverity.INFO
        except (TypeError, ValueError):
            pass

    lvl = (level or "warning").lower()
    if lvl == "error":
        return FindingSeverity.HIGH
    if lvl == "warning":
        return FindingSeverity.MEDIUM
    if lvl == "note":
        return FindingSeverity.LOW
    return FindingSeverity.INFO


def _extract_sarif_location(result: Mapping[str, Any], default_asset: str) -> str:
    locations = result.get("locations")
    if isinstance(locations, list) and locations:
        first = locations[0]
        if isinstance(first, Mapping):
            phys = first.get("physicalLocation")
            if isinstance(phys, Mapping):
                art = phys.get("artifactLocation")
                if (
                    isinstance(art, Mapping)
                    and isinstance(art.get("uri"), str)
                    and art["uri"].strip()
                ):
                    uri = str(art["uri"]).strip()
                    region = phys.get("region")
                    if isinstance(region, Mapping) and isinstance(region.get("startLine"), int):
                        return f"{uri}:{region['startLine']}"
                    return uri
    return default_asset


def _fingerprint_for_overlap(affected_asset: str, rule_or_title: str) -> str:
    norm_asset = _NORM_SPACE_RE.sub(" ", affected_asset.strip().lower())
    norm_title = _NORM_SPACE_RE.sub(" ", rule_or_title.strip().lower())
    return hashlib.sha256(f"{norm_asset}||{norm_title}".encode()).hexdigest()[:16]


def annotate_cross_tool_overlaps(
    findings: Sequence[NormalizedFinding],
) -> tuple[NormalizedFinding, ...]:
    """Flag likely overlapping findings from different tools without auto-verifying them.

    Two tools reporting the same issue is a *correlation signal*, never proof of
    independent verification (`independently_verified` remains strictly `False`).
    """
    groups: dict[str, set[str]] = {}
    keys_by_idx: list[str] = []
    for f in findings:
        fp = _fingerprint_for_overlap(f.affected_asset, f.rule_id or f.title)
        keys_by_idx.append(fp)
        groups.setdefault(fp, set()).add(f.tool_id)

    annotated: list[NormalizedFinding] = []
    for f, fp in zip(findings, keys_by_idx, strict=True):
        sibling_tools = sorted(groups[fp])
        is_overlap = len(sibling_tools) > 1
        meta = dict(f.metadata)
        meta["overlap_group_key"] = fp
        meta["cross_tool_overlap"] = is_overlap
        meta["overlapping_tools"] = sibling_tools if is_overlap else [f.tool_id]
        meta["independently_verified"] = False
        annotated.append(
            NormalizedFinding(
                stable_key=f.stable_key,
                tool_id=f.tool_id,
                tool_version=f.tool_version,
                tool_commit_sha=f.tool_commit_sha,
                execution_id=f.execution_id,
                run_id=f.run_id,
                title=f.title,
                description=f.description,
                severity=f.severity,
                confidence=f.confidence,
                verification_status=f.verification_status,
                affected_asset=f.affected_asset,
                evidence_id=f.evidence_id,
                evidence_sha256=f.evidence_sha256,
                evidence_source=f.evidence_source,
                is_simulated=f.is_simulated,
                rule_id=f.rule_id,
                metadata=meta,
            )
        )
    return tuple(annotated)


class EvidenceNormalizationPipeline:
    """Preserves raw tool evidence verbatim and normalizes SARIF 2.1.0 / JSON outputs."""

    def __init__(self, evidence_store: LocalEvidenceStore) -> None:
        self._store = evidence_store

    def ingest_sarif(
        self,
        *,
        execution_id: str,
        run_id: str | None,
        tool_id: str,
        tool_version: str,
        tool_commit_sha: str | None,
        target_value: str,
        raw_bytes: bytes,
        is_simulated: bool = False,
    ) -> EvidenceIngestionResult:
        """Persist raw SARIF 2.1.0 bytes verbatim, then normalize runs/results safely."""
        evidence_id = str(uuid4())
        stored = self._store.write_bytes(
            execution_id=execution_id,
            evidence_id=evidence_id,
            extension="sarif",
            data=raw_bytes,
        )

        parse_errors: list[str] = []
        findings: list[NormalizedFinding] = []
        llm_commentary: list[str] = []

        try:
            doc = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            parse_errors.append(f"Invalid SARIF JSON: {exc}")
            return EvidenceIngestionResult(
                evidence_id=evidence_id,
                stored=stored,
                artifact_kind="structured_output",
                content_type="application/sarif+json",
                findings=(),
                parse_errors=tuple(parse_errors),
                llm_commentary=(),
            )

        if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
            parse_errors.append("SARIF document must be a JSON object with version '2.1.0'.")
            return EvidenceIngestionResult(
                evidence_id=evidence_id,
                stored=stored,
                artifact_kind="structured_output",
                content_type="application/sarif+json",
                findings=(),
                parse_errors=tuple(parse_errors),
                llm_commentary=(),
            )

        runs = doc.get("runs")
        if not isinstance(runs, list):
            parse_errors.append("SARIF document missing 'runs' list.")
            return EvidenceIngestionResult(
                evidence_id=evidence_id,
                stored=stored,
                artifact_kind="structured_output",
                content_type="application/sarif+json",
                findings=(),
                parse_errors=tuple(parse_errors),
                llm_commentary=(),
            )

        for run in runs:
            if not isinstance(run, dict):
                continue
            driver = (run.get("tool") or {}).get("driver") or {}
            rules_by_id: dict[str, dict[str, Any]] = {}
            for rule in driver.get("rules") or []:
                if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                    rules_by_id[rule["id"]] = rule

            results = run.get("results") or []
            if not isinstance(results, list):
                continue

            for idx, res in enumerate(results):
                if len(findings) >= MAX_NORMALIZED_FINDINGS:
                    parse_errors.append(
                        f"SARIF results truncated at {MAX_NORMALIZED_FINDINGS} findings."
                    )
                    break
                if not isinstance(res, dict):
                    continue
                rule_id = str(res.get("ruleId") or f"sarif-rule-{idx}")
                rule_meta = rules_by_id.get(rule_id, {})
                msg_obj = res.get("message") or {}
                message_text = (
                    str(msg_obj.get("text") or "").strip() if isinstance(msg_obj, dict) else ""
                )
                short_desc = (rule_meta.get("shortDescription") or {}).get("text")
                title = str(short_desc or rule_id).strip()[:256]
                description = (message_text or title)[:4000]
                props = dict(rule_meta.get("properties") or {})
                if isinstance(res.get("properties"), dict):
                    props.update(res["properties"])
                severity = _map_sarif_severity(res.get("level"), props)
                asset = _extract_sarif_location(res, target_value)
                stable_key = str(uuid5(NAMESPACE_URL, f"{tool_id}:{rule_id}:{asset}:{title}"))

                # Separate any LLM-generated narrative from primary SARIF tool evidence.
                if isinstance(props.get("llm_summary"), str) and props["llm_summary"].strip():
                    llm_commentary.append(props["llm_summary"].strip())

                findings.append(
                    NormalizedFinding(
                        stable_key=stable_key,
                        tool_id=tool_id,
                        tool_version=tool_version,
                        tool_commit_sha=tool_commit_sha,
                        execution_id=execution_id,
                        run_id=run_id,
                        title=title,
                        description=description,
                        severity=severity,
                        confidence=str(props.get("confidence") or "medium"),
                        verification_status="unverified",
                        affected_asset=asset,
                        evidence_id=evidence_id,
                        evidence_sha256=stored.sha256_digest,
                        evidence_source="primary_tool_evidence",
                        is_simulated=is_simulated,
                        rule_id=rule_id,
                        metadata={
                            "format": "sarif_2.1.0",
                            "rule_id": rule_id,
                            "tool_commit_sha": tool_commit_sha,
                            "evidence_source": "primary_tool_evidence",
                            "independently_verified": False,
                        },
                    )
                )

        return EvidenceIngestionResult(
            evidence_id=evidence_id,
            stored=stored,
            artifact_kind="structured_output",
            content_type="application/sarif+json",
            findings=tuple(findings),
            parse_errors=tuple(parse_errors),
            llm_commentary=tuple(llm_commentary),
        )

    def ingest_json_findings(
        self,
        *,
        execution_id: str,
        run_id: str | None,
        tool_id: str,
        tool_version: str,
        tool_commit_sha: str | None,
        target_value: str,
        raw_bytes: bytes,
        is_simulated: bool = False,
    ) -> EvidenceIngestionResult:
        """Persist raw JSON bytes verbatim, then normalize structured findings safely."""
        evidence_id = str(uuid4())
        stored = self._store.write_bytes(
            execution_id=execution_id,
            evidence_id=evidence_id,
            extension="json",
            data=raw_bytes,
        )

        parse_errors: list[str] = []
        findings: list[NormalizedFinding] = []
        llm_commentary: list[str] = []

        try:
            doc = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            parse_errors.append(f"Invalid JSON output: {exc}")
            return EvidenceIngestionResult(
                evidence_id=evidence_id,
                stored=stored,
                artifact_kind="structured_output",
                content_type="application/json",
                findings=(),
                parse_errors=tuple(parse_errors),
                llm_commentary=(),
            )

        if not isinstance(doc, dict):
            parse_errors.append("JSON output root must be an object.")
            return EvidenceIngestionResult(
                evidence_id=evidence_id,
                stored=stored,
                artifact_kind="structured_output",
                content_type="application/json",
                findings=(),
                parse_errors=tuple(parse_errors),
                llm_commentary=(),
            )

        if isinstance(doc.get("llm_commentary"), str) and doc["llm_commentary"].strip():
            llm_commentary.append(doc["llm_commentary"].strip())

        raw_findings = doc.get("findings") or []
        if not isinstance(raw_findings, list):
            parse_errors.append("JSON output 'findings' must be a list.")
            return EvidenceIngestionResult(
                evidence_id=evidence_id,
                stored=stored,
                artifact_kind="structured_output",
                content_type="application/json",
                findings=(),
                parse_errors=tuple(parse_errors),
                llm_commentary=tuple(llm_commentary),
            )

        for idx, item in enumerate(raw_findings[:MAX_NORMALIZED_FINDINGS]):
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or f"Finding {idx + 1}").strip()[:256]
            description = str(item.get("description") or title).strip()[:4000]
            raw_sev = str(item.get("severity") or "info").lower()
            try:
                severity = FindingSeverity(raw_sev)
            except ValueError:
                severity = FindingSeverity.INFO
            asset = str(item.get("affected_asset") or target_value).strip()[:512]
            rule_id = str(item.get("rule_id")) if item.get("rule_id") else None
            evidence_source = (
                "llm_commentary"
                if item.get("evidence_source") == "llm_commentary"
                else "primary_tool_evidence"
            )
            stable_key = str(
                item.get("stable_key")
                or uuid5(NAMESPACE_URL, f"{tool_id}:{rule_id or title}:{asset}")
            )
            findings.append(
                NormalizedFinding(
                    stable_key=stable_key,
                    tool_id=tool_id,
                    tool_version=tool_version,
                    tool_commit_sha=tool_commit_sha,
                    execution_id=execution_id,
                    run_id=run_id,
                    title=title,
                    description=description,
                    severity=severity,
                    confidence=str(item.get("confidence") or "medium"),
                    verification_status="unverified",
                    affected_asset=asset,
                    evidence_id=evidence_id,
                    evidence_sha256=stored.sha256_digest,
                    evidence_source=evidence_source,
                    is_simulated=is_simulated,
                    rule_id=rule_id,
                    metadata={
                        "format": "json",
                        "rule_id": rule_id,
                        "tool_commit_sha": tool_commit_sha,
                        "evidence_source": evidence_source,
                        "independently_verified": False,
                    },
                )
            )

        return EvidenceIngestionResult(
            evidence_id=evidence_id,
            stored=stored,
            artifact_kind="structured_output",
            content_type="application/json",
            findings=tuple(findings),
            parse_errors=tuple(parse_errors),
            llm_commentary=tuple(llm_commentary),
        )
