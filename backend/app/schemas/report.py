"""The exported report document: validated before it is ever written to disk."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator

SEVERITIES = ("critical", "high", "medium", "low", "info")


class ReportDocument(BaseModel):
    """Top level of the canonical assessment report (schema version in `schema_version`).

    Nested sections are checked for shape, not re-modelled: they are produced from persisted
    records by `ResultsService`. Unknown top-level keys are refused so the saved file cannot
    silently drift from the versioned schema.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str
    generated_at: str
    overview: dict[str, Any]
    target_and_scope: dict[str, Any]
    authorization_and_policy: dict[str, Any]
    tools: list[dict[str, Any]]
    llm: list[dict[str, Any]]
    executions: list[dict[str, Any]]
    findings_by_severity: dict[str, list[dict[str, Any]]]
    severity_counts: dict[str, int]
    evidence: list[dict[str, Any]]
    notice: str | None = None

    @field_validator("findings_by_severity", "severity_counts")
    @classmethod
    def _has_every_severity(cls, value: dict[str, Any]) -> dict[str, Any]:
        if set(value) != set(SEVERITIES):
            raise ValueError("must contain exactly the severities " + ", ".join(SEVERITIES))
        return value
