"""Read-only schema for the recorded launch decisions of one execution (ADR-020 section 28)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.db.models.launch_decision import ExecutionLaunchDecisionModel


class LaunchDecisionRead(BaseModel):
    """Stage, outcome and the stable reason codes only: no hashes, identities or paths."""

    model_config = ConfigDict(extra="forbid")

    stage: str
    outcome: str
    reason_codes: list[str]
    execution_class: str
    hostname_scope_basis: str
    decided_at: datetime

    @classmethod
    def from_model(cls, row: ExecutionLaunchDecisionModel) -> LaunchDecisionRead:
        return cls(
            stage=row.stage,
            outcome=row.outcome,
            reason_codes=[str(c) for c in row.reason_codes_json],
            execution_class=row.execution_class,
            hostname_scope_basis=row.hostname_scope_basis,
            decided_at=row.decided_at,
        )


class LaunchDecisionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[LaunchDecisionRead]
