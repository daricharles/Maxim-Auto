"""Container runtime identity and cleanup outcome vocabulary."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class RuntimeKind(StrEnum):
    """Which local Docker daemon owns an execution's resources."""

    ROOTFUL = "rootful"
    ROOTLESS = "rootless"


@dataclass(frozen=True, slots=True)
class RuntimeBinding:
    """The runtime an execution is frozen to. `daemon_id` is the engine's own identity."""

    kind: RuntimeKind
    daemon_id: str | None


class CleanupOutcome(StrEnum):
    """Durable state of an execution's runtime resource cleanup."""

    VERIFIED = "verified"
    PENDING = "pending"  # The owning daemon could not be queried; retry later.
    FAILED = "failed"  # An owned resource could not be removed.
    OWNERSHIP_UNKNOWN = "ownership_unknown"  # A matching name we cannot prove is ours.
