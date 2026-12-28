"""Execution class and recorded network mode (ADR-020 section 4.1, milestone M1 / Stage 1).

The class is **code-owned**: it is derived from `AdapterCapabilities` in the closed adapter
registry and never accepted from a caller, an API payload, a tool, or an LLM.

This module is *classification only*. It does not authorize, queue or launch anything:
- `allows_execution` and `allows_runtime_launch` stay the frozen Phase 3D markers.
- No class here is launch authority. At this stage only `simulation` is eligible and `real`
  is denied unconditionally (there is no configuration, engagement or caller input that can
  change that). Launch authority arrives with the ADR-020 evaluator and fence (later stages).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from app.core.exceptions import ConflictError, ValidationAppError
from app.services.network_policy import ExecutionNetworkMode


class ExecutionClass(StrEnum):
    """What an execution does. `UNCLASSIFIED` exists only for pre-ADR-020 legacy rows."""

    SIMULATION = "simulation"
    REAL = "real"
    UNCLASSIFIED = "unclassified"


class RecordedNetworkMode(StrEnum):
    """Network mode persisted on an execution. `UNRECORDED` exists only for legacy rows."""

    UNRECORDED = "unrecorded"
    NONE = "none"
    INTERNAL_ONLY = "internal_only"
    RESTRICTED_EGRESS = "restricted_egress"


# Classes that can be recorded on a *new* row. `UNCLASSIFIED` is never one of them.
RECORDABLE_EXECUTION_CLASSES: frozenset[ExecutionClass] = frozenset(
    {ExecutionClass.SIMULATION, ExecutionClass.REAL}
)

# M1: the only class that is eligible for anything. A constant, not a setting: nothing
# configurable, per-engagement or caller-supplied widens it.
ELIGIBLE_EXECUTION_CLASSES: frozenset[ExecutionClass] = frozenset({ExecutionClass.SIMULATION})

# ADR-020 section 27: the only (adapter id, adapter version) pairs for which a `real` execution may
# be *created*. Creation is not launch: the worker and the launch gate still read
# `ELIGIBLE_EXECUTION_CLASSES`, so nothing here lets anything run. Closed, exact-match, code-owned;
# a test pins it to the probe module's own identity.
REAL_CREATABLE_ADAPTERS: frozenset[tuple[str, str]] = frozenset({("http-probe", "1.0.0")})

# Default for `engagements.permitted_execution_classes` (stored, not yet consulted).
DEFAULT_PERMITTED_EXECUTION_CLASSES: tuple[ExecutionClass, ...] = (ExecutionClass.SIMULATION,)


def is_class_eligible(execution_class: ExecutionClass) -> bool:
    """Eligibility in M1: `simulation` only. `real` and `unclassified` are always denied."""
    return execution_class in ELIGIBLE_EXECUTION_CLASSES


@dataclass(frozen=True, slots=True)
class ExecutionClassification:
    """A validated class and network-mode pair."""

    execution_class: ExecutionClass
    network_mode: RecordedNetworkMode

    def __post_init__(self) -> None:
        require_consistent_classification(self.execution_class, self.network_mode)


def require_consistent_classification(
    execution_class: ExecutionClass, network_mode: RecordedNetworkMode
) -> None:
    """Fail closed on an inconsistent pair. Mirrors the database triggers.

    Legacy rows are the only place `UNCLASSIFIED`/`UNRECORDED` may appear, and they appear
    together; a new classification can never be either.
    """
    if not isinstance(execution_class, ExecutionClass) or not isinstance(
        network_mode, RecordedNetworkMode
    ):
        raise ValidationAppError("Execution class and network mode must be typed enum values.")
    legacy_class = execution_class is ExecutionClass.UNCLASSIFIED
    legacy_network = network_mode is RecordedNetworkMode.UNRECORDED
    if legacy_class != legacy_network:
        raise ValidationAppError(
            "Execution class and network mode must both be recorded or both be legacy."
        )
    if (
        execution_class is ExecutionClass.SIMULATION
        and network_mode is not RecordedNetworkMode.NONE
    ):
        raise ValidationAppError("A simulation execution requires network mode 'none'.")


def classify_adapter(
    *, is_simulated: bool, network_mode: ExecutionNetworkMode
) -> ExecutionClassification:
    """Derive the classification from adapter capabilities (never from caller input)."""
    recorded = RecordedNetworkMode(network_mode.value)
    execution_class = ExecutionClass.SIMULATION if is_simulated else ExecutionClass.REAL
    return ExecutionClassification(execution_class, recorded)


def classify_homogeneous(classifications: Iterable[ExecutionClassification]) -> ExecutionClass:
    """The single class of a multi-tool run; mixed or empty is refused (ADR-020 D1)."""
    classes = {c.execution_class for c in classifications}
    if len(classes) != 1:
        raise ValidationAppError(
            "A run must contain tools of exactly one execution class (no mixed-class runs)."
        )
    (only,) = classes
    return only


def parse_permitted_classes(values: Iterable[object]) -> tuple[ExecutionClass, ...]:
    """Validate an engagement's permitted-class list against the closed set.

    `unclassified` is never permittable. Duplicates and unknown values are rejected.
    """
    parsed: list[ExecutionClass] = []
    for value in values:
        if not isinstance(value, str):
            raise ValidationAppError("Permitted execution classes must be strings.")
        try:
            parsed_class = ExecutionClass(value)
        except ValueError as exc:
            raise ValidationAppError(f"Unknown execution class {value!r}.") from exc
        if parsed_class not in RECORDABLE_EXECUTION_CLASSES:
            raise ValidationAppError("'unclassified' cannot be a permitted execution class.")
        if parsed_class in parsed:
            raise ValidationAppError("Duplicate permitted execution class.")
        parsed.append(parsed_class)
    return tuple(parsed)


# --- creation eligibility (ADR-020 D10, stage 1-2 of section 6.2) -------------------------

REASON_ADAPTER_NOT_REGISTERED = "adapter_not_registered"
REASON_CLASS_NOT_ELIGIBLE = "execution_class_not_eligible"
REASON_NOT_PERMITTED_BY_ENGAGEMENT = "execution_class_not_permitted_by_engagement"
REASON_ENGAGEMENT_PERMISSIONS_INVALID = "engagement_permissions_invalid"
REASON_MIXED_CLASS_RUN = "mixed_execution_class_run"


class ExecutionCreationDeniedError(ConflictError):
    """Creation was refused before any row was written (ADR-020 D10). Stable reason codes."""

    code = "execution_creation_denied"

    def __init__(self, reason_codes: tuple[str, ...], *, status_code: int | None = None) -> None:
        super().__init__(
            "Execution creation was denied: " + ", ".join(reason_codes) + ".",
            status_code=status_code,
            details={"reason_codes": list(reason_codes)},
        )
        self.reason_codes = reason_codes


def creation_denial_reasons(
    execution_class: ExecutionClass,
    permitted: tuple[ExecutionClass, ...] | None,
    *,
    adapter: tuple[str, str] | None = None,
) -> tuple[str, ...]:
    """Deterministic creation eligibility. An empty result means `ELIGIBLE`.

    Both conditions must hold: the class is eligible at all AND the engagement permits it.
    `simulation` is eligible. `real` is eligible *for creation* only for an adapter in
    `REAL_CREATABLE_ADAPTERS` (exact id and version); without an adapter, or with any other, it is
    denied with `execution_class_not_eligible`. `permitted is None` means the stored value was
    missing or invalid, which denies (default deny). A stored `real` permission never makes
    `real` eligible by itself.
    """
    reasons: list[str] = []
    creatable_real = execution_class is ExecutionClass.REAL and adapter in REAL_CREATABLE_ADAPTERS
    if not is_class_eligible(execution_class) and not creatable_real:
        reasons.append(REASON_CLASS_NOT_ELIGIBLE)
    if permitted is None:
        reasons.append(REASON_ENGAGEMENT_PERMISSIONS_INVALID)
    elif execution_class not in permitted:
        reasons.append(REASON_NOT_PERMITTED_BY_ENGAGEMENT)
    return tuple(reasons)


# --- legacy labelling (ADR-020 D11) -------------------------------------------------------

CLASS_BASIS_RECORDED = "recorded"
CLASS_BASIS_INFERRED_LEGACY = "inferred_legacy"
CLASS_BASIS_LEGACY_UNCLASSIFIED = "legacy_unclassified"


def presented_class(
    *,
    recorded: ExecutionClass,
    tool_id: str,
    mock_tool_id: str,
    has_non_simulated_finding: bool,
) -> tuple[ExecutionClass, str]:
    """Read-time class label and its basis. Presentation only: never written to the database.

    A legacy row is labelled simulation (inferred) only when its tool is the closed
    registry's mock id and no non-simulated finding contradicts it. Otherwise it stays
    unclassified. Recorded classes are returned as recorded.
    """
    if recorded is not ExecutionClass.UNCLASSIFIED:
        return recorded, CLASS_BASIS_RECORDED
    if tool_id == mock_tool_id and not has_non_simulated_finding:
        return ExecutionClass.SIMULATION, CLASS_BASIS_INFERRED_LEGACY
    return ExecutionClass.UNCLASSIFIED, CLASS_BASIS_LEGACY_UNCLASSIFIED
