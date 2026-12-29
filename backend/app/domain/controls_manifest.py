"""Static controls manifest (ADR-020 section 9). Code-owned, never configuration.

Every flag that a `real` launch requires started `False` and flipped only in the change that
lands the control together with its tests (tests/test_controls_manifest_flags.py names them).
Nothing here is read from settings, the environment, an engagement or a caller, so no
configuration can switch `real` on.

`C-SIDECAR` is True because no sidecar can be launched as `real` at all (ADR-020 §25): the
builder, the planners and the broker each refuse it, and a test proves every layer.

Every control is True. `C-LLMBROKER` flipped with the production claude-proxy dispatcher wired
into the real-launch lifecycle (ADR-020 §31). The manifest is necessary, not sufficient: the
class gate (`is_launch_eligible`: `real` only for the `REAL_CREATABLE_ADAPTERS` pair, ADR-020
§33), the fence's final-spec derivation and the empty shipped reaper `accepted_classes` still
deny `real`. The evaluators no longer carry an
unconditional `real_launch_not_supported` (ADR-020 §32). There is no adapter-scoped bypass of this
all-or-nothing gate.
"""

from __future__ import annotations

import hashlib
import json
from types import MappingProxyType

# Controls required by a `real` launch. Each is False until implemented and tested (see above).
REAL_REQUIRED_CONTROLS: MappingProxyType[str, bool] = MappingProxyType(
    {
        "C-FENCE": True,
        "C-PROVISION": True,
        "C-REPLAY": True,
        "C-TIME": True,
        "C-READINESS": True,
        "C-PLAN": True,
        "C-BUILDER": True,
        "C-BROKER-RT": True,
        "C-BROKER-VAL": True,
        "C-MOUNTS": True,
        "C-RTDIR": True,
        "C-SECRETS": True,
        "C-APPARMOR": True,
        "C-ROOTLESS": True,
        "C-NET": True,
        "C-EGRESS": True,
        "C-HTTPS-SCOPE": True,
        "C-UDS": True,
        "C-LLMBROKER": True,
        "C-SIDECAR": True,
        "C-IMAGE": True,
        "C-REAPER": True,
        "C-AUDIT": True,
    }
)


def unmet_real_controls() -> tuple[str, ...]:
    """Names of required `real` controls that are not yet satisfied (sorted)."""
    return tuple(sorted(name for name, ok in REAL_REQUIRED_CONTROLS.items() if ok is not True))


def real_controls_satisfied() -> bool:
    return not unmet_real_controls()


def controls_manifest_hash() -> str:
    """Stable digest of the manifest, recorded in every decision."""
    payload = json.dumps(
        dict(sorted(REAL_REQUIRED_CONTROLS.items())), separators=(",", ":"), sort_keys=True
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
