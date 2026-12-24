"""Static controls manifest (ADR-020 section 9). Code-owned, never configuration.

Every flag that a `real` launch requires starts `False` and flips only in the change that
lands the control together with its tests. Nothing here is read from settings, the
environment, an engagement or a caller, so no configuration can switch `real` on.

Stage 3 lands C-FENCE-adjacent pieces for **simulation** only. No flag below is True.
"""

from __future__ import annotations

import hashlib
import json
from types import MappingProxyType

# Controls required by a `real` launch. All False until each is implemented and tested.
REAL_REQUIRED_CONTROLS: MappingProxyType[str, bool] = MappingProxyType(
    {
        "C-FENCE": False,
        "C-PROVISION": False,
        "C-REPLAY": False,
        "C-TIME": False,
        "C-READINESS": False,
        "C-PLAN": False,
        "C-BUILDER": False,
        "C-BROKER-RT": False,
        "C-BROKER-VAL": False,
        "C-MOUNTS": False,
        "C-RTDIR": False,
        "C-SECRETS": False,
        "C-APPARMOR": False,
        "C-ROOTLESS": False,
        "C-NET": False,
        "C-EGRESS": False,
        "C-HTTPS-SCOPE": False,
        "C-UDS": False,
        "C-LLMBROKER": False,
        "C-SIDECAR": False,
        "C-IMAGE": False,
        "C-REAPER": False,
        "C-AUDIT": False,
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
