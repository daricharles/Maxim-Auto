"""Ownership rules (ADR-017 §3, §5): when a resource may be the reaper's to delete."""

from __future__ import annotations

from collections.abc import Mapping

from app.reaper.models import (
    HEX64,
    LABEL_EXECUTION,
    LABEL_INSTALLATION,
    LABEL_OWNER,
    LABEL_RUNTIME,
    OWNER_BROKER,
    DirObservation,
    Resource,
)


def ownership_problem(resource: Resource, intent: Mapping[str, str]) -> str | None:
    """None when every condition holds; otherwise the first failing condition.

    ``intent`` is the reaper's own ledger row. Labels are claims and never enough
    alone: they must also match an intent recorded before the resource existed.
    """
    if not HEX64.match(resource.id):
        return "id_not_full_hex"
    labels = resource.labels
    if labels.get(LABEL_EXECUTION) != intent["execution_id"]:
        return "execution_label_mismatch"
    if labels.get(LABEL_INSTALLATION) != intent["installation_id"]:
        return "installation_mismatch"
    if labels.get(LABEL_OWNER) != OWNER_BROKER:
        return "owner_not_broker"
    if labels.get(LABEL_RUNTIME) != intent["runtime_kind"]:
        return "runtime_kind_mismatch"
    return None


def dir_problem(obs: DirObservation) -> str | None:
    """Reasons the runtime directory must be left alone (§5)."""
    if not obs.exists:
        return None
    if not obs.identity_matches:
        return "runtime_dir_identity_changed"
    if any(kind not in ("socket", "file") for _, kind in obs.entries):
        return "runtime_dir_unexpected_content"
    return None
