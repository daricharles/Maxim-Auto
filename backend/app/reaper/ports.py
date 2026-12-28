"""The only ways the reaper reaches the outside world.

Real implementations (the dedicated-UID forwarder, openat2-based directory
handling) are host work and are not part of this slice. Tests supply fakes.
"""

from __future__ import annotations

from typing import Protocol

from app.reaper.models import (
    DirObservation,
    EntryObservation,
    Resource,
    StagingManifest,
    StagingObservation,
)


class PortUnavailable(Exception):
    """The daemon, forwarder or directory could not be reached."""


class DaemonPort(Protocol):
    def engine_id(self) -> str: ...

    def list_by_execution(self, execution_id: str) -> list[Resource]:
        """Resources whose execution label equals ``execution_id`` (discovery only)."""
        ...

    def list_all_labeled(self) -> list[Resource]:
        """Every resource carrying any ``cybersentinel.*`` label (orphan sweep)."""
        ...

    def inspect(self, resource_id: str) -> Resource | None:
        """None means the daemon reports the object gone (404)."""
        ...

    def remove(self, resource: Resource) -> None: ...


class RuntimeDirPort(Protocol):
    def create(self, execution_id: str) -> tuple[int, int]:
        """Create the per-execution directory; return its (st_dev, st_ino) identity."""
        ...

    def observe(self, execution_id: str) -> DirObservation: ...

    def observe_entries(self, execution_id: str) -> EntryObservation:
        """Type, owner, mode, link count, size and ACL presence of each entry (no link followed)."""
        ...

    def remove_entry(self, execution_id: str, name: str) -> None: ...

    def remove_dir(self, execution_id: str, expect: tuple[int, int] | None = None) -> None:
        """Remove the (empty) directory. ``expect`` names the identity just created, for an intent
        that was never committed; otherwise the ledger's identity must match."""
        ...


class StagingRefused(Exception):
    """A harvest request is refused for a stable reason (cap, name, type); not an outage."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class StagingPort(Protocol):
    """The single owner of output-staging directories (ADR-020 §7.8.2, U-1).

    The reaper creates the directory with the intent, removes it in every cleanup pass whatever
    the outcome, and is the only party that ever reads it back (``manifest``/``read``).
    """

    def create(self, execution_id: str) -> tuple[int, int]:
        """A fresh private (0700, reaper-owned, empty) directory; return its (st_dev, st_ino)."""
        ...

    def observe(self, execution_id: str) -> StagingObservation: ...

    def remove(self, execution_id: str, expect: tuple[int, int] | None = None) -> None:
        """Best effort, never following a link; ``observe`` afterwards tells the truth.

        ``expect`` names the identity to remove when no ledger row grants one (a rollback).
        """
        ...

    def names(self) -> tuple[str, ...]:
        """Execution ids that currently have a staging directory (for the orphan sweep)."""
        ...

    def manifest(self, execution_id: str) -> StagingManifest: ...

    def read(self, execution_id: str, path: str, offset: int, length: int) -> bytes: ...
