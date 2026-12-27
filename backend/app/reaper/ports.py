"""The only ways the reaper reaches the outside world.

Real implementations (the dedicated-UID forwarder, openat2-based directory
handling) are host work and are not part of this slice. Tests supply fakes.
"""

from __future__ import annotations

from typing import Protocol

from app.reaper.models import DirObservation, EntryObservation, Resource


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

    def remove_dir(self, execution_id: str) -> None: ...
