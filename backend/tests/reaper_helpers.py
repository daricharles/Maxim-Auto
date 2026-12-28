"""Fakes and builders for reaper protocol tests. No socket, Docker or host path is touched."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from app.creation_broker.signing import RecordSigner, RecordVerifier
from app.reaper.engine import Reaper, Role
from app.reaper.ledger import Ledger
from app.reaper.models import (
    LABEL_EXECUTION,
    LABEL_INSTALLATION,
    LABEL_OWNER,
    LABEL_RUNTIME,
    OWNER_BROKER,
    SIGNING_DOMAIN,
    DirObservation,
    EntryObservation,
    IntentRequest,
    Resource,
)
from app.reaper.ports import PortUnavailable

EXEC = "11111111-1111-4111-8111-111111111111"
EXEC2 = "99999999-9999-4999-8999-999999999999"
INSTALL = "22222222-2222-4222-8222-222222222222"
ENG = "33333333-3333-4333-8333-333333333333"
BOOT = "boot-1"
NOW_NS = 1_000_000_000
DEADLINE_NS = NOW_NS + 600_000_000_000
H = "a" * 64


class FakeDaemon:
    def __init__(self, engine: str = "daemon-1") -> None:
        self.engine = engine
        self.resources: dict[str, Resource] = {}
        self.unavailable = False
        self.ignore_remove = False
        self.removed: list[str] = []
        self.relabel_on_inspect: dict[str, dict[str, str]] = {}

    def _guard(self) -> None:
        if self.unavailable:
            raise PortUnavailable("down")

    def engine_id(self) -> str:
        self._guard()
        return self.engine

    def list_by_execution(self, execution_id: str) -> list[Resource]:
        self._guard()
        return [r for r in self.resources.values() if r.labels.get(LABEL_EXECUTION) == execution_id]

    def list_all_labeled(self) -> list[Resource]:
        self._guard()
        return [
            r
            for r in self.resources.values()
            if any(k.startswith("cybersentinel.") for k in r.labels)
        ]

    def inspect(self, resource_id: str) -> Resource | None:
        self._guard()
        res = self.resources.get(resource_id)
        if res is not None and resource_id in self.relabel_on_inspect:
            return replace(res, labels=self.relabel_on_inspect[resource_id])
        return res

    def remove(self, resource: Resource) -> None:
        self._guard()
        self.removed.append(resource.id)
        if not self.ignore_remove:
            self.resources.pop(resource.id, None)


class FakeDirs:
    def __init__(self) -> None:
        self.state: dict[str, dict[str, Any]] = {}
        self.unavailable = False
        self.removed_entries: list[str] = []
        self.dir_removals = 0

    def create(self, execution_id: str) -> tuple[int, int]:
        if self.unavailable:
            raise PortUnavailable("dir")
        self.state[execution_id] = {"exists": True, "identity": True, "entries": [], "bound": False}
        return 64769, 1000 + len(self.state)

    def observe(self, execution_id: str) -> DirObservation:
        if self.unavailable:
            raise PortUnavailable("dir")
        d = self.state.get(execution_id)
        if d is None or not d["exists"]:
            return DirObservation(exists=False, sockets_bound=bool(d and d["bound"]))
        return DirObservation(
            exists=True,
            identity_matches=d["identity"],
            entries=tuple(d["entries"]),
            sockets_bound=d["bound"],
        )

    def observe_entries(self, execution_id: str) -> EntryObservation:
        if self.unavailable:
            raise PortUnavailable("dir")
        d = self.state.get(execution_id)
        if d is None or not d["exists"]:
            raise PortUnavailable("dir")
        return EntryObservation(
            identity_matches=d["identity"], entries=tuple(d.get("observed", ()))
        )

    def remove_entry(self, execution_id: str, name: str) -> None:
        d = self.state[execution_id]
        d["entries"] = [e for e in d["entries"] if e[0] != name]
        self.removed_entries.append(name)

    def remove_dir(self, execution_id: str, expect: tuple[int, int] | None = None) -> None:
        self.dir_removals += 1
        self.state[execution_id]["exists"] = False


def intent(execution_id: str = EXEC, **over: Any) -> IntentRequest:
    base: dict[str, Any] = {
        "execution_id": execution_id,
        "installation_id": INSTALL,
        "runtime_kind": "rootless",
        "daemon_id": "daemon-1",
        "engagement_id": ENG,
        "request_hash": H,
        "slot_ids": ("scan", "net"),
        "boot_id": BOOT,
        "started_boot_ns": NOW_NS,
        "deadline_boot_ns": DEADLINE_NS,
        "expected_names": ("cs-net-x", "cs-scan-x"),
    }
    base.update(over)
    return IntentRequest(**base)


def labels(execution_id: str = EXEC, **over: str) -> dict[str, str]:
    base = {
        LABEL_EXECUTION: execution_id,
        LABEL_INSTALLATION: INSTALL,
        LABEL_OWNER: OWNER_BROKER,
        LABEL_RUNTIME: "rootless",
    }
    base.update(over)
    return base


def res(i: int, kind: str = "container", execution_id: str = EXEC, **lab: str) -> Resource:
    return Resource(id=f"{i:064x}", kind=kind, name=f"obj{i}", labels=labels(execution_id, **lab))  # type: ignore[arg-type]


class World:
    def __init__(self, directory: Path) -> None:
        self.signer = RecordSigner.generate(SIGNING_DOMAIN)
        self.verifier = RecordVerifier(self.signer.public_key, SIGNING_DOMAIN)
        self.daemon = FakeDaemon()
        self.dirs = FakeDirs()
        self.ledger = Ledger.open(directory)
        self.directory = directory
        self.reaper = Reaper(
            ledger=self.ledger,
            signer=self.signer,
            installation_id=INSTALL,
            boot_id=BOOT,
            daemon=self.daemon,
            dirs=self.dirs,
            accepted_classes=frozenset({"real"}),
        )

    def register(self, execution_id: str = EXEC, **over: Any) -> Any:
        return self.reaper.register_intent(
            Role.BROKER, intent(execution_id, **over).model_dump_json(), now_boot_ns=NOW_NS
        )

    def populate(self, execution_id: str = EXEC) -> None:
        self.daemon.resources[res(1, "container", execution_id).id] = res(
            1, "container", execution_id
        )
        self.daemon.resources[res(2, "network", execution_id).id] = res(2, "network", execution_id)
        self.dirs.state.setdefault(
            execution_id, {"exists": True, "identity": True, "entries": [], "bound": False}
        )
        self.dirs.state[execution_id]["entries"] = [("proxy.sock", "socket")]
