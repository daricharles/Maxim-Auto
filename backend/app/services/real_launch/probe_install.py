"""Installs the first real tool (planner and run supervisor) from configuration (ADR-020 §22.11).

Nothing here is on by default. With no ``http_probe`` section in the real-launch configuration, or
with no fenced launch service at all, :func:`install_http_probe` changes nothing: the hand-off then
refuses with ``real_adapter_planner_missing`` / ``real_supervisor_missing`` before it touches any
state. Installing the seams grants nothing either: a launch still needs the prelaunch decision,
every ``REAL_REQUIRED_CONTROLS`` flag, an engagement that permits ``real`` and ``"real"`` in the
reaper's ``accepted_classes``. This module sets none of those.

Two honest limits are written down here rather than hidden:

* The backend has no daemon access in ``real``, so the planner's "observed digest" is the
  configured one. The creation broker verifies the image against its own approved list when it
  provisions; that, not this check, is the real digest gate.
* The pinned target set is this adapter's definition: the sorted list of the one ``ip:port``
  destination the plan names, hashed with the broker's canonical hashing. The network layer's
  rules must pin the same destination; Session G confirms that on the host.
"""

from __future__ import annotations

import logging
import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.creation_broker.canonical import sha256_hex
from app.db.models.engagement import TargetModel
from app.db.models.execution import AssessmentExecutionModel
from app.domain.scanners import ParsedScannerOutput
from app.services.real_launch.factory import (
    FencedLaunchService,
    HttpProbeConfig,
    RealLaunchConfigError,
)
from app.services.real_launch.http_probe import (
    ApprovedProbeImage,
    HttpProbePlanner,
    interpret_harvest,
)
from app.services.real_launch.nuclei import REQUIRED_UMASK, PlannedTarget
from app.services.real_launch.supervisor import HarvestingSupervisor

log = logging.getLogger(__name__)


def check_harvest_dir(path: Path) -> None:
    """A private directory the backend owns: absolute, not a link, not group/other accessible."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise RealLaunchConfigError("http_probe.harvest_dir does not exist") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise RealLaunchConfigError("http_probe.harvest_dir must be a real directory")
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise RealLaunchConfigError("http_probe.harvest_dir must be private to the backend (0700)")


def pinned_set_hash(url: str) -> str:
    """Hash of the single ``ip:port`` destination a probe plan names."""
    parts = urlsplit(url)
    return sha256_hex([f"{parts.hostname}:{parts.port}"])


class DbTargetSource:
    """The execution's own target row, if it is a ``url`` target. The policy layer already decided
    whether the target is authorized; this only reads it back for the plan."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def __call__(self, execution_id: str) -> PlannedTarget | None:
        async with self._sessions() as session:
            execution = await session.get(AssessmentExecutionModel, execution_id)
            if execution is None:
                return None
            target = await session.get(TargetModel, execution.target_id)
        if target is None or target.target_type != "url":
            return None
        return PlannedTarget(target.value, pinned_set_hash(target.value))


class _LateRecorder:
    """The worker exists only after startup; resolve it when a run is recorded."""

    def __init__(self, worker: Callable[[], Any]) -> None:
        self._worker = worker

    async def complete_real_run(
        self, execution_id: str, *, parsed: ParsedScannerOutput, raw: bytes
    ) -> object | None:
        result: object | None = await self._worker().complete_real_run(
            execution_id, parsed=parsed, raw=raw
        )
        return result

    async def fail_real_run(
        self, execution_id: str, *, reason: str, reason_codes: list[str]
    ) -> object:
        return await self._worker().fail_real_run(
            execution_id, reason=reason, reason_codes=reason_codes
        )


def install_http_probe(
    state: Any,
    cfg: HttpProbeConfig | None,
    *,
    service: FencedLaunchService | None,
    sessions: async_sessionmaker[AsyncSession],
    worker: Callable[[], Any],
) -> bool:
    """Set the planner and supervisor seams on ``state``; ``False`` means nothing was touched."""
    if cfg is None or service is None:
        return False
    check_harvest_dir(cfg.harvest_dir)
    image = ApprovedProbeImage(image_digest=cfg.image_digest, entrypoint_umask=REQUIRED_UMASK)

    async def observed(_image: ApprovedProbeImage) -> str | None:
        return cfg.image_digest  # see the module note: the broker verifies the real digest

    planner = HttpProbePlanner(DbTargetSource(sessions), observed, approved=(image,))
    state.real_launch_planner = planner
    state.real_run_supervisor = HarvestingSupervisor(
        observer=service.reaper,
        finisher=service,
        recorder=_LateRecorder(worker),
        interpret=interpret_harvest(planner.planned_urls.get),
        harvest_root=cfg.harvest_dir,
        on_end=None if service.egress is None else service.egress.teardown,
        attest=None if service.attester is None else service.attester.attest,
    )
    log.info("real_http_probe_installed")
    return True
