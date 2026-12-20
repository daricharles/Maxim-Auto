"""Assessment-scoped, short-lived Temporal sidecar manager for Shannon (Milestone 3).

Security invariants (pinned Shannon commit `ccd96a286f635c6d1d7ccab1e353f7146ed81fc0`):
- Temporal (`temporalio/temporal:1.10.1`) runs strictly as a short-lived, per-execution
  internal sidecar container (`cs-temporal-<execution_id>`).
- ZERO host-published ports (`-p` / `--publish` are never used).
- Attached strictly to a dedicated `--internal` Docker network (`cs-internal-<execution_id>`).
- Enforces non-root UID, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`,
  read-only root filesystem with bounded ephemeral tmpfs for `/home/temporal`, and
  strict CPU/memory/PID/startup/shutdown bounds.
- Health check (`temporal operator cluster health --address localhost:7233`) MUST pass
  before the Shannon worker is permitted to launch.
- Cancellation or completion reliably tears down the sidecar container and isolated
  network and returns an independently verifiable cleanup receipt.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from app.core.exceptions import ValidationAppError
from app.services.docker_endpoint import DockerEndpoint, rootful_endpoint
from app.services.network_policy import (
    DockerNetworkPolicyManager,
    ExecutionNetworkMode,
    ExecutionNetworkPolicy,
    ProvisionedExecutionNetwork,
)

TEMPORAL_SIDECAR_IMAGE = "temporalio/temporal:1.10.1"
TEMPORAL_INTERNAL_PORT = 7233
_SAFE_SIDECAR_NAME_RE = re.compile(r"^cs-temporal-[0-9a-f\-]{36}$")


class SidecarLifecycleStatus(StrEnum):
    """Independent lifecycle state of a Temporal sidecar service."""

    NOT_STARTED = "not_started"
    STARTING = "starting"
    HEALTHY = "healthy"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class TemporalSidecarConfig:
    """Bounded configuration for an execution-scoped Temporal sidecar."""

    execution_id: str
    image: str = TEMPORAL_SIDECAR_IMAGE
    startup_timeout_seconds: float = 30.0
    health_poll_interval_seconds: float = 1.0
    shutdown_timeout_seconds: float = 10.0
    cpu_quota: float = 1.0
    memory_mb: int = 512
    pids_limit: int = 128
    tmpfs_mb: int = 64

    def __post_init__(self) -> None:
        try:
            parsed = UUID(self.execution_id)
        except ValueError as exc:
            raise ValidationAppError(
                "Temporal sidecar execution_id must be canonical UUID."
            ) from exc
        if str(parsed) != self.execution_id:
            raise ValidationAppError("Temporal sidecar execution_id must be lowercase UUID.")
        if self.startup_timeout_seconds <= 0 or self.startup_timeout_seconds > 120:
            raise ValidationAppError("startup_timeout_seconds must be within (0, 120].")
        if self.shutdown_timeout_seconds <= 0 or self.shutdown_timeout_seconds > 30:
            raise ValidationAppError("shutdown_timeout_seconds must be within (0, 30].")
        if self.memory_mb < 128 or self.memory_mb > 2048:
            raise ValidationAppError("Temporal sidecar memory_mb must be within [128, 2048].")

    @property
    def container_name(self) -> str:
        name = f"cs-temporal-{self.execution_id}"
        if not _SAFE_SIDECAR_NAME_RE.match(name):
            raise ValidationAppError("Invalid Temporal sidecar container name.")
        return name

    @property
    def internal_address(self) -> str:
        return f"{self.container_name}:{TEMPORAL_INTERNAL_PORT}"


@dataclass(frozen=True, slots=True)
class TemporalSidecarHandle:
    """Tracked runtime handle for an active or stopped Temporal sidecar."""

    execution_id: str
    container_name: str
    container_id: str | None
    network: ProvisionedExecutionNetwork
    internal_address: str
    status: SidecarLifecycleStatus
    started_at: datetime | None = None
    healthy_at: datetime | None = None
    stopped_at: datetime | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class TemporalSidecarCleanupReceipt:
    """Independently verifiable cleanup receipt for a Temporal sidecar and its network."""

    execution_id: str
    container_name: str
    container_removed: bool
    network_removed: bool
    verified: bool
    verified_at: datetime
    detail: str


class SidecarDockerProtocol(Protocol):
    """Protocol for starting, health-checking, stopping, and inspecting sidecar containers."""

    async def run_detached(self, argv: Sequence[str], *, timeout_seconds: float) -> str: ...

    async def exec_healthcheck(
        self, container_name: str, *, timeout_seconds: float
    ) -> tuple[bool, str]: ...

    async def stop_and_remove(self, container_name: str, *, timeout_seconds: float) -> None: ...

    async def container_exists(self, container_name: str) -> bool: ...


def build_temporal_sidecar_argv(
    config: TemporalSidecarConfig,
    *,
    network_name: str,
) -> list[str]:
    """Build hardened `docker run -d` argv for Temporal with zero host ports."""
    return [
        "docker",
        "run",
        "-d",
        "--pull=never",
        "--name",
        config.container_name,
        "--label",
        f"cybersentinel.execution_id={config.execution_id}",
        "--label",
        "cybersentinel.role=temporal_sidecar",
        "--user",
        "1000:1000",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--ipc=private",
        "--network",
        network_name,
        "--tmpfs",
        f"/home/temporal:rw,noexec,nosuid,size={config.tmpfs_mb}m",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108 - bounded container tmpfs
        "--cpus",
        str(config.cpu_quota),
        "--memory",
        f"{config.memory_mb}m",
        "--memory-swap",
        f"{config.memory_mb}m",
        "--pids-limit",
        str(config.pids_limit),
        config.image,
        "server",
        "start-dev",
        "--db-filename",
        "/home/temporal/temporal.db",
        "--ip",
        "0.0.0.0",  # noqa: S104 - container-internal interface on --internal network, zero host ports
    ]


class DockerCliSidecarRuntime:
    """Real Docker CLI implementation of `SidecarDockerProtocol` (no shell)."""

    def __init__(self, *, endpoint: DockerEndpoint | None = None) -> None:
        self._endpoint = endpoint or rootful_endpoint()

    async def _exec(self, args: Sequence[str], max_seconds: float) -> tuple[int, str, str]:
        # `args` is Docker CLI arguments only; the endpoint supplies binary and daemon.
        proc = await asyncio.create_subprocess_exec(
            *self._endpoint.command(*args),
            env=self._endpoint.env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=max_seconds)
        return (
            proc.returncode or 0,
            out_b.decode("utf-8", errors="replace").strip(),
            err_b.decode("utf-8", errors="replace").strip(),
        )

    async def run_detached(self, argv: Sequence[str], *, timeout_seconds: float) -> str:
        cmd = list(argv[1:]) if argv and argv[0] == "docker" else list(argv)
        rc, out, err = await self._exec(cmd, max_seconds=timeout_seconds)
        if rc != 0 or not out:
            raise RuntimeError(f"Failed to start Temporal sidecar: {err}")
        return out.splitlines()[0].strip()

    async def exec_healthcheck(
        self, container_name: str, *, timeout_seconds: float
    ) -> tuple[bool, str]:
        rc, out, err = await self._exec(
            [
                "exec",
                container_name,
                "temporal",
                "operator",
                "cluster",
                "health",
                "--address",
                f"localhost:{TEMPORAL_INTERNAL_PORT}",
            ],
            max_seconds=timeout_seconds,
        )
        return (rc == 0, out or err)

    async def stop_and_remove(self, container_name: str, *, timeout_seconds: float) -> None:
        await self._exec(
            ["rm", "-f", container_name],
            max_seconds=timeout_seconds,
        )

    async def container_exists(self, container_name: str) -> bool:
        rc, _, _ = await self._exec(["inspect", container_name], max_seconds=5.0)
        return rc == 0


class TemporalSidecarManager:
    """Manages startup, health verification, and guaranteed teardown of Temporal sidecars."""

    def __init__(
        self,
        *,
        network_manager: DockerNetworkPolicyManager,
        docker_runtime: SidecarDockerProtocol,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._network_manager = network_manager
        self._docker = docker_runtime
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    async def start_and_wait_healthy(
        self,
        config: TemporalSidecarConfig,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> TemporalSidecarHandle:
        """Provision isolated internal network, start Temporal, and wait for healthcheck."""
        policy = ExecutionNetworkPolicy(
            execution_id=config.execution_id,
            mode=ExecutionNetworkMode.INTERNAL_ONLY,
            # Strictly between this execution's worker and its own Temporal sidecar.
            enable_icc=True,
        )
        network = await self._network_manager.provision(policy)
        started_at = self._now_fn().astimezone(UTC)
        argv = build_temporal_sidecar_argv(config, network_name=network.network_name)

        container_id: str | None = None
        try:
            container_id = await self._docker.run_detached(
                argv, timeout_seconds=min(15.0, config.startup_timeout_seconds)
            )
            deadline = asyncio.get_running_loop().time() + config.startup_timeout_seconds
            last_detail = "Health check did not succeed before startup timeout."

            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise asyncio.CancelledError("Temporal sidecar startup cancelled.")

                ok, detail = await self._docker.exec_healthcheck(
                    config.container_name, timeout_seconds=5.0
                )
                if ok:
                    return TemporalSidecarHandle(
                        execution_id=config.execution_id,
                        container_name=config.container_name,
                        container_id=container_id,
                        network=network,
                        internal_address=config.internal_address,
                        status=SidecarLifecycleStatus.HEALTHY,
                        started_at=started_at,
                        healthy_at=self._now_fn().astimezone(UTC),
                    )
                last_detail = detail or last_detail
                if asyncio.get_running_loop().time() >= deadline:
                    raise TimeoutError(
                        f"Temporal sidecar failed to become healthy within "
                        f"{config.startup_timeout_seconds}s: {last_detail}"
                    )
                await asyncio.sleep(config.health_poll_interval_seconds)
        except BaseException:
            # Fail closed: tear down container and isolated network on any startup error.
            await self._docker.stop_and_remove(
                config.container_name, timeout_seconds=config.shutdown_timeout_seconds
            )
            await self._network_manager.teardown(network)
            raise

    async def teardown(
        self,
        handle: TemporalSidecarHandle,
        *,
        shutdown_timeout_seconds: float = 10.0,
    ) -> TemporalSidecarCleanupReceipt:
        """Stop/remove sidecar container and internal network, verifying complete removal."""
        await self._docker.stop_and_remove(
            handle.container_name, timeout_seconds=shutdown_timeout_seconds
        )
        container_removed = not await self._docker.container_exists(handle.container_name)
        network_removed = await self._network_manager.teardown(handle.network)
        verified = container_removed and network_removed
        detail = (
            "Temporal sidecar container and isolated internal network verified removed."
            if verified
            else (
                f"Incomplete Temporal sidecar cleanup "
                f"(container_removed={container_removed}, network_removed={network_removed})."
            )
        )
        return TemporalSidecarCleanupReceipt(
            execution_id=handle.execution_id,
            container_name=handle.container_name,
            container_removed=container_removed,
            network_removed=network_removed,
            verified=verified,
            verified_at=self._now_fn().astimezone(UTC),
            detail=detail,
        )
