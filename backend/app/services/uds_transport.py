"""Per-execution UDS transport manager pairing broker + egress sockets and shim mounts.

Security invariants:
- Starts strictly execution-scoped Unix domain sockets (`broker.sock` + `egress.sock`)
  with zero host TCP listeners, zero LAN exposure, and zero Docker socket access.
- Validates that mounted socket paths belong exclusively to `execution_id`, are real
  Unix sockets (never symlinks), and have non-world-writable permissions (`0o660` by
  default; rejects `0o777` or unexpected symlinks).
- Builds read-only shim mount + per-execution socket mounts for non-root container UIDs.
- Guarantees revocation and removal of both UDS servers and socket files on teardown.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from app.core.exceptions import ValidationAppError
from app.domain.execution_adapters import AdapterMountSpec
from app.services.egress_proxy import ExecutionEgressProxy, TargetEgressScope, UpstreamDialer
from app.services.llm_manager.broker_runtime import (
    BrokerRuntimeService,
    ExecutionBrokerUdsServer,
)

CONTAINER_SHIM_MOUNT_PATH = "/run/cs/uds_loopback_shim.py"
CONTAINER_BROKER_SOCKET_PATH = "/run/cs/broker.sock"
CONTAINER_EGRESS_SOCKET_PATH = "/run/cs/egress.sock"
DEFAULT_CONTAINER_BROKER_PORT = 18081
DEFAULT_CONTAINER_EGRESS_PORT = 18082

SHIM_TEMPLATE_PATH = (
    Path(__file__).resolve().parents[3] / "execution" / "templates" / "uds_loopback_shim.py"
)


@dataclass(frozen=True, slots=True)
class ExecutionUdsTransportHandle:
    """Active per-execution UDS transport endpoints and validated container mount specs."""

    execution_id: str
    broker_socket_host: Path | None
    egress_socket_host: Path | None
    mounts: tuple[AdapterMountSpec, ...]
    container_broker_url: str | None
    container_egress_proxy_url: str | None
    egress_proxy_auth_header: str | None


def validate_host_uds_socket_for_execution(
    socket_path: Path,
    *,
    execution_id: str,
    expected_uid: int | None = None,
) -> None:
    """Verify a host UDS socket is owned by this process/execution, not a symlink, and safe."""
    try:
        parsed = UUID(execution_id)
    except ValueError as exc:
        raise ValidationAppError("execution_id must be a canonical UUID.") from exc
    if str(parsed) != execution_id:
        raise ValidationAppError("execution_id must be a lowercase canonical UUID.")

    if socket_path.is_symlink():
        raise ValidationAppError(f"UDS socket path cannot be a symlink: {socket_path}")
    if not socket_path.exists():
        raise ValidationAppError(f"UDS socket does not exist: {socket_path}")

    st = os.lstat(socket_path)
    if not stat.S_ISSOCK(st.st_mode):
        raise ValidationAppError(f"Path is not a Unix domain socket: {socket_path}")

    # Require socket path to be scoped to this execution_id (full UUID or 16-char short dir).
    parts = socket_path.parts
    if execution_id not in parts and execution_id[:16] not in parts:
        raise ValidationAppError(
            "Refusing to mount UDS socket that is not scoped to this execution_id."
        )

    uid = os.getuid() if expected_uid is None else expected_uid
    if st.st_uid != uid:
        raise ValidationAppError(
            f"UDS socket owner UID mismatch (expected {uid}, got {st.st_uid})."
        )
    mode = stat.S_IMODE(st.st_mode)
    if mode & stat.S_IWOTH:
        raise ValidationAppError(f"UDS socket must not be world-writable (mode={oct(mode)}).")


class ExecutionUdsTransportManager:
    """Manages startup, mount validation, and teardown of per-execution UDS transports."""

    def __init__(
        self,
        *,
        work_dir: Path,
        shim_template_path: Path = SHIM_TEMPLATE_PATH,
        socket_ownership: Callable[[Path], Awaitable[None]] | None = None,
    ) -> None:
        self._work_dir = work_dir.resolve()
        self._shim_template = shim_template_path.resolve()
        # Rootless Docker passes `RootlessUdsChowner.chown_for_container` here.
        self._socket_ownership = socket_ownership
        self._broker_servers: dict[str, ExecutionBrokerUdsServer] = {}
        self._egress_proxies: dict[str, ExecutionEgressProxy] = {}

    async def start_for_execution(
        self,
        *,
        execution_id: str,
        broker_service: BrokerRuntimeService | None = None,
        egress_scope: TargetEgressScope | None = None,
        egress_dialer: UpstreamDialer | None = None,
    ) -> ExecutionUdsTransportHandle:
        """Start requested per-execution UDS servers and return validated container mounts."""
        mounts: list[AdapterMountSpec] = []
        broker_sock: Path | None = None
        egress_sock: Path | None = None
        egress_auth: str | None = None

        try:
            if broker_service is not None:
                broker_srv = ExecutionBrokerUdsServer(
                    service=broker_service,
                    execution_id=execution_id,
                    socket_dir=self._work_dir / "broker_sockets",
                )
                broker_sock = await broker_srv.start()
                self._broker_servers[execution_id] = broker_srv
                validate_host_uds_socket_for_execution(broker_sock, execution_id=execution_id)
                if self._socket_ownership is not None:
                    await self._socket_ownership(broker_sock)
                mounts.append(
                    AdapterMountSpec(
                        host_path=str(broker_sock),
                        container_path=CONTAINER_BROKER_SOCKET_PATH,
                        read_only=True,
                    )
                )

            if egress_scope is not None:
                if egress_scope.execution_id != execution_id:
                    raise ValidationAppError("Egress scope execution_id mismatch.")
                proxy = ExecutionEgressProxy(
                    scope=egress_scope,
                    socket_dir=self._work_dir / "egress_sockets",
                    dialer=egress_dialer,
                )
                egress_sock = await proxy.start()
                self._egress_proxies[execution_id] = proxy
                validate_host_uds_socket_for_execution(egress_sock, execution_id=execution_id)
                if self._socket_ownership is not None:
                    await self._socket_ownership(egress_sock)
                egress_auth = proxy.proxy_auth_header_value
                mounts.append(
                    AdapterMountSpec(
                        host_path=str(egress_sock),
                        container_path=CONTAINER_EGRESS_SOCKET_PATH,
                        read_only=True,
                    )
                )

            if mounts and self._shim_template.is_file():
                mounts.append(
                    AdapterMountSpec(
                        host_path=str(self._shim_template),
                        container_path=CONTAINER_SHIM_MOUNT_PATH,
                        read_only=True,
                    )
                )

            return ExecutionUdsTransportHandle(
                execution_id=execution_id,
                broker_socket_host=broker_sock,
                egress_socket_host=egress_sock,
                mounts=tuple(mounts),
                container_broker_url=(
                    f"http://127.0.0.1:{DEFAULT_CONTAINER_BROKER_PORT}"
                    if broker_sock is not None
                    else None
                ),
                container_egress_proxy_url=(
                    f"http://127.0.0.1:{DEFAULT_CONTAINER_EGRESS_PORT}"
                    if egress_sock is not None
                    else None
                ),
                egress_proxy_auth_header=egress_auth,
            )
        except BaseException:
            await self.stop_for_execution(execution_id)
            raise

    def revoke_execution(self, execution_id: str) -> None:
        """Immediately revoke in-memory egress proxy and broker access for `execution_id`."""
        proxy = self._egress_proxies.get(execution_id)
        if proxy is not None:
            proxy.revoke()
        broker_srv = self._broker_servers.get(execution_id)
        if broker_srv is not None:
            broker_srv.revoke()

    async def stop_for_execution(self, execution_id: str) -> None:
        """Stop UDS servers, revoke credentials, and unlink sockets for `execution_id`."""
        broker_srv = self._broker_servers.pop(execution_id, None)
        if broker_srv is not None:
            await broker_srv.stop()
        proxy = self._egress_proxies.pop(execution_id, None)
        if proxy is not None:
            await proxy.stop()
