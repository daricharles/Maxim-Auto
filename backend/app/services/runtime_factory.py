"""The one place that binds Docker services to the startup-selected daemon."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from app.domain.runtime import RuntimeBinding, RuntimeKind
from app.services.docker_endpoint import (
    DockerEndpoint,
    RuntimeUnavailableError,
    rootful_endpoint,
    rootless_endpoint,
)
from app.services.docker_runtime import DockerCliRuntime, RootlessDockerCliRuntime
from app.services.environment_manager.docker_builder import IsolatedDockerBuilder
from app.services.network_policy import DockerCliNetworkRuntime
from app.services.temporal_sidecar import DockerCliSidecarRuntime


class ContainerRuntimeFactory:
    """Supplies runtime, network, sidecar and builder services with explicit endpoints.

    `selected` is fixed for the life of the process and is used for new work. Recovery
    may ask for the other kind to reach resources an earlier execution created.
    """

    def __init__(
        self,
        selected: RuntimeKind,
        *,
        endpoints: dict[RuntimeKind, DockerEndpoint] | None = None,
        rootless_identity: Callable[[], Awaitable[str]] | None = None,
    ) -> None:
        self._selected = selected
        # ADR-020 §36: the broker-verified identity of the rootless daemon. When set, a rootless
        # binding never consults the backend's own socket.
        self._rootless_identity = rootless_identity
        self._endpoints = endpoints or {
            RuntimeKind.ROOTFUL: rootful_endpoint(),
            RuntimeKind.ROOTLESS: rootless_endpoint(),
        }

    @property
    def selected(self) -> RuntimeKind:
        return self._selected

    def endpoint(self, kind: RuntimeKind | None = None) -> DockerEndpoint:
        return self._endpoints[kind or self._selected]

    def runtime(self, kind: RuntimeKind | None = None) -> DockerCliRuntime:
        endpoint = self.endpoint(kind)
        if endpoint.kind is RuntimeKind.ROOTLESS:
            return RootlessDockerCliRuntime(endpoint=endpoint)
        return DockerCliRuntime(endpoint=endpoint)

    def network_runtime(self) -> DockerCliNetworkRuntime:
        return DockerCliNetworkRuntime(endpoint=self.endpoint())

    def sidecar_runtime(self) -> DockerCliSidecarRuntime:
        return DockerCliSidecarRuntime(endpoint=self.endpoint())

    def builder(self, *, allow_rootful_constrained_build: bool) -> IsolatedDockerBuilder:
        return IsolatedDockerBuilder(
            endpoint=self.endpoint(),
            allow_rootful_constrained_build=allow_rootful_constrained_build,
        )

    async def binding(self) -> RuntimeBinding:
        """What a new execution is frozen to; `daemon_id` is None if it cannot be read."""
        try:
            if self._selected is RuntimeKind.ROOTLESS and self._rootless_identity is not None:
                daemon_id: str | None = await self._rootless_identity()
            else:
                daemon_id = await self.endpoint().verify()
        except RuntimeUnavailableError:
            daemon_id = None
        return RuntimeBinding(self._selected, daemon_id)

    async def availability(self) -> tuple[bool, str]:
        try:
            await self.endpoint().verify()
        except RuntimeUnavailableError as exc:
            return False, str(exc)
        return True, f"{self._selected.value.capitalize()} Docker daemon is available."
