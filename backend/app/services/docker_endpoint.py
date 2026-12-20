"""Explicit Docker daemon endpoints.

Every Docker CLI call names its daemon socket with `--host` and runs without
`DOCKER_*` variables, so neither `DOCKER_HOST` nor the CLI's current context can
redirect an operation to another daemon.
"""

from __future__ import annotations

import asyncio
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from app.domain.runtime import RuntimeKind

ROOTFUL_SOCKET = Path("/var/run/docker.sock")


_DAEMON_ID_RE = re.compile(r"[A-Za-z0-9:\-]{8,128}")


class RuntimeUnavailableError(RuntimeError):
    """Raised when the Docker daemon, binary, or approved image is unavailable."""


@dataclass(frozen=True, slots=True)
class DockerEndpoint:
    """One local daemon socket and the identity it is expected to report."""

    kind: RuntimeKind
    socket_path: Path
    docker_binary: str = "docker"

    def command(self, *args: str) -> list[str]:
        return [self.docker_binary, "--host", f"unix://{self.socket_path}", *args]

    def env(self) -> dict[str, str]:
        return {k: v for k, v in os.environ.items() if not k.startswith("DOCKER_")}

    async def verify(self) -> str:
        """Return the engine ID, failing closed unless this is the expected kind of daemon.

        The ID is persisted by the engine in its data root, so it survives restarts and
        changes if the daemon behind this socket is a different installation.
        """
        name = f"{self.kind.value.capitalize()} Docker daemon"
        try:
            st = os.stat(self.socket_path)
        except OSError as exc:
            raise RuntimeUnavailableError(f"{name} socket is not accessible.") from exc
        if not stat.S_ISSOCK(st.st_mode):
            raise RuntimeUnavailableError(f"{name} endpoint is not a Unix socket.")
        if self.kind is RuntimeKind.ROOTLESS and st.st_uid != os.getuid():
            raise RuntimeUnavailableError(f"{name} socket is not owned by this user.")
        try:
            proc = await asyncio.create_subprocess_exec(
                *self.command("info", "--format", "{{.ID}}|{{.SecurityOptions}}"),
                env=self.env(),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError, TimeoutError) as exc:
            raise RuntimeUnavailableError(f"{name} or CLI is unavailable.") from exc
        if proc.returncode != 0 or not stdout.strip():
            detail = stderr.decode("utf-8", errors="replace").strip()[:300]
            raise RuntimeUnavailableError(f"{name} is unavailable: {detail}")
        daemon_id, _, options = stdout.decode("utf-8", errors="replace").strip().partition("|")
        is_rootless = "name=rootless" in options
        if is_rootless != (self.kind is RuntimeKind.ROOTLESS):
            raise RuntimeUnavailableError(
                f"{name} endpoint reports the wrong privilege mode; refusing to use it."
            )
        if not _DAEMON_ID_RE.fullmatch(daemon_id):
            raise RuntimeUnavailableError(f"{name} did not report a usable engine ID.")
        return daemon_id


def rootful_endpoint(docker_binary: str = "docker") -> DockerEndpoint:
    return DockerEndpoint(RuntimeKind.ROOTFUL, ROOTFUL_SOCKET, docker_binary)


def rootless_endpoint(docker_binary: str = "docker") -> DockerEndpoint:
    socket_path = Path(f"/run/user/{os.getuid()}/docker.sock")
    return DockerEndpoint(RuntimeKind.ROOTLESS, socket_path, docker_binary)
