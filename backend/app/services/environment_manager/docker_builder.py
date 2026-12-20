"""Controlled, disposable Docker environment builder and validator (Milestone 2).

Security invariants:
- Evaluates the actual host Docker daemon trust boundary (`docker info --format ...`)
  to detect rootless vs. rootful Docker.
- Fails closed on a rootful Docker daemon by default (`ROOTLESS_BUILDER_REQUIRED`)
  unless `allow_rootful_constrained_build=True` is explicitly configured by the operator.
- Inspects Dockerfiles BEFORE building and rejects prohibited directives (`--mount=type=ssh`,
  `--mount=type=secret`, `/var/run/docker.sock`, `privileged`).
- Extracts `FROM` base images and flags unpinned mutable tags (`:latest` or missing `@sha256:`).
- Builds strictly via shell-free `asyncio.create_subprocess_exec` with `--no-cache`,
  `--network=none` (default), `--memory`, zero host mounts, zero host secrets, and
  wall-clock timeout + cancellation.
- Records immutable `sha256` image digest, validates image metadata (non-root user,
  no Docker socket volume), runs a bounded `--network=none --read-only --cap-drop=ALL`
  health check, and verifies cleanup of temporary containers on success/failure/cancel.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from app.domain.environments import BuilderIsolationMode
from app.services.docker_endpoint import (
    DockerEndpoint,
    RuntimeUnavailableError,
    rootful_endpoint,
)
from app.services.llm_manager.secret_store import redact_secrets

_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", re.I)
_SHA256_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")

DEFAULT_BUILD_TIMEOUT_SECONDS = 300.0
DEFAULT_HEALTHCHECK_TIMEOUT_SECONDS = 15.0
MAX_BUILD_LOG_EXCERPT_CHARS = 8000


@dataclass(frozen=True, slots=True)
class DockerfileInspection:
    """Static safety and base-image pinning inspection of a repository Dockerfile."""

    dockerfile_relpath: str
    base_images: tuple[str, ...]
    mutable_dependency_risks: tuple[str, ...]
    blocking_findings: tuple[str, ...]


def _join_dockerfile_continuations(text: str) -> list[str]:
    """Normalize Dockerfile backslash continuations so multi-line directives cannot hide."""
    logical_lines: list[str] = []
    buf = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            if stripped.lower().startswith("# syntax="):
                logical_lines.append(stripped)
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical_lines.append(buf.strip())
            buf = ""
    if buf.strip():
        logical_lines.append(buf.strip())
    return logical_lines


def inspect_dockerfile(
    repo_path: Path, dockerfile_relpath: str = "Dockerfile"
) -> DockerfileInspection:
    """Defense-in-depth static inspection of a Dockerfile (never a sole security boundary)."""
    full_path = (repo_path / dockerfile_relpath).resolve()
    full_path.relative_to(repo_path.resolve())
    text = full_path.read_text(encoding="utf-8", errors="replace")

    base_images: list[str] = []
    mutable_risks: list[str] = []
    blocking: list[str] = []

    for stripped in _join_dockerfile_continuations(text):
        lower = stripped.lower()
        if lower.startswith("# syntax="):
            blocking.append(
                "Dockerfile specifies an external BuildKit '# syntax=' frontend "
                "(arbitrary build frontend execution is prohibited)."
            )
            continue
        m = _FROM_RE.match(stripped)
        if m:
            img = m.group(1)
            if img.lower() != "scratch":
                base_images.append(img)
                if "@sha256:" not in img:
                    mutable_risks.append(
                        f"Base image '{img}' is not pinned to an immutable @sha256 digest."
                    )
                if img.endswith(":latest") or ":" not in img:
                    mutable_risks.append(
                        f"Base image '{img}' uses a mutable tag or implicit latest."
                    )
        if "/var/run/docker.sock" in lower or "docker.sock" in lower:
            blocking.append("Dockerfile references prohibited docker.sock.")
        if "--mount=" in lower and (
            "type=ssh" in lower or "type=secret" in lower or "type=bind" in lower
        ):
            blocking.append("Dockerfile requests host SSH/secret/bind build mounts (prohibited).")
        if "privileged" in lower and "true" in lower:
            blocking.append("Dockerfile references privileged execution (prohibited).")
        if "--security=insecure" in lower:
            blocking.append("Dockerfile requests BuildKit --security=insecure (prohibited).")
        if lower.startswith("add ") and ("http://" in lower or "https://" in lower):
            mutable_risks.append(
                "Dockerfile uses remote 'ADD http(s)://...' (unpinned remote fetch)."
            )

    return DockerfileInspection(
        dockerfile_relpath=dockerfile_relpath,
        base_images=tuple(base_images),
        mutable_dependency_risks=tuple(mutable_risks),
        blocking_findings=tuple(blocking),
    )


@dataclass(frozen=True, slots=True)
class DockerBuildOutcome:
    """Structured outcome of a controlled disposable image build + validation."""

    succeeded: bool
    builder_isolation_mode: BuilderIsolationMode
    image_ref: str | None
    image_digest: str | None
    health_check_passed: bool
    health_check_detail: str
    cleanup_verified: bool
    logs_excerpt: str
    error_message: str | None = None
    cancelled: bool = False
    # A killed build may continue inside the daemon.
    daemon_build_unverified: bool = False


class EnvironmentBuilderProtocol(Protocol):
    async def detect_isolation_mode(self) -> tuple[BuilderIsolationMode, str]: ...

    async def build_and_validate(
        self,
        *,
        env_id: str,
        tool_id: str,
        repo_path: Path,
        dockerfile_relpath: str,
        build_network: str = "none",
        timeout_seconds: float = DEFAULT_BUILD_TIMEOUT_SECONDS,
        cancel_event: asyncio.Event | None = None,
    ) -> DockerBuildOutcome: ...


class IsolatedDockerBuilder:
    """Shell-free, resource-bounded Docker builder with rootless trust-boundary enforcement."""

    def __init__(
        self,
        *,
        endpoint: DockerEndpoint | None = None,
        allow_rootful_constrained_build: bool = False,
        memory_limit: str = "1024m",
        cpu_limit: str = "2.0",
    ) -> None:
        self._endpoint = endpoint or rootful_endpoint()
        self._allow_rootful = allow_rootful_constrained_build
        self._memory_limit = memory_limit
        self._cpu_limit = cpu_limit

    async def detect_isolation_mode(self) -> tuple[BuilderIsolationMode, str]:
        try:
            await self._endpoint.verify()
        except RuntimeUnavailableError as exc:
            return BuilderIsolationMode.UNAVAILABLE, str(exc)
        try:
            proc = await asyncio.create_subprocess_exec(
                *self._endpoint.command("info", "--format", "{{json .SecurityOptions}}"),
                env=self._endpoint.env(),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError, TimeoutError):
            return (
                BuilderIsolationMode.UNAVAILABLE,
                "Docker daemon or CLI is unavailable on this host.",
            )

        if proc.returncode != 0:
            err = stderr.decode("utf-8", errors="replace").strip()[:200]
            return BuilderIsolationMode.UNAVAILABLE, f"Docker daemon unavailable: {err}"

        raw = stdout.decode("utf-8", errors="replace").lower()
        if "rootless" in raw:
            return (
                BuilderIsolationMode.ROOTLESS_DOCKER,
                "Host Docker daemon runs in rootless mode with seccomp/AppArmor.",
            )
        if self._allow_rootful:
            return (
                BuilderIsolationMode.ROOTFUL_DOCKER_CONSTRAINED,
                (
                    "HIGH-RISK DEV/TEST EXCEPTION ACTIVE: Host Docker daemon is rootful. "
                    "Constrained rootful builds do NOT provide isolation equivalent to "
                    "rootless Docker/BuildKit; use only for operator-reviewed dev/testing."
                ),
            )
        return (
            BuilderIsolationMode.ROOTFUL_DOCKER_CONSTRAINED,
            (
                "ROOTLESS_BUILDER_REQUIRED: Host Docker daemon is rootful (non-rootless). "
                "Rootless Docker/BuildKit is the supported route for untrusted repositories; "
                "preparation fails closed by default."
            ),
        )

    async def build_and_validate(
        self,
        *,
        env_id: str,
        tool_id: str,
        repo_path: Path,
        dockerfile_relpath: str,
        build_network: str = "none",
        timeout_seconds: float = DEFAULT_BUILD_TIMEOUT_SECONDS,
        cancel_event: asyncio.Event | None = None,
    ) -> DockerBuildOutcome:
        mode, mode_note = await self.detect_isolation_mode()
        if mode is BuilderIsolationMode.UNAVAILABLE:
            return DockerBuildOutcome(
                succeeded=False,
                builder_isolation_mode=mode,
                image_ref=None,
                image_digest=None,
                health_check_passed=False,
                health_check_detail=mode_note,
                cleanup_verified=True,
                logs_excerpt="",
                error_message=mode_note,
            )
        if mode is BuilderIsolationMode.ROOTFUL_DOCKER_CONSTRAINED and not self._allow_rootful:
            return DockerBuildOutcome(
                succeeded=False,
                builder_isolation_mode=mode,
                image_ref=None,
                image_digest=None,
                health_check_passed=False,
                health_check_detail=mode_note,
                cleanup_verified=True,
                logs_excerpt="",
                error_message=mode_note,
            )
        if build_network not in {"none"}:
            return DockerBuildOutcome(
                succeeded=False,
                builder_isolation_mode=mode,
                image_ref=None,
                image_digest=None,
                health_check_passed=False,
                health_check_detail="Unsupported build network mode.",
                cleanup_verified=True,
                logs_excerpt="",
                error_message="Only isolated build_network='none' is permitted by default.",
            )

        image_tag = f"cybersentinel-tool-{tool_id[:8]}:{env_id[:8]}"
        probe_container = f"cs-env-probe-{env_id}"
        resolved_repo = await asyncio.to_thread(repo_path.resolve)
        dockerfile_full = await asyncio.to_thread((resolved_repo / dockerfile_relpath).resolve)

        build_argv = [
            "build",
            "--no-cache",
            "--network",
            build_network,
            "--memory",
            self._memory_limit,
            "--label",
            f"cybersentinel.tool_id={tool_id}",
            "--label",
            f"cybersentinel.env_id={env_id}",
            "-f",
            str(dockerfile_full),
            "-t",
            image_tag,
            str(resolved_repo),
        ]

        cancelled_before_start = cancel_event is not None and cancel_event.is_set()
        rc, out, err, cancelled, timed_out = await self._run_bounded(
            build_argv,
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
        )
        logs = redact_secrets((out + "\n" + err).strip())[-MAX_BUILD_LOG_EXCERPT_CHARS:]

        if cancelled or timed_out or rc != 0:
            cleanup_ok = await self._cleanup_probe_and_image(probe_container, image_tag)
            reason = (
                "Environment build cancelled by operator."
                if cancelled
                else (
                    f"Environment build timed out after {int(timeout_seconds)}s."
                    if timed_out
                    else f"Docker build failed with exit code {rc}."
                )
            )
            return DockerBuildOutcome(
                succeeded=False,
                builder_isolation_mode=mode,
                image_ref=None,
                image_digest=None,
                health_check_passed=False,
                health_check_detail=reason,
                cleanup_verified=cleanup_ok,
                logs_excerpt=logs,
                error_message=reason,
                cancelled=cancelled,
                daemon_build_unverified=cancelled and not cancelled_before_start,
            )

        # Inspect immutable image digest and validate image config metadata
        digest, meta_err = await self._inspect_image_metadata(image_tag)
        if digest is None or meta_err is not None:
            cleanup_ok = await self._cleanup_probe_and_image(probe_container, image_tag)
            return DockerBuildOutcome(
                succeeded=False,
                builder_isolation_mode=mode,
                image_ref=image_tag,
                image_digest=digest,
                health_check_passed=False,
                health_check_detail=meta_err or "Failed to verify immutable image digest.",
                cleanup_verified=cleanup_ok,
                logs_excerpt=logs,
                error_message=meta_err or "Image metadata validation failed.",
            )

        # Non-network, read-only, cap-dropped startup validation probe (never scans any target!)
        probe_argv = [
            "run",
            "--pull=never",
            "--name",
            probe_container,
            "--label",
            f"cybersentinel.env_id={env_id}",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--ipc=private",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=16m",  # noqa: S108 - isolated container tmpfs
            "--memory",
            "128m",
            "--memory-swap",
            "128m",
            "--pids-limit",
            "32",
            image_tag,
        ]
        p_rc, p_out, p_err, p_cancel, p_timeout = await self._run_bounded(
            probe_argv,
            timeout_seconds=DEFAULT_HEALTHCHECK_TIMEOUT_SECONDS,
            cancel_event=cancel_event,
        )
        cleanup_ok = await self._remove_container_and_verify(probe_container)

        if p_cancel or p_timeout or p_rc != 0:
            await self._cleanup_probe_and_image(probe_container, image_tag)
            safe_probe_err = redact_secrets(p_err[:300])
            detail = (
                "Health-check probe cancelled."
                if p_cancel
                else (
                    "Health-check probe timed out."
                    if p_timeout
                    else f"Health-check probe exited with code {p_rc}: {safe_probe_err}"
                )
            )
            return DockerBuildOutcome(
                succeeded=False,
                builder_isolation_mode=mode,
                image_ref=image_tag,
                image_digest=digest,
                health_check_passed=False,
                health_check_detail=detail,
                cleanup_verified=cleanup_ok,
                logs_excerpt=logs,
                error_message=detail,
                cancelled=p_cancel,
            )

        return DockerBuildOutcome(
            succeeded=True,
            builder_isolation_mode=mode,
            image_ref=image_tag,
            image_digest=digest,
            health_check_passed=True,
            health_check_detail=(
                f"Isolated non-network startup probe succeeded: {redact_secrets(p_out[:200])}"
            ),
            cleanup_verified=cleanup_ok,
            logs_excerpt=logs,
            error_message=None,
        )

    async def _inspect_image_metadata(self, image_tag: str) -> tuple[str | None, str | None]:
        rc, out, _, _, _ = await self._run_bounded(
            ["image", "inspect", image_tag],
            timeout_seconds=10.0,
            cancel_event=None,
        )
        if rc != 0:
            return None, "Failed to inspect built Docker image."
        try:
            items = json.loads(out)
            info = items[0]
            raw_id = str(info.get("Id", ""))
            m = _SHA256_DIGEST_RE.search(raw_id)
            digest = m.group(0) if m else None
            cfg = info.get("Config", {}) or {}
            volumes = cfg.get("Volumes") or {}
            for vol in volumes:
                if "docker.sock" in str(vol).lower():
                    return digest, "Built image declares a prohibited docker.sock volume."
            user_val = str(cfg.get("User") or "").strip().lower()
            if user_val in {"", "0", "root", "0:0"}:
                return (
                    digest,
                    "Built image runs as root (no non-root USER configured in Dockerfile).",
                )
            return digest, None
        except Exception as exc:
            return None, f"Malformed Docker inspect output: {exc}"

    async def _remove_container_and_verify(self, container_name: str) -> bool:
        await self._run_bounded(
            ["rm", "-f", container_name],
            timeout_seconds=10.0,
            cancel_event=None,
        )
        rc, _, _, _, _ = await self._run_bounded(
            ["inspect", container_name],
            timeout_seconds=5.0,
            cancel_event=None,
        )
        return rc != 0

    async def _cleanup_probe_and_image(self, container_name: str, image_tag: str) -> bool:
        c_ok = await self._remove_container_and_verify(container_name)
        await self._run_bounded(
            ["rmi", "-f", image_tag],
            timeout_seconds=10.0,
            cancel_event=None,
        )
        return c_ok

    async def _run_bounded(
        self,
        argv: list[str],
        *,
        timeout_seconds: float,
        cancel_event: asyncio.Event | None,
    ) -> tuple[int, str, str, bool, bool]:
        if cancel_event is not None and cancel_event.is_set():
            return -1, "", "", True, False
        try:
            proc = await asyncio.create_subprocess_exec(
                *self._endpoint.command(*argv),
                env=self._endpoint.env(),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, OSError) as exc:
            return -1, "", str(exc), False, False

        comm_task = asyncio.create_task(proc.communicate())
        try:
            if cancel_event is not None:
                cancel_task = asyncio.create_task(cancel_event.wait())
                done, pending = await asyncio.wait(
                    {comm_task, cancel_task},
                    timeout=timeout_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                if cancel_task in done and not comm_task.done():
                    proc.kill()
                    comm_task.cancel()
                    with contextlib.suppress(BaseException):
                        await comm_task
                    with contextlib.suppress(BaseException):
                        await proc.wait()
                    return -1, "", "", True, False
                if not comm_task.done():
                    proc.kill()
                    comm_task.cancel()
                    with contextlib.suppress(BaseException):
                        await comm_task
                    with contextlib.suppress(BaseException):
                        await proc.wait()
                    return -1, "", "", False, True
                stdout_b, stderr_b = await comm_task
            else:
                try:
                    stdout_b, stderr_b = await asyncio.wait_for(comm_task, timeout=timeout_seconds)
                except TimeoutError:
                    proc.kill()
                    comm_task.cancel()
                    with contextlib.suppress(BaseException):
                        await comm_task
                    with contextlib.suppress(BaseException):
                        await proc.wait()
                    return -1, "", "", False, True
        finally:
            # Reached with a live process only if this task itself was cancelled.
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()

        return (
            int(proc.returncode or 0),
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
            False,
            False,
        )
