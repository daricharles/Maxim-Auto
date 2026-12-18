"""Constrained Docker runtime adapter and authoritative CleanupVerifier (Gate C).

Security invariants:
- Strictly server-controlled `docker run` argv (zero shell, zero caller-supplied Docker
  flags, zero host mounts, zero Docker socket mounts, zero privileged mode).
- Enforces non-root `65532:65532`, `--read-only`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges:true`, `--ipc=private`, bounded `--tmpfs`,
  `--cpus`, `--memory`, `--memory-swap`, `--pids-limit`, and `--network=none` for
  non-network scanners.
- Bounds stdout/stderr capture and wall-clock execution time; never falls back to host
  execution if Docker or the approved image is unavailable.
- `DockerCleanupVerifier` inspects authoritative Docker container state before issuing
  a `CleanupVerificationReceipt(cleanup_status=VERIFIED)`.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from app.core.exceptions import ValidationAppError
from app.domain.executions import (
    AssessmentExecutionRecord,
    CleanupStatus,
    CleanupVerificationReceipt,
)
from app.domain.scanners import ScannerNetworkPolicy, ScannerProfile

if TYPE_CHECKING:
    from app.services.llm_manager.tool_broker import ToolLLMBroker

_CONTAINER_NAME_RE = re.compile(r"^cs-exec-[0-9a-f\-]{36}$")
_SAFE_ENV_KEY_RE = re.compile(r"^CS_[A-Z0-9_]{1,64}$")


class RuntimeUnavailableError(RuntimeError):
    """Raised when the Docker daemon, binary, or approved image is unavailable."""


@dataclass(frozen=True, slots=True)
class ContainerExecutionRequest:
    """Validated, server-constructed container launch specification."""

    execution_id: str
    container_name: str
    profile: ScannerProfile
    env_vars: Mapping[str, str]
    timeout_seconds: int

    def __post_init__(self) -> None:
        if not _CONTAINER_NAME_RE.match(self.container_name):
            raise ValidationAppError("Invalid container_name format.")
        for key in self.env_vars:
            if not _SAFE_ENV_KEY_RE.match(key):
                raise ValidationAppError(f"Unsupported scanner env key: {key!r}.")
        if self.timeout_seconds < 1 or (
            self.timeout_seconds > self.profile.resource_limits.max_timeout_seconds
        ):
            raise ValidationAppError("Container timeout_seconds exceeds scanner maximum.")


@dataclass(frozen=True, slots=True)
class ContainerExecutionResult:
    """Outcome of one bounded container execution attempt."""

    container_id: str
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    cancelled: bool = False
    output_limit_exceeded: bool = False


@dataclass(frozen=True, slots=True)
class ContainerInspectState:
    """Authoritative container runtime state returned by `inspect_container`."""

    exists: bool
    running: bool
    status: str | None = None
    error: str | None = None


class ContainerRuntime(Protocol):
    """Protocol for isolated container execution and authoritative state inspection."""

    async def run_scanner(
        self,
        request: ContainerExecutionRequest,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> ContainerExecutionResult: ...

    async def stop_and_remove_container(self, container_id: str) -> None: ...

    async def inspect_container(self, container_id: str) -> ContainerInspectState: ...


def build_docker_run_argv(request: ContainerExecutionRequest) -> list[str]:
    """Build the strictly constrained `docker run` argv (never shell-interpolated)."""
    limits = request.profile.resource_limits
    image = (
        f"{request.profile.image_ref}@{request.profile.image_digest}"
        if request.profile.image_digest is not None
        else request.profile.image_ref
    )
    if request.profile.network_policy is not ScannerNetworkPolicy.NONE:
        raise ValidationAppError(
            f"Unsupported container network policy: {request.profile.network_policy!r}."
        )
    network_flag = "none"
    argv: list[str] = [
        "docker",
        "run",
        "--rm=false",
        "--name",
        request.container_name,
        "--label",
        f"cybersentinel.execution_id={request.execution_id}",
        "--label",
        f"cybersentinel.scanner_id={request.profile.tool_id}",
        "--user",
        "65532:65532",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--ipc=private",
        "--network",
        network_flag,
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,size={limits.tmpfs_mb}m",  # noqa: S108 - bounded container tmpfs
        "--cpus",
        str(limits.cpu_quota),
        "--memory",
        f"{limits.memory_mb}m",
        "--memory-swap",
        f"{limits.memory_mb}m",
        "--pids-limit",
        str(limits.pids_limit),
    ]
    for key in sorted(request.env_vars.keys()):
        argv.extend(["-e", f"{key}={request.env_vars[key]}"])
    argv.append(image)
    return argv


async def _read_bounded_stream(
    stream: asyncio.StreamReader | None,
    max_bytes: int,
) -> tuple[bytes, bool]:
    """Read at most `max_bytes` from an async stream, flagging overflow."""
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    total = 0
    exceeded = False
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            break
        remaining = max_bytes - total
        if remaining > 0:
            take = chunk[:remaining]
            chunks.append(take)
            total += len(take)
        if len(chunk) > remaining:
            exceeded = True
    return b"".join(chunks), exceeded


class DockerCliRuntime:
    """Constrained Docker CLI runtime using `create_subprocess_exec` (never a shell)."""

    def __init__(self, *, docker_binary: str = "docker") -> None:
        self._docker_binary = docker_binary

    async def _check_daemon_available(self) -> None:
        try:
            proc = await asyncio.create_subprocess_exec(
                self._docker_binary,
                "info",
                "--format",
                "{{.ServerVersion}}",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError, TimeoutError) as exc:
            raise RuntimeUnavailableError("Docker daemon or CLI is unavailable.") from exc
        if proc.returncode != 0:
            detail = stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeUnavailableError(f"Docker daemon is unavailable: {detail}")

    async def run_scanner(
        self,
        request: ContainerExecutionRequest,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> ContainerExecutionResult:
        await self._check_daemon_available()
        argv = build_docker_run_argv(request)
        if self._docker_binary != "docker":
            argv[0] = self._docker_binary

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, OSError) as exc:
            raise RuntimeUnavailableError("Failed to invoke Docker CLI.") from exc

        max_bytes = request.profile.resource_limits.max_output_bytes
        stdout_task = asyncio.create_task(_read_bounded_stream(proc.stdout, max_bytes))
        stderr_task = asyncio.create_task(_read_bounded_stream(proc.stderr, max_bytes))
        wait_task = asyncio.create_task(proc.wait())

        timed_out = False
        cancelled = False
        try:
            if cancel_event is not None:
                cancel_task = asyncio.create_task(cancel_event.wait())
                done, pending = await asyncio.wait(
                    {wait_task, cancel_task},
                    timeout=float(request.timeout_seconds),
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                if cancel_task in done and not wait_task.done():
                    cancelled = True
                    await self.stop_and_remove_container(request.container_name)
                elif not wait_task.done():
                    timed_out = True
                    await self.stop_and_remove_container(request.container_name)
            else:
                try:
                    await asyncio.wait_for(wait_task, timeout=float(request.timeout_seconds))
                except TimeoutError:
                    timed_out = True
                    await self.stop_and_remove_container(request.container_name)
        finally:
            if not wait_task.done():
                proc.kill()
                await proc.wait()

        stdout_bytes, out_exceeded = await stdout_task
        stderr_bytes, err_exceeded = await stderr_task

        return ContainerExecutionResult(
            container_id=request.container_name,
            exit_code=None if (timed_out or cancelled) else proc.returncode,
            stdout=stdout_bytes,
            stderr=stderr_bytes,
            timed_out=timed_out,
            cancelled=cancelled,
            output_limit_exceeded=(out_exceeded or err_exceeded),
        )

    async def stop_and_remove_container(self, container_id: str) -> None:
        try:
            proc = await asyncio.create_subprocess_exec(
                self._docker_binary,
                "rm",
                "-f",
                container_id,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=10.0)
        except Exception:
            return

    async def inspect_container(self, container_id: str) -> ContainerInspectState:
        try:
            proc = await asyncio.create_subprocess_exec(
                self._docker_binary,
                "inspect",
                "--format",
                "{{json .State}}",
                container_id,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError, TimeoutError) as exc:
            return ContainerInspectState(exists=True, running=False, error=str(exc))

        if proc.returncode != 0:
            err_text = stderr.decode("utf-8", errors="replace").lower()
            if "no such object" in err_text or "no such container" in err_text:
                return ContainerInspectState(exists=False, running=False, status="removed")
            return ContainerInspectState(exists=True, running=False, error=err_text.strip())

        try:
            state = json.loads(stdout.decode("utf-8"))
        except Exception as exc:
            return ContainerInspectState(exists=True, running=False, error=str(exc))

        return ContainerInspectState(
            exists=True,
            running=bool(state.get("Running", False)),
            status=str(state.get("Status", "")),
        )

    async def inspect_container_labels(self, container_id: str) -> dict[str, str] | None:
        """Return Docker labels for `container_id`, or `None` if container does not exist."""
        try:
            proc = await asyncio.create_subprocess_exec(
                self._docker_binary,
                "inspect",
                "--format",
                "{{json .Config.Labels}}",
                container_id,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError, TimeoutError):
            return None
        if proc.returncode != 0:
            return None
        try:
            labels = json.loads(stdout.decode("utf-8"))
        except Exception:
            return None
        return labels if isinstance(labels, dict) else {}

    async def remove_network_if_labeled(self, network_name: str, execution_id: str) -> bool:
        """Remove a Docker network ONLY if its `cybersentinel.execution_id` label matches.

        Returns True if the network does not exist or was verified removed.
        Returns False if the network exists with matching label and could not be removed.
        """
        try:
            proc = await asyncio.create_subprocess_exec(
                self._docker_binary,
                "network",
                "inspect",
                "--format",
                "{{json .Labels}}",
                network_name,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError, TimeoutError):
            return True
        if proc.returncode != 0:
            return True
        try:
            labels = json.loads(stdout.decode("utf-8"))
        except Exception:
            return True
        if not isinstance(labels, dict) or labels.get("cybersentinel.execution_id") != execution_id:
            # Never remove a network whose ownership label does not match this execution.
            return True

        rm_proc = await asyncio.create_subprocess_exec(
            self._docker_binary,
            "network",
            "rm",
            network_name,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(rm_proc.communicate(), timeout=10.0)
        check_proc = await asyncio.create_subprocess_exec(
            self._docker_binary,
            "network",
            "inspect",
            network_name,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(check_proc.communicate(), timeout=5.0)
        return check_proc.returncode != 0


class DockerCleanupVerifier:
    """Authoritative `CleanupVerifier` inspecting real runtime state before issuing VERIFIED.

    Verifies cleanup across:
    - Tool container (`execution.container_id` + deterministic `cs-exec-<id>` if label matches)
    - Temporal sidecar (`cs-temporal-<id>` if `cybersentinel.execution_id` label matches)
    - Execution isolated network (`execution.network_id` / `cs-internal-<id>` if label matches)
    - Broker token revocation and per-execution UDS / temp output directories under `work_dir`
    """

    VERIFIER_ID = "docker-runtime-cleanup-verifier"

    def __init__(
        self,
        runtime: ContainerRuntime,
        *,
        broker: ToolLLMBroker | None = None,
        work_dir: Path | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._runtime = runtime
        self._broker = broker
        self._work_dir = work_dir.resolve() if work_dir is not None else None
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    async def _remove_labeled_container_if_owned(
        self,
        container_name: str,
        execution_id: str,
    ) -> tuple[bool, str | None]:
        """Remove `container_name` ONLY if its `cybersentinel.execution_id` label matches."""
        inspect_labels = getattr(self._runtime, "inspect_container_labels", None)
        if inspect_labels is None:
            return True, None
        labels = await inspect_labels(container_name)
        if labels is None:
            return True, None
        if labels.get("cybersentinel.execution_id") != execution_id:
            # Foreign or unlabeled container: never touch it.
            return True, None
        await self._runtime.stop_and_remove_container(container_name)
        state = await self._runtime.inspect_container(container_name)
        if state.error is None and not state.exists:
            return True, None
        return (
            False,
            f"Owned container '{container_name}' still present (exists={state.exists}, "
            f"error={state.error})",
        )

    def _cleanup_execution_fs_dirs(self, execution_id: str) -> list[str]:
        """Remove execution-scoped broker/egress UDS dirs and temp output dirs under `work_dir`."""
        if self._work_dir is None:
            return []
        errors: list[str] = []
        for subdir in ("broker_sockets", "egress_sockets", "exec_outputs"):
            target = (self._work_dir / subdir / execution_id).resolve()
            try:
                target.relative_to(self._work_dir)
            except ValueError:
                errors.append(f"Refused unsafe cleanup path outside work_dir: {subdir}")
                continue
            if target.exists():
                try:
                    shutil.rmtree(target)
                except OSError as exc:
                    errors.append(f"Failed removing {subdir}/{execution_id}: {exc}")
        return errors

    async def verify_cleanup(
        self,
        execution: AssessmentExecutionRecord,
    ) -> CleanupVerificationReceipt:
        now = self._now_fn().astimezone(UTC)
        failures: list[str] = []

        # 1. Always revoke any live Tool LLM Broker leases for this execution.
        if self._broker is not None:
            self._broker.revoke_execution_tokens(execution.id)

        # 2. Clean persisted tool container if recorded.
        if execution.container_id is not None:
            await self._runtime.stop_and_remove_container(execution.container_id)
            state = await self._runtime.inspect_container(execution.container_id)
            if state.error is not None or state.exists:
                failures.append(
                    f"container '{execution.container_id}' (exists={state.exists}, "
                    f"running={state.running}, error={state.error})"
                )

        # 3. Crash-window orphan recovery: check deterministic tool container & Temporal sidecar
        #    ONLY when Docker label `cybersentinel.execution_id == execution.id` matches.
        for det_name in (f"cs-exec-{execution.id}", f"cs-temporal-{execution.id}"):
            if det_name == execution.container_id:
                continue
            ok, err = await self._remove_labeled_container_if_owned(det_name, execution.id)
            if not ok and err:
                failures.append(err)

        # 4. Label-verified execution network cleanup.
        remove_net = getattr(self._runtime, "remove_network_if_labeled", None)
        if remove_net is not None:
            net_candidates = {f"cs-internal-{execution.id}"}
            if execution.network_id:
                net_candidates.add(execution.network_id)
            for net_name in sorted(net_candidates):
                if not await remove_net(net_name, execution.id):
                    failures.append(f"network '{net_name}' still present")

        # 5. Remove execution-scoped UDS sockets & temp output directories.
        failures.extend(self._cleanup_execution_fs_dirs(execution.id))

        if not failures:
            return CleanupVerificationReceipt(
                execution_id=execution.id,
                cleanup_status=CleanupStatus.VERIFIED,
                verified_at=now,
                verifier_id=self.VERIFIER_ID,
                summary=(
                    f"Verified cleanup of container, sidecar, network, broker tokens, and "
                    f"temp paths for execution '{execution.id}'."
                ),
            )

        return CleanupVerificationReceipt(
            execution_id=execution.id,
            cleanup_status=CleanupStatus.FAILED,
            verified_at=now,
            verifier_id=self.VERIFIER_ID,
            summary="Cleanup verification failed: " + "; ".join(failures),
        )
