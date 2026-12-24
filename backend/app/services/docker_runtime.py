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
import os
import re
import shutil
import tempfile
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
from app.domain.runtime import CleanupOutcome, RuntimeKind
from app.domain.scanners import ScannerNetworkPolicy, ScannerProfile
from app.services.docker_endpoint import (
    DockerEndpoint,
    rootful_endpoint,
    rootless_endpoint,
)
from app.services.docker_endpoint import (
    RuntimeUnavailableError as RuntimeUnavailableError,
)
from app.services.launch_permit import LaunchPermit, PermitError, process_permit_authority

if TYPE_CHECKING:
    from app.services.llm_manager.tool_broker import ToolLLMBroker

_CONTAINER_NAME_RE = re.compile(r"^cs-exec-[0-9a-f\-]{36}$")
_SAFE_ENV_KEY_RE = re.compile(r"^CS_[A-Z0-9_]{1,64}$")
_MISSING_OBJECT_RE = re.compile(r"no such (?:object|container|network)\b|network \S+ not found")


class ImageVerificationError(RuntimeUnavailableError):
    """Raised when the local image is absent or differs from its pinned digest."""


@dataclass(frozen=True, slots=True)
class ContainerExecutionRequest:
    """Validated, server-constructed container launch specification."""

    execution_id: str
    container_name: str
    profile: ScannerProfile
    env_vars: Mapping[str, str]
    timeout_seconds: int
    expected_image_digest: str | None = None
    expected_daemon_id: str | None = None
    # Minted by the fence authority only after the launch decision committed (ADR-020 6.4).
    permit: LaunchPermit | None = None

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

    async def verify_daemon(self) -> str:
        """Return this runtime's engine ID, or raise `RuntimeUnavailableError`."""
        ...

    async def run_scanner(
        self,
        request: ContainerExecutionRequest,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> ContainerExecutionResult: ...

    async def stop_and_remove_container(self, container_id: str) -> None: ...

    async def inspect_container(self, container_id: str) -> ContainerInspectState: ...

    async def inspect_container_labels(self, container_id: str) -> dict[str, str] | None: ...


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
        "--pull=never",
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


def _is_missing_object(stderr: bytes) -> bool:
    """True only when Docker reports that the object does not exist."""
    text = stderr.decode("utf-8", errors="replace").lower()
    # Not a bare "no such": a dead socket reports "no such file or directory".
    return bool(_MISSING_OBJECT_RE.search(text))


class DockerCliRuntime:
    """Constrained Docker CLI runtime using `create_subprocess_exec` (never a shell)."""

    def __init__(self, *, endpoint: DockerEndpoint | None = None) -> None:
        self._endpoint = endpoint or rootful_endpoint()

    @property
    def endpoint(self) -> DockerEndpoint:
        return self._endpoint

    async def verify_daemon(self) -> str:
        return await self._endpoint.verify()

    async def _spawn(self, *args: str) -> asyncio.subprocess.Process:
        return await asyncio.create_subprocess_exec(
            *self._endpoint.command(*args),
            env=self._endpoint.env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

    async def _verify_pinned_image(self, image_ref: str, digests: set[str]) -> str:
        """Return the local image ID, only if it matches the single pinned digest."""
        if len(digests) != 1:
            raise ImageVerificationError("Conflicting image digests are pinned for this run.")
        expected = next(iter(digests))
        try:
            proc = await self._spawn(
                "image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}", image_ref
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10.0)
        except (FileNotFoundError, OSError, TimeoutError) as exc:
            raise RuntimeUnavailableError("Could not inspect the pinned image.") from exc
        if proc.returncode != 0:
            raise ImageVerificationError("Pinned image is not present locally; pull is disabled.")
        image_id, _, repo_digests_json = stdout.decode("utf-8").strip().partition(" ")
        repo_digests = json.loads(repo_digests_json or "null") or []
        if expected != image_id and not any(d.endswith(f"@{expected}") for d in repo_digests):
            raise ImageVerificationError("Local image content does not match the pinned digest.")
        return image_id

    async def run_scanner(
        self,
        request: ContainerExecutionRequest,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> ContainerExecutionResult:
        daemon_id = await self.verify_daemon()
        if request.expected_daemon_id not in (None, daemon_id):
            raise RuntimeUnavailableError("The daemon is not the one assigned to this execution.")
        # Refuse before anything starts unless a live, matching, unused permit is presented.
        try:
            process_permit_authority().verify_and_consume(
                request.permit,
                execution_id=request.execution_id,
                adapter_id=request.profile.tool_id,
                daemon_id=daemon_id,
                timeout_seconds=request.timeout_seconds,
            )
        except PermitError as exc:
            raise RuntimeUnavailableError(f"Launch refused: {exc}") from exc
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeUnavailableError("Launch refused: cancellation was requested.")
        argv = build_docker_run_argv(request)
        pins = {d for d in (request.expected_image_digest, request.profile.image_digest) if d}
        if pins:
            # Launch by verified ID so a retag between check and run cannot swap content.
            argv[-1] = await self._verify_pinned_image(request.profile.image_ref, pins)

        try:
            proc = await self._spawn(*argv[1:])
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
            if proc.returncode is None:
                # Reached on task cancellation: killing the CLI alone leaves it running.
                await self.stop_and_remove_container(request.container_name)
                if proc.returncode is None:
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
            proc = await self._spawn("rm", "-f", container_id)
            await asyncio.wait_for(proc.communicate(), timeout=10.0)
        except Exception:
            return

    async def image_exists(self, image_ref: str) -> bool:
        """Return True iff the approved Docker image is present locally (never pulls)."""
        try:
            proc = await self._spawn("image", "inspect", image_ref)
            await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError, TimeoutError):
            return False
        return proc.returncode == 0

    async def inspect_container(self, container_id: str) -> ContainerInspectState:
        try:
            proc = await self._spawn("inspect", "--format", "{{json .State}}", container_id)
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

    async def _labels(self, *args: str) -> dict[str, str] | None:
        """Labels of an object; `None` only when Docker says it does not exist."""
        try:
            proc = await self._spawn(*args)
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError, TimeoutError) as exc:
            raise RuntimeUnavailableError("Could not query Docker labels.") from exc
        if proc.returncode != 0:
            if _is_missing_object(stderr):
                return None
            raise RuntimeUnavailableError("Could not query Docker labels.")
        try:
            labels = json.loads(stdout.decode("utf-8"))
        except Exception as exc:
            raise RuntimeUnavailableError("Unreadable Docker labels.") from exc
        return labels if isinstance(labels, dict) else {}

    async def inspect_container_labels(self, container_id: str) -> dict[str, str] | None:
        return await self._labels(
            "inspect", "--type", "container", "--format", "{{json .Config.Labels}}", container_id
        )

    async def inspect_network_labels(self, network_name: str) -> dict[str, str] | None:
        return await self._labels(
            "network", "inspect", "--format", "{{json .Labels}}", network_name
        )

    async def remove_network(self, network_name: str) -> bool:
        """Remove a network the caller has proven it owns; True once verified gone."""
        try:
            proc = await self._spawn("network", "rm", network_name)
            await asyncio.wait_for(proc.communicate(), timeout=10.0)
        except (FileNotFoundError, OSError, TimeoutError) as exc:
            raise RuntimeUnavailableError("Could not remove Docker network.") from exc
        return await self.inspect_network_labels(network_name) is None


@dataclass(frozen=True, slots=True)
class CleanupAssessment:
    outcome: CleanupOutcome
    detail: str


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

    async def _remove_owned_container(
        self, name: str, execution_id: str
    ) -> tuple[CleanupOutcome, str]:
        try:
            labels = await self._runtime.inspect_container_labels(name)
        except RuntimeUnavailableError as exc:
            return CleanupOutcome.PENDING, f"container '{name}': {exc}"
        if labels is None:
            return CleanupOutcome.VERIFIED, ""
        if labels.get("cybersentinel.execution_id") != execution_id:
            # Foreign or unlabeled container: never touch it.
            return CleanupOutcome.OWNERSHIP_UNKNOWN, f"container '{name}' is not provably ours"
        await self._runtime.stop_and_remove_container(name)
        state = await self._runtime.inspect_container(name)
        if state.error is not None:
            return CleanupOutcome.PENDING, f"container '{name}': {state.error}"
        if state.exists:
            return CleanupOutcome.FAILED, f"owned container '{name}' still present"
        return CleanupOutcome.VERIFIED, ""

    async def _remove_owned_network(
        self, name: str, execution_id: str
    ) -> tuple[CleanupOutcome, str]:
        inspect = getattr(self._runtime, "inspect_network_labels", None)
        remove = getattr(self._runtime, "remove_network", None)
        if inspect is None or remove is None:
            return CleanupOutcome.VERIFIED, ""  # Runtime cannot create or see networks.
        try:
            labels = await inspect(name)
            if labels is None:
                return CleanupOutcome.VERIFIED, ""
            if labels.get("cybersentinel.execution_id") != execution_id:
                return CleanupOutcome.OWNERSHIP_UNKNOWN, f"network '{name}' is not provably ours"
            if not await remove(name):
                return CleanupOutcome.FAILED, f"owned network '{name}' still present"
        except RuntimeUnavailableError as exc:
            return CleanupOutcome.PENDING, f"network '{name}': {exc}"
        return CleanupOutcome.VERIFIED, ""

    def _cleanup_execution_fs_dirs(self, execution_id: str) -> list[str]:
        """Remove execution-scoped broker/egress UDS dirs and temp output dirs under `work_dir`."""
        if self._work_dir is None:
            return []
        errors: list[str] = []
        # Socket servers fall back to a short temp root when work_dir paths exceed AF_UNIX limits.
        fallback = Path(tempfile.gettempdir()).resolve() / f"cs-{os.getuid()}"
        candidates = [
            (self._work_dir, "broker_sockets", execution_id),
            (self._work_dir, "egress_sockets", execution_id),
            (self._work_dir, "exec_outputs", execution_id),
            (fallback, "bk", execution_id[:16]),
            (fallback, "eg", execution_id[:16]),
        ]
        for root, subdir, leaf in candidates:
            target = (root / subdir / leaf).resolve()
            try:
                target.relative_to(root / subdir)
            except ValueError:
                errors.append(f"Refused unsafe cleanup path outside {root}: {subdir}")
                continue
            if target != root / subdir and target.exists():
                try:
                    shutil.rmtree(target)
                except OSError as exc:
                    errors.append(f"Failed removing {subdir}/{execution_id}: {exc}")
        return errors

    async def _daemon_mismatch(self, owner: str | None) -> str | None:
        """Why the connected daemon cannot be used for `owner`'s resources, if it cannot."""
        try:
            connected = await self._runtime.verify_daemon()
        except RuntimeUnavailableError as exc:
            return str(exc)
        if owner is not None and connected != owner:
            return "the connected daemon is not the one that ran this execution"
        return None

    async def assess_cleanup(self, execution: AssessmentExecutionRecord) -> CleanupAssessment:
        """Remove this execution's owned resources and classify what remains."""
        results: list[tuple[CleanupOutcome, str]] = []

        # Local state is cleaned even when the daemon cannot be reached.
        if self._broker is not None:
            self._broker.revoke_execution_tokens(execution.id)
        results.extend(
            (CleanupOutcome.FAILED, error)
            for error in self._cleanup_execution_fs_dirs(execution.id)
        )

        owner = execution.daemon_id
        mismatch = await self._daemon_mismatch(owner)
        if mismatch is not None:
            results.append((CleanupOutcome.PENDING, mismatch))
        else:
            containers = {f"cs-exec-{execution.id}", f"cs-temporal-{execution.id}"}
            if execution.container_id is not None:
                containers.add(execution.container_id)
            for name in sorted(containers):
                results.append(await self._remove_owned_container(name, execution.id))
            networks = {f"cs-internal-{execution.id}"}
            if execution.network_id:
                networks.add(execution.network_id)
            for name in sorted(networks):
                results.append(await self._remove_owned_network(name, execution.id))
            if owner is None:
                results.append(
                    (
                        CleanupOutcome.OWNERSHIP_UNKNOWN,
                        "no daemon identity was recorded, so absence here proves nothing",
                    )
                )
            elif (mismatch := await self._daemon_mismatch(owner)) is not None:
                # The daemon changed underneath us: what looked absent may not be.
                results.append((CleanupOutcome.PENDING, mismatch))

        for outcome in (
            CleanupOutcome.PENDING,
            CleanupOutcome.FAILED,
            CleanupOutcome.OWNERSHIP_UNKNOWN,
        ):
            if any(result == outcome for result, _ in results):
                detail = "; ".join(text for result, text in results if result != "verified")
                return CleanupAssessment(outcome, detail)
        return CleanupAssessment(CleanupOutcome.VERIFIED, "")

    def receipt(
        self, execution_id: str, assessment: CleanupAssessment
    ) -> CleanupVerificationReceipt:
        verified = assessment.outcome is CleanupOutcome.VERIFIED
        return CleanupVerificationReceipt(
            execution_id=execution_id,
            cleanup_status=CleanupStatus.VERIFIED if verified else CleanupStatus.FAILED,
            verified_at=self._now_fn().astimezone(UTC),
            verifier_id=self.VERIFIER_ID,
            summary=(
                f"Verified cleanup of container, sidecar, network, broker tokens, and "
                f"temp paths for execution '{execution_id}'."
                if verified
                else f"Cleanup {assessment.outcome.value}: {assessment.detail}"
            ),
        )

    async def verify_cleanup(
        self,
        execution: AssessmentExecutionRecord,
    ) -> CleanupVerificationReceipt:
        return self.receipt(execution.id, await self.assess_cleanup(execution))


class RootlessDockerCliRuntime(DockerCliRuntime):
    """`DockerCliRuntime` bound to the rootless daemon socket; never falls back."""

    def __init__(self, *, endpoint: DockerEndpoint | None = None) -> None:
        resolved = endpoint or rootless_endpoint()
        if resolved.kind is not RuntimeKind.ROOTLESS:
            raise ValidationAppError("RootlessDockerCliRuntime requires a rootless endpoint.")
        super().__init__(endpoint=resolved)
