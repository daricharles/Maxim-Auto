"""Bounded, shell-free Git repository cloner with commit pinning (Milestone 1).

Security invariants:
- Invokes `git` strictly via `asyncio.create_subprocess_exec` (zero shell).
- Disables non-HTTPS protocols (`file`, `ext`, `http`, `ssh`), disables Git hooks
  (`core.hooksPath=/dev/null`), disables symlinks (`core.symlinks=false`), disables
  HTTP redirects (`http.followRedirects=false`), disables submodules, and disables
  LFS/smudge filters so untrusted repository code can never execute during clone.
- Strips host credentials/SSH/git-config environment variables.
- Enforces wall-clock timeout and cooperative cancellation via `asyncio.Event`,
  killing the subprocess and cleaning up the workspace on failure/timeout/cancel.
- Pins the exact 40-character commit SHA via `git rev-parse HEAD` and verifies the
  checked-out workspace tree through `RepositoryWorkspaceManager`.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import signal
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from app.core.exceptions import ValidationAppError
from app.services.repository_analyzer.pinned_proxy import PinnedGitConnectProxy
from app.services.repository_analyzer.url_validator import (
    ValidatedRepositoryUrl,
    validate_requested_ref,
)
from app.services.repository_analyzer.workspace import (
    RepositoryWorkspaceManager,
    WorkspaceVerificationResult,
)

DEFAULT_CLONE_TIMEOUT_SECONDS = 120.0
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

_HARDENED_GIT_CONFIG_FLAGS: tuple[str, ...] = (
    "-c",
    "protocol.file.allow=never",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "protocol.http.allow=never",
    "-c",
    "protocol.ssh.allow=never",
    "-c",
    "protocol.https.allow=always",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.symlinks=false",
    "-c",
    "http.followRedirects=false",
    "-c",
    "http.sslVerify=true",
    "-c",
    "http.proxyAuthMethod=basic",
    "-c",
    "submodule.recurse=false",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "credential.helper=",
)


def _kill_group(proc: asyncio.subprocess.Process) -> None:
    """Kill Git and every process it started (it leads its own process group)."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)


class RepositoryCloneError(RuntimeError):
    """Raised when a bounded Git clone fails, times out, or is cancelled."""

    def __init__(self, message: str, *, cancelled: bool = False, timed_out: bool = False) -> None:
        super().__init__(message)
        self.cancelled = cancelled
        self.timed_out = timed_out


@dataclass(frozen=True, slots=True)
class CloneResult:
    """Outcome of a safely cloned, commit-pinned, workspace-verified repository."""

    pinned_commit_sha: str
    workspace: WorkspaceVerificationResult


class GitClonerProtocol(Protocol):
    """Protocol allowing deterministic mocked cloning in unit/integration tests."""

    async def clone_and_pin(
        self,
        *,
        tool_id: str,
        validated_url: ValidatedRepositoryUrl,
        requested_ref: str | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> CloneResult: ...


def _sanitized_git_env(*, proxy_url: str | None = None) -> dict[str, str]:
    """Return a minimal environment stripping host credentials, SSH agent, and user gitconfig."""
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "NO_PROXY": "",
        "no_proxy": "",
    }
    if proxy_url is not None:
        env["HTTPS_PROXY"] = proxy_url
        env["https_proxy"] = proxy_url
        env["ALL_PROXY"] = proxy_url
        env["all_proxy"] = proxy_url
    return env


class GitCloner:
    """Hardened, bounded Git cloner writing strictly into `RepositoryWorkspaceManager`."""

    def __init__(
        self,
        workspace_manager: RepositoryWorkspaceManager,
        *,
        git_binary: str = "git",
        timeout_seconds: float = DEFAULT_CLONE_TIMEOUT_SECONDS,
    ) -> None:
        self._workspace = workspace_manager
        self._git_binary = git_binary
        self._timeout_seconds = timeout_seconds

    async def clone_and_pin(
        self,
        *,
        tool_id: str,
        validated_url: ValidatedRepositoryUrl,
        requested_ref: str | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> CloneResult:
        safe_ref = validate_requested_ref(requested_ref)
        if not validated_url.resolved_ips:
            raise ValidationAppError(
                "Repository clone refused: validated public IP addresses are required "
                "for connection-time enforcement."
            )
        repo_path, _ = self._workspace.prepare_clean_repo_dir(tool_id)
        try:
            clone_args = [
                self._git_binary,
                *_HARDENED_GIT_CONFIG_FLAGS,
                "clone",
                "--depth",
                "1",
                "--no-checkout",
                "--no-tags",
                "--single-branch",
            ]
            if safe_ref is not None:
                clone_args.extend(["--branch", safe_ref])
            clone_args.extend(["--", validated_url.clone_url, str(repo_path)])

            async with PinnedGitConnectProxy(
                allowed_host=validated_url.host,
                pinned_ips=validated_url.resolved_ips,
            ) as proxy:
                await self._run_git(
                    clone_args,
                    cwd=repo_path.parent,
                    timeout_seconds=self._timeout_seconds,
                    cancel_event=cancel_event,
                    step_name="git clone",
                    proxy_url=proxy.proxy_url,
                )

            # Resolve immutable 40-char commit SHA before checkout (local-only, no proxy)
            sha_stdout = await self._run_git(
                [self._git_binary, *_HARDENED_GIT_CONFIG_FLAGS, "rev-parse", "HEAD"],
                cwd=repo_path,
                timeout_seconds=10.0,
                cancel_event=cancel_event,
                step_name="git rev-parse",
            )
            commit_sha = sha_stdout.strip().lower()
            if not _COMMIT_SHA_RE.match(commit_sha):
                raise RepositoryCloneError("Resolved Git commit SHA is invalid.")

            # Checkout strictly with hooks/symlinks disabled (local-only, no proxy)
            await self._run_git(
                [self._git_binary, *_HARDENED_GIT_CONFIG_FLAGS, "checkout", "--force", commit_sha],
                cwd=repo_path,
                timeout_seconds=30.0,
                cancel_event=cancel_event,
                step_name="git checkout",
            )

            verified = self._workspace.verify_cloned_tree(tool_id)
            return CloneResult(pinned_commit_sha=commit_sha, workspace=verified)
        except Exception:
            with contextlib.suppress(Exception):
                self._workspace.cleanup_workspace(tool_id)
            raise

    async def _run_git(
        self,
        argv: list[str],
        *,
        cwd: Path,
        timeout_seconds: float,
        cancel_event: asyncio.Event | None,
        step_name: str,
        proxy_url: str | None = None,
    ) -> str:
        if cancel_event is not None and cancel_event.is_set():
            raise RepositoryCloneError(f"{step_name} cancelled before start.", cancelled=True)

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(cwd),
                env=_sanitized_git_env(proxy_url=proxy_url),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,  # so helpers like git-remote-https die with it
            )
        except (FileNotFoundError, OSError) as exc:
            raise RepositoryCloneError(
                f"Failed to invoke Git binary for {step_name}: {exc}"
            ) from exc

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
                    _kill_group(proc)
                    comm_task.cancel()
                    with contextlib.suppress(BaseException):
                        await comm_task
                    with contextlib.suppress(BaseException):
                        await proc.wait()
                    raise RepositoryCloneError(
                        f"{step_name} cancelled by operator.", cancelled=True
                    )
                if not comm_task.done():
                    _kill_group(proc)
                    comm_task.cancel()
                    with contextlib.suppress(BaseException):
                        await comm_task
                    with contextlib.suppress(BaseException):
                        await proc.wait()
                    raise RepositoryCloneError(
                        f"{step_name} timed out after {int(timeout_seconds)}s.", timed_out=True
                    )
                stdout_bytes, stderr_bytes = await comm_task
            else:
                try:
                    stdout_bytes, stderr_bytes = await asyncio.wait_for(
                        comm_task, timeout=timeout_seconds
                    )
                except TimeoutError as exc:
                    _kill_group(proc)
                    with contextlib.suppress(Exception):
                        await comm_task
                    raise RepositoryCloneError(
                        f"{step_name} timed out after {int(timeout_seconds)}s.", timed_out=True
                    ) from exc
        except ValidationAppError:
            raise
        finally:
            # Also reached when this task is cancelled, e.g. at shutdown.
            if proc.returncode is None:
                _kill_group(proc)

        if proc.returncode != 0:
            err_msg = stderr_bytes.decode("utf-8", errors="replace").strip()
            # Truncate and sanitize error detail
            err_preview = err_msg[:400] if err_msg else f"exit code {proc.returncode}"
            raise RepositoryCloneError(f"{step_name} failed: {err_preview}")

        return stdout_bytes.decode("utf-8", errors="replace")
