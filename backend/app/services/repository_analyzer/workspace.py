"""Managed per-tool repository workspace with strict path containment (Milestone 1).

Security invariants:
- Every imported repository lives strictly inside `<base_dir>/<tool_id>/repo`.
- Rejects path traversal, symlinks escaping the repository root, excessive path
  depth, excessive file count, and oversized repository trees.
- Cleanup removes the entire `<tool_id>` workspace atomically/safely without ever
  following symlinks outside `base_dir`.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from app.core.exceptions import ValidationAppError

DEFAULT_MAX_REPO_BYTES = 150 * 1024 * 1024  # 150 MiB unpacked ceiling
DEFAULT_MAX_FILES = 5_000
DEFAULT_MAX_PATH_DEPTH = 25


def _validate_uuid(value: str) -> str:
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError("tool_id must be a canonical UUID.") from exc
    if str(parsed) != value:
        raise ValidationAppError("tool_id must be a lowercase canonical UUID.")
    return value


@dataclass(frozen=True, slots=True)
class WorkspaceSafetyLimits:
    """Configurable filesystem safety bounds for cloned repositories."""

    max_total_bytes: int = DEFAULT_MAX_REPO_BYTES
    max_file_count: int = DEFAULT_MAX_FILES
    max_path_depth: int = DEFAULT_MAX_PATH_DEPTH


@dataclass(frozen=True, slots=True)
class WorkspaceVerificationResult:
    """Verified filesystem inventory stats for a cloned repository."""

    repo_path: Path
    workspace_relpath: str
    file_count: int
    total_bytes: int
    max_depth_observed: int


class RepositoryWorkspaceManager:
    """Owns isolated per-tool repository directories under `<work_dir>/tool_repos`."""

    def __init__(
        self,
        base_dir: Path,
        *,
        limits: WorkspaceSafetyLimits | None = None,
    ) -> None:
        self._base_dir = base_dir.resolve()
        self._limits = limits or WorkspaceSafetyLimits()

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    @property
    def limits(self) -> WorkspaceSafetyLimits:
        return self._limits

    def get_tool_root(self, tool_id: str) -> Path:
        _validate_uuid(tool_id)
        candidate = (self._base_dir / tool_id).resolve()
        try:
            candidate.relative_to(self._base_dir)
        except ValueError as exc:
            raise ValidationAppError("Workspace path escapes managed repository root.") from exc
        return candidate

    def get_repo_dir(self, tool_id: str) -> tuple[Path, str]:
        tool_root = self.get_tool_root(tool_id)
        repo_path = (tool_root / "repo").resolve()
        try:
            repo_path.relative_to(self._base_dir)
        except ValueError as exc:
            raise ValidationAppError("Repository path escapes managed repository root.") from exc
        return repo_path, f"{tool_id}/repo"

    def prepare_clean_repo_dir(self, tool_id: str) -> tuple[Path, str]:
        """Remove any stale workspace for `tool_id` and create a fresh empty parent dir."""
        self.cleanup_workspace(tool_id)
        tool_root = self.get_tool_root(tool_id)
        tool_root.mkdir(parents=True, exist_ok=True)
        if tool_root.is_symlink():
            raise ValidationAppError("Tool workspace directory must not be a symlink.")
        return self.get_repo_dir(tool_id)

    def resolve_safe_relpath(self, relpath: str) -> Path:
        """Resolve a stored `<tool_id>/repo` relpath strictly inside `base_dir`."""
        if not isinstance(relpath, str) or not relpath.strip():
            raise ValidationAppError("Workspace relative path must be non-empty.")
        if relpath.startswith("/") or "\\" in relpath or ".." in Path(relpath).parts:
            raise ValidationAppError("Workspace relative path contains forbidden traversal.")
        candidate = (self._base_dir / relpath).resolve()
        try:
            candidate.relative_to(self._base_dir)
        except ValueError as exc:
            raise ValidationAppError("Workspace path escapes managed directory.") from exc
        if candidate.is_symlink():
            raise ValidationAppError("Workspace path cannot be a symlink.")
        return candidate

    def verify_cloned_tree(self, tool_id: str) -> WorkspaceVerificationResult:
        """Walk the cloned repository without following symlinks and enforce all safety bounds."""
        repo_path, relpath = self.get_repo_dir(tool_id)
        if not repo_path.exists() or not repo_path.is_dir() or repo_path.is_symlink():
            raise ValidationAppError("Cloned repository directory is missing or unsafe.")

        resolved_root = repo_path.resolve()
        file_count = 0
        total_bytes = 0
        max_depth_observed = 0

        for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            current_dir = Path(dirpath)
            rel_dir = current_dir.relative_to(resolved_root)
            depth = len(rel_dir.parts)
            if depth > max_depth_observed:
                max_depth_observed = depth
            if depth > self._limits.max_path_depth:
                raise ValidationAppError(
                    f"Repository exceeds maximum directory depth ({self._limits.max_path_depth})."
                )

            # Skip .git internal metadata from working-tree inspection,
            # but verify .git itself is not a symlink.
            if ".git" in dirnames:
                git_entry = current_dir / ".git"
                if git_entry.is_symlink():
                    raise ValidationAppError("Repository contains a symlinked .git directory.")
                dirnames.remove(".git")

            for dname in list(dirnames):
                dpath = current_dir / dname
                if dpath.is_symlink():
                    self._check_symlink_containment(dpath, resolved_root)
                    rel_item = dpath.relative_to(resolved_root)
                    raise ValidationAppError(
                        f"Repository contains prohibited directory symlink: {rel_item}"
                    )

            for fname in filenames:
                fpath = current_dir / fname
                file_depth = depth + 1
                if file_depth > max_depth_observed:
                    max_depth_observed = file_depth
                if file_depth > self._limits.max_path_depth:
                    raise ValidationAppError(
                        f"Repository exceeds maximum path depth ({self._limits.max_path_depth})."
                    )
                if fpath.is_symlink():
                    self._check_symlink_containment(fpath, resolved_root)
                    rel_item = fpath.relative_to(resolved_root)
                    raise ValidationAppError(
                        f"Repository contains prohibited file symlink: {rel_item}"
                    )

                file_count += 1
                if file_count > self._limits.max_file_count:
                    raise ValidationAppError(
                        f"Repository exceeds maximum file count ({self._limits.max_file_count})."
                    )
                try:
                    stat_res = fpath.lstat()
                except OSError as exc:
                    raise ValidationAppError(f"Failed to stat repository file: {exc}") from exc
                total_bytes += stat_res.st_size
                if total_bytes > self._limits.max_total_bytes:
                    max_b = self._limits.max_total_bytes
                    raise ValidationAppError(
                        f"Repository exceeds maximum size limit ({max_b} bytes)."
                    )

        return WorkspaceVerificationResult(
            repo_path=resolved_root,
            workspace_relpath=relpath,
            file_count=file_count,
            total_bytes=total_bytes,
            max_depth_observed=max_depth_observed,
        )

    @staticmethod
    def _check_symlink_containment(symlink_path: Path, repo_root: Path) -> None:
        try:
            target = symlink_path.resolve(strict=False)
            target.relative_to(repo_root)
        except ValueError as exc:
            raise ValidationAppError(
                f"Symlink escape detected outside repository root: {symlink_path.name}"
            ) from exc

    def cleanup_workspace(self, tool_id: str) -> None:
        """Safely remove `<base_dir>/<tool_id>` if present."""
        tool_root = self.get_tool_root(tool_id)
        if tool_root.is_symlink():
            tool_root.unlink(missing_ok=True)
            return
        if tool_root.exists():
            shutil.rmtree(tool_root, ignore_errors=False)
