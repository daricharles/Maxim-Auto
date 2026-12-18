"""Application-owned atomic evidence storage with SHA-256 hashing (Gate D).

Security invariants:
- Never trusts scanner-supplied filenames or paths; all storage paths are strictly
  UUID-scoped (`<execution_id>/<evidence_id>.<ext>`).
- Rejects path traversal, symlinks, and oversized payloads.
- Writes atomically via temp file + fsync + `os.replace()`.
- Computes SHA-256 over the exact persisted bytes.
- Note: a hash provides integrity detection over stored bytes, not hardware immutability.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from app.core.exceptions import ValidationAppError
from app.domain.scanners import MAX_SCANNER_OUTPUT_BYTES

_ALLOWED_EXTENSIONS: frozenset[str] = frozenset({"json", "txt", "log", "sarif", "md"})


@dataclass(frozen=True, slots=True)
class StoredEvidenceBytes:
    """Result of atomically persisting bounded evidence bytes to disk."""

    storage_relpath: str
    size_bytes: int
    sha256_digest: str


def _validate_uuid(value: str, name: str) -> str:
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError(f"Invalid UUID for {name}.") from exc
    if str(parsed) != value:
        raise ValidationAppError(f"{name} must be canonical lowercase UUID.")
    return value


class LocalEvidenceStore:
    """Application-owned local filesystem evidence store."""

    def __init__(
        self,
        base_dir: Path,
        *,
        max_bytes: int = MAX_SCANNER_OUTPUT_BYTES,
    ) -> None:
        self._base_dir = base_dir.resolve()
        self._max_bytes = max_bytes

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def resolve_safe_path(self, relpath: str) -> Path:
        """Resolve a relative path strictly inside `base_dir`, rejecting traversal/symlinks."""
        if not isinstance(relpath, str) or not relpath.strip():
            raise ValidationAppError("Evidence relative path must be non-empty.")
        if relpath.startswith("/") or "\\" in relpath or ".." in Path(relpath).parts:
            raise ValidationAppError("Evidence relative path contains forbidden traversal.")
        candidate = (self._base_dir / relpath).resolve()
        try:
            candidate.relative_to(self._base_dir)
        except ValueError as exc:
            raise ValidationAppError(
                "Evidence path escapes application evidence directory."
            ) from exc
        if candidate.is_symlink():
            raise ValidationAppError("Evidence path cannot be a symlink.")
        return candidate

    def write_bytes(
        self,
        *,
        execution_id: str,
        evidence_id: str,
        extension: str,
        data: bytes,
    ) -> StoredEvidenceBytes:
        """Atomically persist bounded evidence bytes and compute SHA-256 over exact bytes."""
        _validate_uuid(execution_id, "execution_id")
        _validate_uuid(evidence_id, "evidence_id")
        if extension not in _ALLOWED_EXTENSIONS:
            raise ValidationAppError(f"Unsupported evidence file extension: {extension!r}.")
        if not isinstance(data, bytes):
            raise ValidationAppError("Evidence data must be bytes.")
        if len(data) > self._max_bytes:
            raise ValidationAppError(
                f"Evidence payload ({len(data)} bytes) exceeds max limit ({self._max_bytes} bytes)."
            )

        relpath = f"{execution_id}/{evidence_id}.{extension}"
        target_path = self.resolve_safe_path(relpath)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        if target_path.parent.is_symlink():
            raise ValidationAppError("Evidence execution directory cannot be a symlink.")

        tmp_path = target_path.parent / f".{evidence_id}.{extension}.tmp"
        digest = hashlib.sha256(data).hexdigest()

        try:
            with open(tmp_path, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

        return StoredEvidenceBytes(
            storage_relpath=relpath,
            size_bytes=len(data),
            sha256_digest=digest,
        )

    def read_and_verify(self, *, storage_relpath: str, expected_sha256: str) -> bytes:
        """Read persisted evidence bytes and verify exact-byte SHA-256 digest."""
        path = self.resolve_safe_path(storage_relpath)
        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected_sha256:
            raise ValidationAppError("Persisted evidence SHA-256 integrity verification failed.")
        return data
