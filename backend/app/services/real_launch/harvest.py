"""Harvesting a finished scan's output through the reaper (ADR-020 §7.8.2, U-1; ADR-017 Q-16).

The backend never reads the staging directory: the reaper owns it and serves a validated manifest
and bounded chunks. This module pulls each listed file, checks it against the manifest's size and
SHA-256, and writes it into a **new** destination directory with atomic renames. A destination
that already exists is refused (an assessment record is immutable; a rerun never overwrites).

Nothing the tool wrote is trusted: paths are re-validated here, the caps are enforced again on the
bytes actually received, and a rejection the reaper reported (link, ACL, special file, odd name) is
returned as a recorded parser error, never silently dropped. Any inconsistency discards the whole
partial result.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from app.services.real_launch.clients import ClientUnavailable

CHUNK = 256 * 1024
MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 256
_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class HarvestSource(Protocol):
    def harvest_list(self, execution_id: str) -> dict[str, Any]: ...

    def harvest_read(
        self, execution_id: str, path: str, offset: int, length: int
    ) -> dict[str, Any]: ...


class HarvestError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class HarvestResult:
    destination: Path
    files: tuple[tuple[str, int, str], ...]  # (relative path, size, sha256)
    rejected: tuple[tuple[str, str], ...]  # (path, reason): parser errors to record


def _manifest(data: Mapping[str, Any]) -> tuple[list[tuple[str, int, str]], list[tuple[str, str]]]:
    files, rejected = data.get("files"), data.get("rejected")
    if not isinstance(files, list) or not isinstance(rejected, list) or len(files) > MAX_FILES:
        raise HarvestError("manifest_malformed")
    out: list[tuple[str, int, str]] = []
    total = 0
    for f in files:
        if not isinstance(f, dict) or set(f) != {"path", "size", "sha256"}:
            raise HarvestError("manifest_malformed")
        path, size, digest = f["path"], f["size"], f["sha256"]
        parts = path.split("/") if isinstance(path, str) else []
        if (
            not 1 <= len(parts) <= 9
            or not all(_PART.match(p) for p in parts)
            or isinstance(size, bool)
            or not isinstance(size, int)
            or not 0 <= size <= MAX_FILE
            or not isinstance(digest, str)
            or not _HEX64.match(digest)
        ):
            raise HarvestError("manifest_malformed")
        total += size
        out.append((path, size, digest))
    if total > MAX_TOTAL or len({p for p, _, _ in out}) != len(out):
        raise HarvestError("manifest_malformed")
    rej: list[tuple[str, str]] = []
    for r in rejected:
        if not isinstance(r, dict) or set(r) != {"path", "reason"}:
            raise HarvestError("manifest_malformed")
        rej.append((str(r["path"])[:128], str(r["reason"])[:32]))
    return out, rej


def _pull(source: HarvestSource, execution_id: str, path: str, size: int, digest: str) -> bytes:
    got, offset = bytearray(), 0
    while True:
        want = min(CHUNK, max(size - offset, 0) + 1)  # one byte past the end proves the end
        reply = source.harvest_read(execution_id, path, offset, want)
        raw = reply.get("data")
        if not isinstance(raw, str):
            raise HarvestError("chunk_malformed")
        try:
            chunk = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HarvestError("chunk_malformed") from exc
        if len(chunk) > want:
            raise HarvestError("chunk_oversized")
        got += chunk
        offset += len(chunk)
        if len(got) > size:
            raise HarvestError("file_grew")
        if len(chunk) < want:
            break
    if len(got) != size or hashlib.sha256(got).hexdigest() != digest:
        raise HarvestError("file_changed")
    return bytes(got)


def harvest_output(source: HarvestSource, execution_id: str, destination: Path) -> HarvestResult:
    """Copy the validated output into ``destination`` (which must not exist), or raise.

    On any failure nothing is left at ``destination``.
    """
    if destination.exists() or destination.is_symlink():
        raise HarvestError("destination_exists")
    parent = destination.parent
    try:
        listing = source.harvest_list(execution_id)
    except ClientUnavailable as exc:
        raise HarvestError("reaper_unavailable") from exc
    files, rejected = _manifest(listing)
    try:
        tmp = Path(tempfile.mkdtemp(prefix=".harvest-", dir=parent))
    except OSError as exc:
        raise HarvestError("destination_unwritable") from exc
    try:
        os.chmod(tmp, 0o700)
        for path, size, digest in files:
            try:
                content = _pull(source, execution_id, path, size, digest)
            except ClientUnavailable as exc:
                raise HarvestError("reaper_unavailable") from exc
            target = tmp.joinpath(*path.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(content)
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError as exc:
                raise HarvestError("destination_unwritable") from exc
        try:
            os.rename(tmp, destination)
        except OSError as exc:
            raise HarvestError("destination_exists") from exc
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return HarvestResult(destination, tuple(files), tuple(rejected))
