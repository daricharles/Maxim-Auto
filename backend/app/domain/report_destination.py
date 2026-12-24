"""Where exported reports may be written, and how they are written (AGENTS.md: results).

Reports are saved under a user-selected directory, with the operating system's Desktop as the
default when it can be resolved. The path is never assumed: it comes from the XDG user
directories (or `XDG_DESKTOP_DIR`), and when nothing can be resolved the caller must ask.

A destination is untrusted input. It must be absolute, an existing real directory the process
can write to, and not inside a protected location (system directories, credential
directories, or the application's own data). Files are written with a unique name and are never
overwritten: an export always creates a new immutable file.
"""

from __future__ import annotations

import errno
import os
import re
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path

from app.core.exceptions import ValidationAppError

MAX_PATH_LENGTH = 4096
MAX_NAME_PART = 40
_SYSTEM_PREFIXES = (
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib32",
    "/lib64",
    "/run",
    "/var/lib",
    "/var/run",
    "/root",
)
# Directories under the user's home that hold credentials or this application's own state.
_PROTECTED_HOME_PARTS = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".config",
    ".local/share",
    ".mozilla",
    ".password-store",
)
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
REASON_DESTINATION_REQUIRED = "report_destination_required"
REASON_DESTINATION_INVALID = "report_destination_invalid"


def _invalid(message: str) -> ValidationAppError:
    return ValidationAppError(message, details={"reason": REASON_DESTINATION_INVALID})


def destination_required() -> ValidationAppError:
    return ValidationAppError(
        "No report directory is configured and the Desktop folder could not be determined. "
        "Choose a directory in Settings.",
        details={"reason": REASON_DESTINATION_REQUIRED},
    )


def _is_under(path: Path, base: Path) -> bool:
    return path == base or base in path.parents


def validate_report_directory(raw: str, *, home: Path, protected: Sequence[Path] = ()) -> Path:
    """Return the resolved directory, or raise a validation error naming the problem."""
    if not isinstance(raw, str) or not raw.strip():
        raise _invalid("Report directory must not be empty.")
    if len(raw) > MAX_PATH_LENGTH or "\x00" in raw:
        raise _invalid("Report directory is not a valid path.")
    candidate = Path(raw.strip())
    if not candidate.is_absolute():
        raise _invalid("Report directory must be an absolute path.")
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise _invalid("Report directory does not exist or cannot be resolved.") from exc
    if not resolved.is_dir():
        raise _invalid("Report directory is not a directory.")
    if resolved == Path(resolved.anchor):
        raise _invalid("Report directory must not be the filesystem root.")
    for prefix in _SYSTEM_PREFIXES:
        if _is_under(resolved, Path(prefix)):
            raise _invalid("Report directory must not be a system directory.")
    real_home = home.resolve()
    if resolved == real_home:
        # The home directory itself is fine to refuse: it is where credentials live.
        raise _invalid("Choose a folder inside your home directory, not the home directory.")
    for part in _PROTECTED_HOME_PARTS:
        if _is_under(resolved, real_home / part):
            raise _invalid("Report directory must not be a credential or application directory.")
    for guarded in protected:
        try:
            base = guarded.resolve()
        except (OSError, RuntimeError):
            continue
        if _is_under(resolved, base) or _is_under(base, resolved):
            raise _invalid("Report directory must not contain or sit inside application data.")
    if not os.access(resolved, os.W_OK | os.X_OK):
        raise _invalid("Report directory is not writable.")
    return resolved


def resolve_desktop_directory(*, environ: Mapping[str, str], home: Path) -> Path | None:
    """The OS Desktop folder from the XDG user directories, or None when it cannot be known."""
    candidates: list[str] = []
    configured = environ.get("XDG_DESKTOP_DIR")
    if configured:
        candidates.append(configured)
    config_home = Path(environ.get("XDG_CONFIG_HOME") or (home / ".config"))
    try:
        text = (config_home / "user-dirs.dirs").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        match = re.match(r'^\s*XDG_DESKTOP_DIR\s*=\s*"?([^"\n]+)"?\s*$', line)
        if match:
            candidates.append(match.group(1).replace("$HOME", str(home)))
    candidates.append(str(home / "Desktop"))
    for candidate in candidates:
        try:
            return validate_report_directory(candidate, home=home)
        except ValidationAppError:
            continue
    return None


def safe_name_part(value: str, *, fallback: str) -> str:
    cleaned = _UNSAFE_NAME.sub("-", value).strip("-._")[:MAX_NAME_PART]
    return cleaned or fallback


def report_filename(
    *, tools: Sequence[str], llms: Sequence[str], target: str, stamp: str, unique: str
) -> str:
    """`cybersentinel_<tool>_<llm>_<target>_<UTC time>_<id>.json`, every part sanitized."""
    tool = "+".join(safe_name_part(t, fallback="tool") for t in tools) or "no-tool"
    llm = "+".join(safe_name_part(m, fallback="llm") for m in llms) or "no-llm"
    return (
        f"cybersentinel_{tool[:80]}_{llm[:80]}_{safe_name_part(target, fallback='target')}"
        f"_{stamp}_{safe_name_part(unique, fallback='x')[:12]}.json"
    )


def write_new_file(directory: Path, filename: str, data: bytes) -> Path:
    """Create `directory/filename` atomically and never overwrite anything.

    The bytes are written to a private temporary file in the same directory, flushed, then
    hard-linked to the final name (which fails if the name exists) and the temporary name
    removed. Where the filesystem cannot hard-link, the final name is created with O_EXCL and
    written directly, and removed again on failure, so a partial report is never left behind.
    """
    if filename != Path(filename).name or not filename.endswith(".json"):
        raise _invalid("Report file name is not valid.")
    final = directory / filename
    temp = directory / f".{filename}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temp, final)
        except FileExistsError:
            raise
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EXDEV, errno.EMLINK):
                raise
            _write_exclusive(final, data)
    finally:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass
    _fsync_directory(directory)
    return final


def _write_exclusive(final: Path, data: bytes) -> None:
    fd = os.open(final, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.unlink(final)
        except FileNotFoundError:
            pass
        raise


def _fsync_directory(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
