"""Exclusive ownership of the SQLite database, and the backup before migration (ADR-016).

One process may open or migrate a database. Ownership is an advisory `flock` on
`<database>.lock`, taken once per process and shared by every user inside it, so
`app.serve` and `migrations/env.py` cannot block each other. The kernel drops the
lock when the process dies; the lock file itself is never deleted.

Backends older than this module take no lock. They are found by their open file
descriptors and byte-range locks, because an idle SQLite connection holds no
transaction that an exclusive-access probe would be guaranteed to hit.
"""

from __future__ import annotations

import fcntl
import hashlib
import logging
import os
import sqlite3
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.engine import make_url

logger = logging.getLogger(__name__)

_PROC = Path("/proc")


class DatabaseGuardError(RuntimeError):
    """The database cannot be owned or preserved safely; do not open or migrate it."""


class DatabaseInUseError(DatabaseGuardError):
    """Another process owns or holds open this database."""


_registry_guard = threading.Lock()
_held: dict[Path, int] = {}
_prepared: set[str] = set()


def sqlite_database_path(database_url: str) -> Path | None:
    """Resolved file path, or None for in-memory and non-SQLite databases.

    `file:` URIs and query options are refused: they would name a file that is
    neither locked nor backed up.
    """
    url = make_url(database_url)
    if not url.drivername.startswith("sqlite"):
        return None
    name = url.database
    if url.query or (name and name.startswith("file:")):
        raise DatabaseGuardError("SQLite URIs and URL query options are not supported.")
    if not name or name == ":memory:":
        return None
    return Path(name).resolve()


def read_only_connection(path: Path) -> sqlite3.Connection:
    """A connection that cannot write the database or its write-ahead log.

    Closing an ordinary connection checkpoints and deletes a leftover WAL, which
    rewrites the database before anything has been backed up. Never `immutable`:
    that would ignore the WAL.
    """
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)


def mark_prepared(database_url: str) -> None:
    """Record that this process has locked and migrated the database."""
    path = sqlite_database_path(database_url)
    _prepared.add(str(path) if path is not None else database_url)


def require_prepared(database_url: str) -> None:
    path = sqlite_database_path(database_url)
    if (str(path) if path is not None else database_url) not in _prepared:
        raise DatabaseGuardError(
            "The database has not been checked and migrated. Start with `python -m app.serve`."
        )


def acquire_database_lock(database_url: str) -> Path | None:
    """Take this process's ownership of the database; a no-op if it already has it.

    The lock lasts until the process exits.
    """
    path = sqlite_database_path(database_url)
    if path is None:
        return None
    with _registry_guard:
        if path in _held:
            return path
        path.parent.mkdir(parents=True, exist_ok=True)
        _reject_hard_links(path)
        lock_path = path.with_name(path.name + ".lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            raise DatabaseInUseError(
                f"Another CyberSentinelAI backend owns the database at {path}."
            ) from exc
        # Diagnostic only; nothing ever acts on this value.
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode())
        _held[path] = fd
    return path


def _reject_hard_links(path: Path) -> None:
    """A second name for the same file would get a second lock."""
    try:
        info = path.stat()
    except FileNotFoundError:
        return
    if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
        raise DatabaseGuardError(f"The database at {path} has more than one hard link.")


def foreign_database_holders(path: Path, *, proc: Path = _PROC) -> list[int]:
    """PIDs of other processes with the database, WAL or shared-memory file open or locked.

    Descriptors are visible for this user's processes (including idle connections
    that have never run a query); `/proc/locks` also covers other users' locks.
    """
    if not (proc / "locks").exists():
        raise DatabaseGuardError("Cannot inspect /proc to prove no other process has the database.")
    targets: set[tuple[int, int, int]] = set()
    for suffix in ("", "-wal", "-shm"):
        try:
            info = os.stat(f"{path}{suffix}")
        except FileNotFoundError:
            continue
        targets.add((os.major(info.st_dev), os.minor(info.st_dev), info.st_ino))
    if not targets:
        return []

    own = os.getpid()
    holders: set[int] = set()
    for entry in proc.iterdir():
        if not entry.name.isdigit() or int(entry.name) == own:
            continue
        try:
            descriptors = list((entry / "fd").iterdir())
        except OSError:
            continue  # exited, or another user's process
        for descriptor in descriptors:
            try:
                info = os.stat(descriptor)
            except OSError:
                continue
            if (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino) in targets:
                holders.add(int(entry.name))
                break

    for line in (proc / "locks").read_text().splitlines():
        fields = line.split()
        if len(fields) > 1 and fields[1] == "->":  # a blocked waiter
            del fields[1]
        if len(fields) < 6:
            continue
        try:
            pid = int(fields[4])
            major, minor, inode = fields[5].split(":")
            key = (int(major, 16), int(minor, 16), int(inode))
        except ValueError:
            continue
        if key in targets and pid != own:
            holders.add(pid)
    return sorted(holders)


def require_no_foreign_holders(path: Path) -> None:
    holders = foreign_database_holders(path)
    if holders:
        raise DatabaseInUseError(
            f"Process(es) {', '.join(map(str, holders))} have {path} open. "
            "Close the older backend or database tool and start again."
        )


def current_revision(path: Path) -> tuple[str | None, bool]:
    """(Alembic revision, whether the database has any table). Reads only."""
    if not path.exists() or path.stat().st_size == 0:
        return None, False
    try:
        connection = read_only_connection(path)
        try:
            tables = {
                row[0]
                for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            if "alembic_version" not in tables:
                return None, bool(tables)
            row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
            return (str(row[0]) if row else None), True
        finally:
            connection.close()
    except sqlite3.Error as exc:
        # For example a hot rollback journal, which only a writer can recover.
        raise DatabaseGuardError(
            f"The database at {path} cannot be read without modifying it ({exc}). "
            "It was left as it is; copy it and its companion files before repairing it."
        ) from exc


def backup_database(path: Path, *, label: str) -> Path:
    """Copy through SQLite's online backup API into a new file, and verify the copy.

    The source is opened read-only, so a failed backup leaves it and its WAL as found.
    """
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    directory = path.parent / "backups"
    destination = directory / f"{path.name}.{label}.{stamp}.bak"
    digest_file = Path(f"{destination}.sha256")
    created = False
    try:
        directory.mkdir(mode=0o700, exist_ok=True)
        # O_EXCL: an existing backup is never overwritten.
        os.close(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        created = True
        source = read_only_connection(path)
        try:
            copy = sqlite3.connect(destination)
            try:
                source.backup(copy)
                if copy.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise DatabaseGuardError("The database backup failed its integrity check.")
                if _row_counts(copy) != _row_counts(source):
                    raise DatabaseGuardError("The database backup does not match the original.")
            finally:
                copy.close()
        finally:
            source.close()
        digest = hashlib.sha256(destination.read_bytes()).hexdigest()
        digest_file.write_text(f"{digest}  {destination.name}\n")
        _sync(destination, digest_file, directory)
    except (sqlite3.Error, OSError, DatabaseGuardError) as exc:
        if created:  # our own partial copy, never the original
            for partial in (digest_file, destination):
                partial.unlink(missing_ok=True)
        raise DatabaseGuardError(f"Database backup failed: {exc}") from exc
    logger.info("Database backed up before migration", extra={"backup": str(destination)})
    return destination


def _sync(*paths: Path) -> None:
    """Make the backup durable before anything changes the original."""
    for path in paths:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _row_counts(connection: sqlite3.Connection) -> dict[str, int]:
    names = [
        str(row[0])
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
    ]
    counts = {}
    for name in names:
        quoted = name.replace('"', '""')
        # Identifiers come from this database's own schema and are quoted.
        query = f'SELECT COUNT(*) FROM "{quoted}"'  # noqa: S608
        counts[name] = int(connection.execute(query).fetchone()[0])
    return counts
