"""One backend per database, safe migration and the pre-0018 backup (ADR-016)."""

from __future__ import annotations

import os
import signal
import sqlite3
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from app.core.config import Settings
from app.core.database_guard import (
    DatabaseGuardError,
    DatabaseInUseError,
    acquire_database_lock,
    current_revision,
    foreign_database_holders,
    require_no_foreign_holders,
)
from app.serve import prepare_database
from tests.conftest import BACKEND_ROOT, TEST_API_TOKEN

HEAD = "20261224_0025"
OLD = "20261218_0015"


def _url(path: Path) -> str:
    return f"sqlite+aiosqlite:///{path}"


def _env(database: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CYBERSENTINEL_")}
    env.update(
        CYBERSENTINEL_DATABASE_URL=_url(database),
        CYBERSENTINEL_WORK_DIR=str(database.parent / "work"),
        CYBERSENTINEL_API_TOKEN=TEST_API_TOKEN,
        CYBERSENTINEL_ENV="testing",
        PYTHONPATH=str(BACKEND_ROOT),
        PYTHONDONTWRITEBYTECODE="1",
    )
    return env


@contextmanager
def _child(code: str, *args: str) -> Iterator[subprocess.Popen[str]]:
    """A process that runs `code`, prints `ready` and then waits to be killed."""
    process = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            "-c",
            code + "\nprint('ready', flush=True)\nimport time; time.sleep(60)",
            *args,
        ],
        stdout=subprocess.PIPE,
        text=True,
        env=_env(Path(args[0])),
        cwd=BACKEND_ROOT,
    )
    try:
        assert process.stdout is not None
        assert process.stdout.readline().strip() == "ready"
        yield process
    finally:
        process.kill()
        process.wait(timeout=10)


def _alembic(
    database: Path, *arguments: str, cwd: Path = BACKEND_ROOT, **extra: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            str(BACKEND_ROOT / "alembic.ini"),
            *(arguments or ("upgrade", "head")),
        ],
        env=_env(database) | {"CYBERSENTINEL_ENV": "development"} | extra,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
    )


_LOCK = (
    "import sys\nfrom app.core.database_guard import acquire_database_lock\n"
    "acquire_database_lock('sqlite+aiosqlite:///' + sys.argv[1])"
)
# Opens the database and never runs a statement: no transaction, no SQLite lock.
_IDLE = "import sqlite3, sys\nconnection = sqlite3.connect(sys.argv[1])"
_IDLE_USED = (
    _IDLE  # noqa: S608
    + "\nconnection.execute('PRAGMA journal_mode=WAL')\n"
    + "connection.execute('SELECT count(*) FROM sqlite_master').fetchone()"
)


def test_migration_runs_while_this_process_already_owns_the_lock(tmp_path: Path) -> None:
    database = tmp_path / "a.db"
    settings = Settings(_env_file=None, database_url=_url(database), api_token=TEST_API_TOKEN)
    prepare_database(settings)  # takes the lock, then env.py takes it again
    prepare_database(settings)
    assert current_revision(database)[0] == HEAD
    assert not (tmp_path / "backups").exists(), "a new database needs no backup"


def test_second_backend_and_manual_alembic_are_refused(tmp_path: Path) -> None:
    database = tmp_path / "b.db"
    with _child(_LOCK, str(database)):
        with pytest.raises(DatabaseInUseError):
            acquire_database_lock(_url(database))
        refused = _alembic(database)
        assert refused.returncode != 0 and "owns the database" in refused.stderr
        assert not database.exists(), "nothing was created or migrated"
    allowed = _alembic(database)
    assert allowed.returncode == 0, allowed.stderr
    assert current_revision(database)[0] == HEAD


def test_lock_is_released_by_sigkill_and_is_not_inherited(tmp_path: Path) -> None:
    database = tmp_path / "c.db"
    code = (
        _LOCK + "\nimport subprocess\n"
        "helper = subprocess.Popen(['sleep', '30'])\nprint(helper.pid, file=sys.stderr, flush=True)"
    )
    helper_pid = None
    process = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            "-c",
            code + "\nprint('ready', flush=True)\nimport time; time.sleep(60)",
            str(database),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_env(database),
        cwd=BACKEND_ROOT,
    )
    try:
        assert process.stdout is not None and process.stderr is not None
        assert process.stdout.readline().strip() == "ready"
        helper_pid = int(process.stderr.readline())
        process.send_signal(signal.SIGKILL)
        process.wait(timeout=10)
        os.kill(helper_pid, 0)  # the child outlived its parent
        assert (tmp_path / "c.db.lock").exists(), "the lock file is left in place"
        assert acquire_database_lock(_url(database)) == database
    finally:
        if helper_pid is not None:
            os.kill(helper_pid, signal.SIGKILL)
        if process.poll() is None:
            process.kill()


def test_hard_linked_database_is_refused(tmp_path: Path) -> None:
    database = tmp_path / "d.db"
    database.write_bytes(b"")
    os.link(database, tmp_path / "alias.db")
    with pytest.raises(DatabaseGuardError, match="hard link"):
        acquire_database_lock(_url(database))


@pytest.mark.parametrize("code", [_IDLE, _IDLE_USED], ids=["never-queried", "idle-wal"])
async def test_an_idle_older_connection_is_detected(tmp_path: Path, code: str) -> None:
    database = tmp_path / "e.db"
    _database_at(database, OLD)
    with _child(code, str(database)) as process:
        assert process.pid in foreign_database_holders(database)
        with pytest.raises(DatabaseInUseError, match=str(process.pid)):
            require_no_foreign_holders(database)
        refused = _alembic(database)
        assert refused.returncode != 0
        assert current_revision(database)[0] == OLD
        assert not (tmp_path / "backups").exists()
    deadline = time.monotonic() + 5
    while foreign_database_holders(database) and time.monotonic() < deadline:
        time.sleep(0.05)  # noqa: ASYNC251
    require_no_foreign_holders(database)


def _database_at(database: Path, revision: str) -> None:
    """Migrate in a child process, so that this one does not take the database lock."""
    result = _alembic(database, "upgrade", revision)
    assert result.returncode == 0, result.stderr


async def _old_database_with_wal(database: Path) -> None:
    """Schema 0015 with a committed row that exists only in the write-ahead log."""
    _database_at(database, OLD)
    code = (
        "import os, signal, sqlite3, sys\n"
        "c = sqlite3.connect(sys.argv[1])\n"
        "c.execute('PRAGMA journal_mode=WAL'); c.execute('PRAGMA wal_autocheckpoint=0')\n"
        "c.execute('CREATE TABLE marker (value TEXT)')\n"
        "c.execute(\"INSERT INTO marker VALUES ('kept')\"); c.commit()\n"
        "os.kill(os.getpid(), signal.SIGKILL)\n"
    )
    subprocess.run([sys.executable, "-c", code, str(database)], check=False, timeout=30)  # noqa: S603, ASYNC221
    assert Path(f"{database}-wal").stat().st_size > 0  # noqa: ASYNC240


async def test_backup_precedes_migration_and_includes_wal_data(tmp_path: Path) -> None:
    database = tmp_path / "f.db"
    await _old_database_with_wal(database)

    result = _alembic(database)

    assert result.returncode == 0, result.stderr
    assert current_revision(database)[0] == HEAD
    (backup,) = (tmp_path / "backups").glob("*.bak")
    assert backup.stat().st_mode & 0o777 == 0o600
    assert Path(f"{backup}.sha256").exists()  # noqa: ASYNC240
    copy = sqlite3.connect(backup)
    try:
        assert copy.execute("SELECT value FROM marker").fetchone() == ("kept",)
        assert copy.execute("SELECT version_num FROM alembic_version").fetchone() == (OLD,)
    finally:
        copy.close()
    original = sqlite3.connect(database)
    try:
        assert original.execute("SELECT value FROM marker").fetchone() == ("kept",)
    finally:
        original.close()


async def test_failed_backup_leaves_the_database_unmigrated(tmp_path: Path) -> None:
    database = tmp_path / "g.db"
    await _old_database_with_wal(database)
    (tmp_path / "backups").write_text("not a directory")

    result = _alembic(database)

    assert result.returncode != 0
    assert current_revision(database)[0] == OLD
    connection = sqlite3.connect(database)
    try:
        assert connection.execute("SELECT value FROM marker").fetchone() == ("kept",)
    finally:
        connection.close()


def test_serve_exits_with_a_distinct_code_when_the_database_is_owned(tmp_path: Path) -> None:
    database = tmp_path / "h.db"
    with _child(_LOCK, str(database)):
        result = subprocess.run(
            [sys.executable, "-m", "app.serve"],
            env=_env(database) | {"CYBERSENTINEL_BACKEND_PORT": "0" if False else "18999"},
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert result.returncode == 75, result.stderr
