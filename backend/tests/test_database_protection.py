"""Safety conditions of ADR-016: test isolation, explicit paths, ownership and migration.

Every database here is a temporary file. "Unchanged" always means the main file and
its write-ahead log are byte-identical; `-shm` is a rebuildable index and may differ.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core import database_guard
from app.core.config import Settings
from app.core.database_guard import (
    DatabaseGuardError,
    DatabaseInUseError,
    backup_database,
    current_revision,
    sqlite_database_path,
)
from app.db.session import DatabaseManager
from app.main import create_app
from app.serve import prepare_database
from tests import sandbox_guard
from tests.conftest import BACKEND_ROOT, TEST_API_TOKEN
from tests.test_database_guard import (
    _LOCK,
    HEAD,
    OLD,
    _alembic,
    _child,
    _database_at,
    _env,
    _url,
)

WRAPPER = BACKEND_ROOT.parent / "scripts" / "run_tests.sh"


def _files(database: Path) -> dict[str, str]:
    """Digests of the database, WAL and rollback journal that exist."""
    found = {}
    for suffix in ("", "-wal", "-journal"):
        path = Path(f"{database}{suffix}")
        if path.exists():
            found[suffix] = hashlib.sha256(path.read_bytes()).hexdigest()
    return found


def _killed_writer(database: Path, *statements: str) -> None:
    """Run statements in WAL mode and die without closing, leaving them in the log."""
    code = (
        "import os, signal, sqlite3, sys\n"
        "c = sqlite3.connect(sys.argv[1])\n"
        "c.execute('PRAGMA journal_mode=WAL'); c.execute('PRAGMA wal_autocheckpoint=0')\n"
        "c.execute('PRAGMA ignore_check_constraints=ON')\n"
        "for statement in sys.argv[2:]:\n"
        "    c.execute(statement)\n"
        "c.commit()\n"
        "os.kill(os.getpid(), signal.SIGKILL)\n"
    )
    subprocess.run(  # noqa: S603
        [sys.executable, "-c", code, str(database), *statements], check=False, timeout=30
    )
    assert Path(f"{database}-wal").stat().st_size > 0


def _with_wal(database: Path, revision: str, *statements: str, keep_shm: bool = True) -> None:
    _database_at(database, revision)
    _killed_writer(
        database,
        "CREATE TABLE marker (value TEXT)",
        "INSERT INTO marker VALUES ('kept')",
        *statements,
    )
    if not keep_shm:
        Path(f"{database}-shm").unlink()


def _backups(database: Path) -> list[Path]:
    return sorted((database.parent / "backups").glob("*.bak"))


def _query(database: Path, sql: str) -> object:
    connection = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)
    try:
        row = connection.execute(sql).fetchone()
        return row[0] if row else None
    finally:
        connection.close()


SHM = pytest.mark.parametrize("keep_shm", [True, False], ids=["with-shm", "without-shm"])


# --- Test isolation ------------------------------------------------------------


def test_direct_pytest_is_refused_before_collection(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if k != sandbox_guard.MARKER}
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
        cwd=BACKEND_ROOT,
        env=env | {"PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 4, output
    assert "scripts/run_tests.sh" in output and "collected" not in output


def test_the_marker_alone_is_not_trusted(tmp_path: Path) -> None:
    forged = {sandbox_guard.MARKER: "1"}
    reason = sandbox_guard.refusal_reason(forged, [tmp_path])
    assert reason is not None and str(tmp_path) in reason
    assert sandbox_guard.refusal_reason({}, []) is not None
    assert sandbox_guard.refusal_reason(forged, [tmp_path / "absent"]) is None


def test_real_data_directories_cannot_be_read_by_a_hand_built_child() -> None:
    existing = [d for d in sandbox_guard.protected_directories(os.environ) if d.is_dir()]
    assert existing, "this checkout has data directories to protect"
    for directory in existing:
        # A child of a child, with an empty environment and its own working directory.
        result = subprocess.run(  # noqa: S603
            ["/usr/bin/env", "-i", "/bin/sh", "-c", 'cd / && /bin/ls -A "$0"', str(directory)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode != 0 and "Permission denied" in result.stderr, directory


def test_the_wrapper_hides_a_database_from_every_descendant() -> None:
    """The canary is created outside the sandbox and hidden exactly like real data."""
    canary = os.environ["CYBERSENTINEL_TEST_CANARY"]
    probe = (
        "import sqlite3, subprocess, sys\n"
        "target = sys.argv[1]\n"
        "for attempt in (lambda: open(target, 'rb'), lambda: open(target, 'wb'),\n"
        "                lambda: sqlite3.connect(target).execute('SELECT 1 FROM sqlite_master')):\n"
        "    try:\n"
        "        attempt()\n"
        "    except (PermissionError, sqlite3.OperationalError):\n"
        "        continue\n"
        "    sys.exit('reached')\n"
        "nested = 'import sys; open(sys.argv[1])'\n"
        "child = subprocess.run([sys.executable, '-c', nested, target], env={}, cwd='/',\n"
        "                       capture_output=True, text=True)\n"
        "if 'PermissionError' not in child.stderr:\n"
        "    sys.exit('reached by a grandchild')\n"
        "print('blocked')\n"
    )
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", probe, canary],
        env={},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.stdout.strip() == "blocked", result.stderr
    with pytest.raises(PermissionError):
        os.listdir(Path(canary).parent)


def test_an_attempt_to_open_a_protected_database_is_recorded(tmp_path: Path) -> None:
    code = (
        "import sqlite3, sys\nfrom pathlib import Path\nfrom tests import sandbox_guard\n"
        "sandbox_guard.record_access([Path(sys.argv[1])])\n"
        "for name in (sys.argv[1] + '/a.db', 'file:' + sys.argv[1] + '/b.db?mode=ro'):\n"
        "    try:\n"
        "        sqlite3.connect(name, uri=True)\n"
        "    except PermissionError:\n"
        "        pass\n"
        "print(len(sandbox_guard.attempts))\n"
    )
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code, str(tmp_path)],
        cwd=BACKEND_ROOT,
        env=_env(tmp_path / "unused.db"),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.stdout.strip() == "2", result.stderr
    assert list(tmp_path.iterdir()) == []


# --- Explicit paths ------------------------------------------------------------


def test_stored_data_has_no_default_location(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CYBERSENTINEL_DATABASE_URL")
    monkeypatch.delenv("CYBERSENTINEL_WORK_DIR")
    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None)
    assert {item["loc"][0] for item in error.value.errors()} == {"database_url", "work_dir"}


@pytest.mark.parametrize(
    "url",
    [
        "sqlite+aiosqlite:///./data/cybersentinel.db",
        "sqlite:///cybersentinel.db",
        "sqlite:///~/cybersentinel.db",
        "sqlite+aiosqlite://",
        "sqlite:///:memory:",
        "sqlite:///file:/tmp/x.db?uri=true",
        "sqlite:////tmp/x.db?mode=ro",
    ],
)
def test_ambiguous_database_urls_are_rejected(url: str) -> None:
    with pytest.raises(ValidationError, match="database_url"):
        Settings(_env_file=None, database_url=url)


@pytest.mark.parametrize("value", ["", "  ", "data/work", "./work", "/", "/tmp/.."])  # noqa: S108
def test_work_dir_must_be_a_usable_absolute_path(value: str) -> None:
    with pytest.raises(ValidationError, match="work_dir"):
        Settings(_env_file=None, work_dir=value)


def test_testing_mode_is_confined_to_temporary_files(tmp_path: Path) -> None:
    outside = BACKEND_ROOT.parent / "never-created"
    for override in (
        {"database_url": f"sqlite:///{outside}/a.db"},
        {"work_dir": outside},
    ):
        with pytest.raises(ValidationError, match="env=testing"):
            Settings(_env_file=None, env="testing", **override)
    link = tmp_path / "out"
    link.symlink_to(BACKEND_ROOT.parent)
    with pytest.raises(ValidationError, match="env=testing"):
        Settings(_env_file=None, env="testing", work_dir=link / "work")
    assert not outside.exists()


def test_guard_refuses_sqlite_uris_it_cannot_lock() -> None:
    for url in ("sqlite:///file:x.db", "sqlite:////tmp/x.db?uri=true"):
        with pytest.raises(DatabaseGuardError):
            sqlite_database_path(url)


def test_serve_refuses_a_relative_url_without_touching_what_it_names(tmp_path: Path) -> None:
    (tmp_path / "data").mkdir()
    database = tmp_path / "data" / "cybersentinel.db"
    database.write_bytes(b"somebody else's database")
    env = _env(database) | {
        "CYBERSENTINEL_ENV": "development",
        "CYBERSENTINEL_DATABASE_URL": "sqlite+aiosqlite:///./data/cybersentinel.db",
    }
    result = subprocess.run(
        [sys.executable, "-m", "app.serve"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 78, result.stderr
    assert str(database) in result.stderr and TEST_API_TOKEN not in result.stderr
    assert database.read_bytes() == b"somebody else's database"
    assert sorted(p.name for p in database.parent.iterdir()) == ["cybersentinel.db"]


# --- Factory and lock lifecycle --------------------------------------------------


def _development(database: Path) -> Settings:
    return Settings(
        _env_file=None,
        env="development",
        database_url=_url(database),
        work_dir=database.parent / "work",
        api_token=TEST_API_TOKEN,
    )


def test_factory_refuses_a_database_nothing_has_prepared(tmp_path: Path) -> None:
    database = tmp_path / "a.db"
    with pytest.raises(DatabaseGuardError, match=r"app\.serve"):
        create_app(settings=_development(database))
    assert not database.exists()
    prepare_database(_development(database))
    create_app(settings=_development(database))


def test_factory_refuses_a_manager_for_another_database(tmp_path: Path) -> None:
    manager = DatabaseManager(_url(tmp_path / "other.db"))
    settings = Settings(
        _env_file=None,
        env="testing",
        database_url=_url(tmp_path / "a.db"),
        api_token=TEST_API_TOKEN,
    )
    with pytest.raises(DatabaseGuardError, match="different databases"):
        create_app(settings=settings, db_manager=manager)


def test_a_database_manager_needs_ownership(tmp_path: Path) -> None:
    database = tmp_path / "a.db"
    database.write_bytes(b"")
    with _child(_LOCK, str(database)):
        with pytest.raises(DatabaseInUseError):
            DatabaseManager(_url(database))
    assert database.read_bytes() == b""


async def test_one_process_shares_a_single_lock(tmp_path: Path) -> None:
    """serve, Alembic, the factory and managers must not lock against each other."""
    database = tmp_path / "a.db"
    settings = _development(database)
    await asyncio.to_thread(prepare_database, settings)
    app = create_app(settings=settings, enable_execution_worker=False)
    second = DatabaseManager(settings.database_url)
    async with app.router.lifespan_context(app):
        await second.check_connection()
    await second.dispose()
    await asyncio.to_thread(prepare_database, settings)

    lock = f"{database}.lock"
    descriptors = [
        entry
        for entry in Path("/proc/self/fd").iterdir()  # noqa: ASYNC240
        if os.path.realpath(entry) == lock  # noqa: ASYNC240
    ]
    assert len(descriptors) == 1
    # Disposing every manager does not give up ownership while the process lives.
    other = subprocess.run(  # noqa: S603, ASYNC221
        [sys.executable, "-c", _LOCK, str(database)],
        cwd=BACKEND_ROOT,
        env=_env(database),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert other.returncode != 0 and "DatabaseInUseError" in other.stderr


# --- Read-only inspection and backup --------------------------------------------


@SHM
def test_reading_the_revision_changes_nothing(tmp_path: Path, keep_shm: bool) -> None:
    database = tmp_path / "a.db"
    _with_wal(database, OLD, keep_shm=keep_shm)
    before = _files(database)
    assert current_revision(database) == (OLD, True)
    assert _files(database) == before


@SHM
def test_backup_reads_the_wal_without_merging_it(tmp_path: Path, keep_shm: bool) -> None:
    database = tmp_path / "a.db"
    _with_wal(database, OLD, keep_shm=keep_shm)
    before = _files(database)
    backup = backup_database(database, label="t")
    assert _files(database) == before
    assert _query(backup, "SELECT value FROM marker") == "kept"
    digest = hashlib.sha256(backup.read_bytes()).hexdigest()
    assert Path(f"{backup}.sha256").read_text().split() == [digest, backup.name]


def _break_backup(failure: str, database: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory = database.parent / "backups"
    if failure == "not-a-directory":
        directory.write_text("")
    elif failure == "unwritable":
        directory.mkdir(mode=0o500)
    elif failure == "row-mismatch":
        counts = iter(({"marker": 0}, {"marker": 1}))
        monkeypatch.setattr(database_guard, "_row_counts", lambda _c: next(counts))
    else:

        def full_disk(*_paths: Path) -> None:
            raise OSError("No space left on device")

        monkeypatch.setattr(database_guard, "_sync", full_disk)


@SHM
@pytest.mark.parametrize("failure", ["not-a-directory", "unwritable", "row-mismatch", "full-disk"])
def test_failed_backup_leaves_database_and_wal_identical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str, keep_shm: bool
) -> None:
    database = tmp_path / "a.db"
    _with_wal(database, OLD, keep_shm=keep_shm)
    before = _files(database)
    _break_backup(failure, database, monkeypatch)

    with pytest.raises(DatabaseGuardError, match="backup failed"):
        backup_database(database, label="t")

    assert _files(database) == before
    leftovers = tmp_path / "backups"
    assert not leftovers.is_dir() or list(leftovers.iterdir()) == []


@SHM
def test_failed_backup_stops_the_migration_and_changes_nothing(
    tmp_path: Path, keep_shm: bool
) -> None:
    database = tmp_path / "a.db"
    _with_wal(database, OLD, keep_shm=keep_shm)
    (tmp_path / "backups").write_text("not a directory")
    before = _files(database)

    result = _alembic(database)

    assert result.returncode != 0 and "backup failed" in result.stderr
    assert _files(database) == before


def test_a_database_needing_recovery_is_left_for_the_operator(tmp_path: Path) -> None:
    database = tmp_path / "a.db"
    code = (
        "import os, signal, sqlite3, sys\n"
        "c = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "c.execute('CREATE TABLE t (v BLOB)')\n"
        "c.execute('INSERT INTO t VALUES (zeroblob(200000))')\n"
        "c.execute('PRAGMA cache_size=1'); c.execute('BEGIN')\n"
        "c.execute('UPDATE t SET v = randomblob(200000)')\n"
        "os.kill(os.getpid(), signal.SIGKILL)\n"
    )
    subprocess.run([sys.executable, "-c", code, str(database)], check=False, timeout=30)  # noqa: S603
    assert Path(f"{database}-journal").stat().st_size > 0
    before = _files(database)

    with pytest.raises(DatabaseGuardError, match="without modifying"):
        current_revision(database)
    result = _alembic(database)

    assert result.returncode != 0
    assert _files(database) == before


# --- Direct Alembic commands -----------------------------------------------------


@SHM
@pytest.mark.parametrize("command", [("current",), ("upgrade", "head")], ids=["current", "no-op"])
def test_alembic_commands_with_nothing_to_do_only_read(
    tmp_path: Path, command: tuple[str, ...], keep_shm: bool
) -> None:
    database = tmp_path / "a.db"
    _with_wal(database, "head", keep_shm=keep_shm)
    before = _files(database)

    result = _alembic(database, *command)

    assert result.returncode == 0, result.stderr
    if command == ("current",):
        assert HEAD in result.stdout
    assert _files(database) == before
    assert not (tmp_path / "backups").exists()


def test_alembic_current_reports_an_old_schema_without_migrating_it(tmp_path: Path) -> None:
    database = tmp_path / "a.db"
    _with_wal(database, OLD)
    before = _files(database)
    result = _alembic(database, "current")
    assert result.returncode == 0 and OLD in result.stdout, result.stderr
    assert _files(database) == before and not (tmp_path / "backups").exists()


def test_alembic_current_does_not_create_a_database(tmp_path: Path) -> None:
    database = tmp_path / "absent.db"
    result = _alembic(database, "current")
    assert result.returncode == 0, result.stderr
    assert not database.exists()


@pytest.mark.parametrize(
    "command",
    [("downgrade", "-1"), ("downgrade", OLD), ("stamp", "20261220_0017")],
    ids=["one-step", "several-steps", "stamp"],
)
def test_every_change_is_preceded_by_a_backup(tmp_path: Path, command: tuple[str, ...]) -> None:
    database = tmp_path / "a.db"
    _with_wal(database, "head")

    result = _alembic(database, *command)

    assert result.returncode == 0, result.stderr
    assert current_revision(database)[0] != HEAD
    (backup,) = _backups(database)
    assert _query(backup, "SELECT version_num FROM alembic_version") == HEAD
    assert _query(backup, "SELECT value FROM marker") == "kept"


_UNSAFE = {
    "latched-stop": (
        "INSERT INTO control_state (id, stop_latched) VALUES (1, 1)",
        "emergency stop is latched",
    ),
    "unverified-work": (
        "INSERT INTO unverified_work (kind, item_id, reason, created_at) "
        "VALUES ('import', 'x', 'interrupted', '2026-12-20')",
        "work is unverified",
    ),
    "unfinished-execution": (
        # The integrity triggers would reject a row without its whole context.
        "DROP TRIGGER trg_assessment_executions_run_slot_insert",
        "DROP TRIGGER trg_executions_matches_assessment_and_snap_a",
        "DROP TRIGGER trg_executions_runtime_invariants_insert",
        "DROP TRIGGER trg_executions_snap_b_belongs_to_context",
        "INSERT INTO assessment_executions (execution_class, network_mode, id, assessment_id, "
        "engagement_id, target_id, "
        "attempt_number, checkpoint_a_snapshot_id, checkpoint_b_snapshot_id, "
        "checkpoint_b_outcome, checkpoint_b_reason_codes_json, tool_id, tool_version, "
        "tool_config_json, status, created_at, updated_at) VALUES ('simulation', 'none', "
        "'e','a','g','t',1,'s','s',"
        "'allow','[]','mock','1','{}','running','2026-12-20','2026-12-20')",
        "executions have not finished",
    ),
    "pending-cleanup": (
        "INSERT INTO execution_cleanup_tasks (execution_id, runtime_kind, state, attempts, "
        "created_at, updated_at) VALUES ('e','rootless','ownership_unknown',1,"
        "'2026-12-20','2026-12-20')",
        "cleanup is unverified",
    ),
}


@pytest.mark.parametrize("target", ["-1", OLD, "base"])
@pytest.mark.parametrize("condition", list(_UNSAFE))
def test_downgrade_never_discards_safety_state(tmp_path: Path, condition: str, target: str) -> None:
    database = tmp_path / "a.db"
    *statements, explanation = _UNSAFE[condition]
    _with_wal(database, "head", *statements)
    before = _files(database)

    result = _alembic(database, "downgrade", target)

    assert result.returncode != 0 and explanation in result.stderr, result.stderr
    assert _files(database) == before
    assert not (tmp_path / "backups").exists()
    assert current_revision(database)[0] == HEAD


def test_a_downgrade_cannot_be_scripted_around_the_checks(tmp_path: Path) -> None:
    database = tmp_path / "a.db"
    result = _alembic(database, "downgrade", f"{HEAD}:base", "--sql")
    assert result.returncode != 0 and "cannot be scripted" in result.stderr
    assert "DROP TABLE" not in result.stdout


def test_manual_alembic_needs_absolute_paths(tmp_path: Path) -> None:
    result = _alembic(
        tmp_path / "a.db",
        "current",
        cwd=BACKEND_ROOT,
        CYBERSENTINEL_DATABASE_URL="sqlite+aiosqlite:///./data/cybersentinel.db",
    )
    assert result.returncode != 0 and "absolute path" in result.stderr


def test_bwrap_is_required_by_the_wrapper(tmp_path: Path) -> None:
    for tool in ("bash", "dirname", "readlink", "getent", "id", "cut"):
        found = shutil.which(tool)
        assert found is not None
        (tmp_path / tool).symlink_to(found)
    result = subprocess.run(  # noqa: S603
        [str(tmp_path / "bash"), str(WRAPPER), "/bin/echo", "ran"],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 69 and "ran" not in result.stdout
