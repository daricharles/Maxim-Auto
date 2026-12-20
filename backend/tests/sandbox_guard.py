"""Refuse to run tests that could reach a real database (ADR-016).

`scripts/run_tests.sh` hides the real data directories in a mount namespace.
This module does not trust its marker variable alone: it checks that every
existing protected directory really is unreadable. It also records any attempt
to open a database there, so that a swallowed "unable to open" still fails.
"""

from __future__ import annotations

import os
import pwd
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path

MARKER = "CYBERSENTINEL_TEST_SANDBOX"
REPO_ROOT = Path(__file__).resolve().parents[2]


def protected_directories(environ: Mapping[str, str]) -> list[Path]:
    """Where real databases live. Keep in step with `scripts/run_tests.sh`."""
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    data_home = Path(environ.get("XDG_DATA_HOME") or home / ".local" / "share")
    return [
        REPO_ROOT / "backend" / "data",
        REPO_ROOT / "data",
        home / ".local" / "share" / "ai.cybersentinel.desktop",
        data_home / "ai.cybersentinel.desktop",
        Path("/var/lib/cybersentinel"),
    ]


def _readable(directory: Path) -> bool:
    try:
        os.listdir(directory)
    except FileNotFoundError:
        return False
    except PermissionError:
        return False
    return True


def refusal_reason(environ: Mapping[str, str], directories: Iterable[Path]) -> str | None:
    how = "Run tests with scripts/run_tests.sh."
    if environ.get(MARKER) != "1":
        return f"Tests must not run where the real databases are reachable. {how}"
    exposed = sorted({str(d) for d in directories if d.is_dir() and _readable(d)})
    if exposed:
        return f"The test sandbox does not hide {', '.join(exposed)}. {how}"
    return None


attempts: list[str] = []


def record_access(protected: Iterable[Path]) -> None:
    """Install an audit hook refusing `sqlite3.connect` inside a protected directory."""
    roots = [os.path.realpath(d) for d in protected]

    def hook(event: str, args: tuple[object, ...]) -> None:
        if event != "sqlite3.connect" or not args:
            return
        target = os.fsdecode(args[0]) if isinstance(args[0], str | bytes | os.PathLike) else ""
        if target.startswith("file:"):
            target = target[len("file:") :].partition("?")[0]
        if not target or target == ":memory:":
            return
        real = os.path.realpath(target)
        if any(real == root or real.startswith(root + os.sep) for root in roots):
            attempts.append(real)
            raise PermissionError(f"Test tried to open a protected database: {real}")

    sys.addaudithook(hook)
