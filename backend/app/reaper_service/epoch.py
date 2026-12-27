"""Operator tool: pin the reaper's ledger epoch into the forwarder's and the phase switch's config.

``accepted_epoch`` is the one value that ties those root-owned services to *this* reaper ledger:
while it is ``null`` they refuse every message. It must therefore be set by a person with root, not
by the reaper, the backend or any message. This tool reads the epoch from the reaper's state
directory (the marker file, cross-checked against the database), shows what it would change, and
with ``--apply`` rewrites the named config atomically (same owner and mode, validated by the real
loader first). It never restarts anything and never changes a different, already pinned epoch
unless ``--replace`` is given (a deliberate ledger reset).

    python -m app.reaper_service.epoch --state-dir D --forwarder-config F [--phase-switch-config P]
                                       [--apply] [--replace]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.forwarder.config import load_config as load_forwarder
from app.phase_switch.config import load_config as load_phase
from app.reaper.ledger import DB_NAME, MARKER_NAME

_EPOCH = re.compile(r"^[0-9a-f]{32}$")
_MAX = 16 * 1024
EX_REFUSED = 3


class EpochError(Exception):
    pass


@dataclass(frozen=True)
class Plan:
    path: Path
    before: str | None
    after: str
    changed: bool


def read_epoch(state_dir: Path) -> str:
    """The ledger epoch: the marker must be a plain file and agree with the database."""
    marker, db = state_dir / MARKER_NAME, state_dir / DB_NAME
    try:
        st = os.lstat(marker)
        if not stat.S_ISREG(st.st_mode):
            raise EpochError("the epoch marker is not a regular file")
        epoch = marker.read_text(encoding="ascii").strip()
    except OSError as exc:
        raise EpochError("the reaper's epoch marker cannot be read") from exc
    if not _EPOCH.match(epoch):
        raise EpochError("the epoch marker does not hold an epoch")
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5.0)
        try:
            row = conn.execute("SELECT value FROM meta WHERE key='epoch'").fetchone()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise EpochError("the reaper's ledger cannot be read") from exc
    if row is None or row[0] != epoch:
        raise EpochError("the epoch marker and the ledger disagree")
    return epoch


def _read(path: Path, root_uid: int) -> tuple[dict[str, Any], os.stat_result]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise EpochError(f"cannot open {path.name}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise EpochError(f"{path.name} is not a single-link regular file")
        if st.st_uid != root_uid or st.st_mode & 0o022:
            raise EpochError(f"{path.name} must be root-owned and not writable by others")
        raw = os.read(fd, _MAX + 1)
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise EpochError(f"{path.name} is not JSON") from exc
    if not isinstance(doc, dict) or len(raw) > _MAX:
        raise EpochError(f"{path.name} is not a configuration object")
    return doc, st


def align(
    path: Path,
    epoch: str,
    *,
    validate: Callable[[Path], object],
    apply: bool,
    replace: bool = False,
    root_uid: int = 0,
) -> Plan:
    if not _EPOCH.match(epoch):
        raise EpochError("not an epoch")
    doc, st = _read(path, root_uid)
    before = doc.get("accepted_epoch")
    if before is not None and not (isinstance(before, str) and _EPOCH.match(before)):
        raise EpochError(f"{path.name} holds an invalid accepted_epoch")
    if before not in (None, epoch) and not replace:
        raise EpochError(
            f"{path.name} already pins a different epoch; pass --replace only after a deliberate "
            "ledger reset"
        )
    plan = Plan(path, before, epoch, before != epoch)
    if not apply or not plan.changed:
        return plan
    doc["accepted_epoch"] = epoch
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fchmod(fh.fileno(), stat.S_IMODE(st.st_mode))
            if os.geteuid() == 0:
                os.fchown(fh.fileno(), st.st_uid, st.st_gid)
            os.fsync(fh.fileno())
        validate(tmp)  # the real loader must accept it before it replaces anything
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return plan


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cybersentinel-align-epoch", description=__doc__)
    p.add_argument("--state-dir", type=Path, required=True)
    p.add_argument("--forwarder-config", type=Path)
    p.add_argument("--phase-switch-config", type=Path)
    p.add_argument("--apply", action="store_true", help="write the change (default: show only)")
    p.add_argument(
        "--replace", action="store_true", help="allow replacing a different pinned epoch"
    )
    args = p.parse_args(argv)
    targets: list[tuple[Path, Callable[[Path], object]]] = []
    if args.forwarder_config:
        targets.append((args.forwarder_config, lambda q: load_forwarder(q)))
    if args.phase_switch_config:
        targets.append((args.phase_switch_config, lambda q: load_phase(q)))
    if not targets:
        sys.stderr.write("name at least one config to align\n")
        return 2
    try:
        epoch = read_epoch(args.state_dir)
        plans = [
            align(path, epoch, validate=check, apply=args.apply, replace=args.replace)
            for path, check in targets
        ]
    except (EpochError, Exception) as exc:
        sys.stderr.write(f"cybersentinel-align-epoch: refused: {exc}\n")
        return EX_REFUSED
    for pl in plans:
        verb = "set" if args.apply and pl.changed else "would set" if pl.changed else "already"
        sys.stdout.write(f"{verb}: {pl.path} accepted_epoch {pl.before} -> {pl.after}\n")
    if args.apply and any(pl.changed for pl in plans):
        sys.stdout.write("restart the forwarder / phase switch for the new epoch to take effect\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
