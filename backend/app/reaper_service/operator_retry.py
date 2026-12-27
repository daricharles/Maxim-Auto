"""Operator tool: put one ``failed`` cleanup row back to ``pending`` (audited, root only).

A cleanup that spends its retry budget ends ``failed`` and stays there: no peer socket, no service
and no message can revive it (the reaper never retries a failed row on its own). While one exists
the stop state is never ``stopped``, so the latch cannot be reset. A person with root decides
whether to retry, after looking at why it failed. The tool names the execution and the operator,
writes a ``operator_retry`` event into the hash-chained ledger and changes nothing else.

    python -m app.reaper_service.operator_retry --state-dir D --execution-id ID --operator NAME
                                                [--apply]

Without ``--apply`` it only shows the row. It refuses unless run as root, never creates a ledger and
never touches a row that is not ``failed``. The running reaper picks the row up on its next pass.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
import sys
from pathlib import Path

from app.reaper.engine import retry_failed
from app.reaper.ledger import DB_NAME, MARKER_NAME, Ledger, LedgerError, LedgerUnavailable
from app.reaper.models import UUID_RE

EX_REFUSED = 3
_OPERATOR = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class RetryError(Exception):
    pass


def _check_state_dir(state_dir: Path) -> None:
    try:
        st = os.lstat(state_dir)
        if not stat.S_ISDIR(st.st_mode):
            raise RetryError("the state directory is not a directory")
        for name in (DB_NAME, MARKER_NAME):
            if not stat.S_ISREG(os.lstat(state_dir / name).st_mode):
                raise RetryError(f"{name} is not a regular file")
    except OSError as exc:
        raise RetryError("the reaper's ledger is not there (this tool never creates one)") from exc


def run(
    state_dir: Path,
    execution_id: str,
    operator: str,
    *,
    apply: bool,
    euid: int | None = None,
) -> str:
    if not UUID_RE.match(execution_id):
        raise RetryError("not an execution id")
    if not _OPERATOR.match(operator):
        raise RetryError("the operator name is not acceptable")
    if apply and (os.geteuid() if euid is None else euid) != 0:
        raise RetryError("only root may retry a failed cleanup")
    _check_state_dir(state_dir)
    try:
        ledger = Ledger.open(state_dir)
    except LedgerUnavailable as exc:
        raise RetryError(f"the ledger cannot be opened: {exc}") from exc
    try:
        row = ledger.get_intent(execution_id)
        if row is None:
            raise RetryError("unknown execution")
        shown = f"{execution_id}: {row['state']} ({row['reason']}), attempts {row['attempts']}"
        if row["state"] != "failed":
            raise RetryError(f"only a failed row can be retried; {shown}")
        if not apply:
            return f"would retry {shown}"
        try:
            reply = retry_failed(ledger, execution_id, operator)
        except LedgerError as exc:
            raise RetryError(f"the ledger refused the transition: {exc.reason}") from exc
        if not reply.ok:
            raise RetryError(f"refused: {reply.reason}")
        return f"retry recorded for {shown}"
    finally:
        ledger.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cybersentinel-retry-cleanup", description=__doc__)
    p.add_argument("--state-dir", type=Path, required=True)
    p.add_argument("--execution-id", required=True)
    p.add_argument("--operator", required=True)
    p.add_argument("--apply", action="store_true", help="record the retry (default: show only)")
    args = p.parse_args(argv)
    try:
        sys.stdout.write(
            run(args.state_dir, args.execution_id, args.operator, apply=args.apply) + "\n"
        )
    except RetryError as exc:
        sys.stderr.write(f"cybersentinel-retry-cleanup: refused: {exc}\n")
        return EX_REFUSED
    return 0


if __name__ == "__main__":
    sys.exit(main())
