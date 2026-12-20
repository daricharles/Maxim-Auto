"""Shared safety helpers for per-execution Unix domain socket servers."""

from __future__ import annotations

import asyncio
import os
import stat
from pathlib import Path

from app.core.exceptions import ValidationAppError


def ensure_private_dir(path: Path) -> None:
    """Create `path` as a mode-0700 directory owned by this user, or fail closed.

    Socket files may be handed to a container UID, so the parent directory is what
    keeps other host users out and lets the backend unlink them afterwards.
    """
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise ValidationAppError(f"Refusing unsafe socket directory: {path}")
    os.chmod(path, 0o700)


class ConnectionTracker:
    """Tracks live connection handlers so revocation and shutdown can sever them.

    `Server.wait_closed()` waits for every open connection (Python 3.12+), so an idle
    tunnel would otherwise block teardown indefinitely.
    """

    def __init__(self) -> None:
        self._tasks: set[asyncio.Task[object]] = set()
        self._writers: set[asyncio.StreamWriter] = set()

    def register(self, writer: asyncio.StreamWriter) -> None:
        """Track `writer` and the current task until that task finishes."""
        self._writers.add(writer)
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            task.add_done_callback(lambda _: self._writers.discard(writer))

    def abort_all(self) -> None:
        for writer in tuple(self._writers):
            writer.transport.abort()
        for task in tuple(self._tasks):
            task.cancel()
