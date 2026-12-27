"""Where the bytes of a protected runtime-directory file come from (ADR-020 §22.2).

A protected file (``RT_PROTECTED_FILE_ACL_V1``) carries material the tool must read but that must
not appear in the request, the report or the LLM context: for example an authentication token for
the authorized target. The backend never invents it. An operator-provided, backend-private store
holds one file per execution and entry name:

    <content_dir>/<execution_id>/<entry name>

and nothing else is ever read. Every check fails closed (``ContentUnavailable``): a missing,
oversized, linked, group/world-accessible, foreign-owned or non-regular file is refused, and a
path is only ever resolved one component at a time with ``O_NOFOLLOW``. The content is returned
to the provisioner, which writes it into the closed entry; this module never logs it and its
errors never contain it.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

MAX_CONTENT = 4096
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,62}$")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class ContentUnavailable(Exception):
    """The content cannot be provided; the reason is a fixed code, never the content or a path."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class FileContentSource:
    def __init__(self, directory: Path, *, max_bytes: int = MAX_CONTENT) -> None:
        self._dir, self._max = directory, max_bytes

    def __call__(self, execution_id: str, name: str) -> bytes:
        if not _UUID.match(execution_id) or not _NAME.match(name):
            raise ContentUnavailable("content_name_invalid")
        me = os.geteuid()
        try:
            root = os.open(self._dir, _DIR)
        except OSError as exc:
            raise ContentUnavailable("content_store_unavailable") from exc
        try:
            self._private_dir(root, me)
            try:
                sub = os.open(execution_id, _DIR, dir_fd=root)
            except OSError as exc:
                raise ContentUnavailable("content_absent") from exc
            try:
                self._private_dir(sub, me)
                return self._read(sub, name, me)
            finally:
                os.close(sub)
        finally:
            os.close(root)

    @staticmethod
    def _private_dir(fd: int, me: int) -> None:
        st = os.fstat(fd)
        if st.st_uid != me or st.st_mode & 0o077:
            raise ContentUnavailable("content_store_not_private")

    def _read(self, dfd: int, name: str, me: int) -> bytes:
        try:
            fd = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd
            )
        except OSError as exc:
            raise ContentUnavailable("content_absent") from exc
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_uid != me
                or st.st_mode & 0o077
            ):
                raise ContentUnavailable("content_not_private_file")
            if st.st_size > self._max:
                raise ContentUnavailable("content_too_large")
            data = os.read(fd, self._max + 1)
        except OSError as exc:
            raise ContentUnavailable("content_unreadable") from exc
        finally:
            os.close(fd)
        if len(data) > self._max:
            raise ContentUnavailable("content_too_large")
        return data
