"""``StagingPort`` over the filesystem (ADR-020 §7.8.2, U-1): the one owner of output staging.

A per-execution directory under a reaper-private root: created ``0700``, owned by the reaper,
empty, identity (device, inode) granted in the K3-signed ack and checked again before every read
and every removal. Every operation goes through directory file descriptors with ``O_NOFOLLOW``;
nothing is ever resolved by path, a mount boundary is never crossed and a link is never followed.

What the tool wrote into it is hostile data. ``manifest`` accepts regular files only (single link,
no ACL, sane name, bounded depth) and reports everything else as a rejection; per-file, total and
count caps abort the whole listing at the first breach. ``read`` serves bounded chunks of one such
file. Nothing here makes the directory writable to the container: that grant (the mapped id, §7.8.5)
is the closed ACL profile of ADR-020 §22.6, applied only when ACL subjects are configured.

With subjects configured (``daemon_uid``, ``runtime_account``, ``container_uid``) the reaper gives
the staging root ``RT_STAGING_PARENT_ACL_V1`` on every start and each execution directory
``RT_STAGING_DIR_ACL_V1`` when it creates it; the "private" checks then compare the ACL text and
the *other* bits instead of the group bits (a stored ACL puts its mask there). Without subjects
nothing is granted and every check keeps the plain ``0700`` rule.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from collections.abc import Callable
from pathlib import Path

from app.creation_broker.acl_apply import (
    AclApplyError,
    apply_closed_acl,
    has_default_acl,
    read_acl_text,
)
from app.creation_broker.posix_acl import (
    RT_STAGING_DIR_ACL_V1,
    RT_STAGING_PARENT_ACL_V1,
    AclSubjects,
)
from app.reaper.models import (
    UUID_RE,
    StagedFile,
    StagedRejection,
    StagingManifest,
    StagingObservation,
)
from app.reaper.ports import PortUnavailable, StagingRefused
from app.reaper_service.dirs import FsRuntimeDirs

MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 256
MAX_ENTRIES = 1024
MAX_DEPTH = 8
MAX_CHUNK = 256 * 1024
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# What systemd leaves when it starts the unit: it resets the mode of a ``StateDirectory=`` to
# ``StateDirectoryMode`` (0700), and the kernel rewrites the mask of a stored ACL from the group
# bits. The closed ACL keeps every entry and the mask reads ``---``. Session E measured this.
_MASK_ZEROED = RT_STAGING_PARENT_ACL_V1.replace("mask::--x", "mask::---")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class FsStaging:
    def __init__(
        self,
        root: Path,
        identity: Callable[[str], tuple[int, int] | None],
        *,
        max_file: int = MAX_FILE,
        max_total: int = MAX_TOTAL,
        max_files: int = MAX_FILES,
        acl_subjects: Callable[[], AclSubjects] | None = None,
    ) -> None:
        self._acl_subjects = acl_subjects
        self._root, self._identity = root, identity
        self._max_file, self._max_total, self._max_files = max_file, max_total, max_files

    # -- helpers ---------------------------------------------------------------------------------

    def _subjects(self) -> AclSubjects | None:
        if self._acl_subjects is None:
            return None
        try:
            return self._acl_subjects()
        except (OSError, ValueError):
            return AclSubjects(backend_uid=None)  # unresolved: no closed ACL can then match

    def _acl(self, fd: int, subjects: AclSubjects) -> tuple[str, bool]:
        """(canonical access ACL text or ``""``, whether a default ACL is present)."""
        path = f"/proc/self/fd/{fd}"
        try:
            return read_acl_text(path, subjects), has_default_acl(path)
        except AclApplyError as exc:
            raise PortUnavailable("acl attribute cannot be read") from exc

    def _private(self, fd: int, st: os.stat_result, closed: str) -> bool:
        """Reaper-owned and either plain ``0700`` or exactly the closed ACL (no default ACL, no
        permission for *other*). A different ACL is never accepted."""
        if st.st_uid != os.geteuid():
            return False
        subjects = self._subjects()
        if subjects is None:
            return not st.st_mode & 0o077
        text, default = self._acl(fd, subjects)
        if default:
            return False
        if text == "":
            return not st.st_mode & 0o077
        return text == closed and not st.st_mode & 0o007

    def _root_fd(self, *, check: bool = True) -> int:
        try:
            fd = os.open(self._root, _DIR)
            st = os.fstat(fd)
        except OSError as exc:
            raise PortUnavailable("staging root unavailable") from exc
        try:
            if check and not self._private(fd, st, RT_STAGING_PARENT_ACL_V1):
                raise PortUnavailable("staging root is not private to the reaper")
        except PortUnavailable:
            os.close(fd)
            raise
        return fd

    def prepare_root(self) -> None:
        """Give the staging root its closed ACL (daemon ``--x`` only). A no-op without subjects.

        Run on every start. A default ACL or any other ACL on the root is refused, never replaced.
        The one state that is repaired is the closed ACL with a zeroed mask (what a systemd mode
        reset leaves): every entry is the closed one and only the mask differs, so the exact closed
        profile is applied again. Execution directories get no such repair.
        """
        subjects = self._subjects()
        if subjects is None:
            return
        fd = self._root_fd(check=False)
        try:
            st = os.fstat(fd)
            if st.st_uid != os.geteuid():
                raise PortUnavailable("staging root is not owned by the reaper")
            text, default = self._acl(fd, subjects)
            if default or text not in ("", RT_STAGING_PARENT_ACL_V1, _MASK_ZEROED):
                raise PortUnavailable("staging root carries another ACL")
            if text == "" and st.st_mode & 0o077:
                raise PortUnavailable("staging root is not private to the reaper")
            try:
                apply_closed_acl(f"/proc/self/fd/{fd}", RT_STAGING_PARENT_ACL_V1, subjects)
            except AclApplyError as exc:
                raise PortUnavailable("staging root ACL cannot be applied") from exc
        finally:
            os.close(fd)

    @staticmethod
    def _check(execution_id: str) -> None:
        if not UUID_RE.match(execution_id):
            raise PortUnavailable("invalid execution id")

    def _matches(self, execution_id: str, st: os.stat_result) -> bool:
        want = self._identity(execution_id)
        return want is not None and want == (st.st_dev, st.st_ino)

    def _open_checked(
        self, root: int, execution_id: str, expect: tuple[int, int] | None = None
    ) -> int:
        """The execution's directory, only if it is the one that was granted."""
        try:
            fd = os.open(execution_id, _DIR, dir_fd=root)
        except OSError as exc:
            raise PortUnavailable("staging directory cannot be opened") from exc
        st = os.fstat(fd)
        granted = (st.st_dev, st.st_ino) == expect if expect else self._matches(execution_id, st)
        try:
            private = self._private(fd, st, RT_STAGING_DIR_ACL_V1)
        except PortUnavailable:
            os.close(fd)
            raise
        if not granted or not private:
            os.close(fd)
            raise StagingRefused("staging_identity_changed")
        return fd

    # -- StagingPort -----------------------------------------------------------------------------

    def create(self, execution_id: str) -> tuple[int, int]:
        self._check(execution_id)
        root = self._root_fd()
        try:
            try:
                os.mkdir(execution_id, 0o700, dir_fd=root)
            except FileExistsError:
                pass  # a crash before the ledger commit: adopt it only if it is still pristine
            except OSError as exc:
                raise PortUnavailable("staging directory cannot be created") from exc
            try:
                fd = os.open(execution_id, _DIR, dir_fd=root)
            except OSError as exc:
                raise PortUnavailable("staging directory cannot be opened") from exc
            try:
                st = os.fstat(fd)
                if st.st_uid != os.geteuid() or os.listdir(fd):
                    raise PortUnavailable("staging directory is not a fresh private directory")
                self._grant(fd, st)
                return st.st_dev, st.st_ino
            finally:
                os.close(fd)
        finally:
            os.close(root)

    def _grant(self, fd: int, st: os.stat_result) -> None:
        """The closed ACL for a directory that is still empty and private to the reaper. A crash
        leftover is adopted only if it is pristine or already carries exactly this ACL."""
        subjects = self._subjects()
        if subjects is None:
            if st.st_mode & 0o077:
                raise PortUnavailable("staging directory is not a fresh private directory")
            return
        text, default = self._acl(fd, subjects)
        if default or text not in ("", RT_STAGING_DIR_ACL_V1):
            raise PortUnavailable("staging directory already carries another ACL")
        if st.st_mode & (0o077 if text == "" else 0o007):
            raise PortUnavailable("staging directory is not a fresh private directory")
        try:
            apply_closed_acl(f"/proc/self/fd/{fd}", RT_STAGING_DIR_ACL_V1, subjects)
        except AclApplyError as exc:
            raise PortUnavailable("staging directory ACL cannot be applied") from exc

    def _observed_acl(self, fd: int) -> str | None:
        """Canonical ACL text for the observation; a default ACL makes it unequal on purpose."""
        subjects = self._subjects()
        if subjects is None:
            return None
        text, default = self._acl(fd, subjects)
        return f"{text};default-present" if default else text

    def observe(self, execution_id: str) -> StagingObservation:
        self._check(execution_id)
        root = self._root_fd(check=False)
        try:
            try:
                lst = os.stat(execution_id, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                return StagingObservation(exists=False)
            except OSError as exc:
                raise PortUnavailable("staging directory cannot be read") from exc
            if not stat.S_ISDIR(lst.st_mode):
                return StagingObservation(exists=True, identity_matches=False)
            dir_acl = parent_acl = None
            if self._acl_subjects is not None:
                parent_acl = self._observed_acl(root)
                try:
                    leaf = os.open(
                        execution_id, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root
                    )
                except OSError as exc:
                    raise PortUnavailable("staging directory cannot be opened") from exc
                try:
                    dir_acl = self._observed_acl(leaf)
                finally:
                    os.close(leaf)
            return StagingObservation(
                exists=True,
                identity_matches=self._matches(execution_id, lst),
                dir_acl=dir_acl,
                parent_acl=parent_acl,
            )
        finally:
            os.close(root)

    def names(self) -> tuple[str, ...]:
        root = self._root_fd()
        try:
            with os.scandir(root) as it:
                return tuple(sorted(e.name for e in it if UUID_RE.match(e.name)))
        except OSError as exc:
            raise PortUnavailable("staging root cannot be listed") from exc
        finally:
            os.close(root)

    def remove(self, execution_id: str, expect: tuple[int, int] | None = None) -> None:
        """Delete the tree under the granted directory, then the directory. Never follows a link.

        A failure on one entry (for instance a subtree the reaper may not enter) does not stop the
        rest; the caller observes afterwards and reports ``staging_remaining``.
        """
        self._check(execution_id)
        root = self._root_fd()
        try:
            try:
                fd = self._open_checked(root, execution_id, expect)
            except PortUnavailable:
                return  # already gone (or unopenable): observe reports which
            except StagingRefused:
                return  # not the granted directory: left alone, observe reports it
            try:
                self._empty(fd, os.fstat(fd).st_dev, 0)
            finally:
                os.close(fd)
            try:
                os.rmdir(execution_id, dir_fd=root)
            except OSError:
                pass
        finally:
            os.close(root)

    def _empty(self, fd: int, dev: int, depth: int) -> None:
        if depth > MAX_DEPTH + 8:
            return
        try:
            names = os.listdir(fd)
        except OSError:
            return
        for name in names:
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    if st.st_dev != dev:
                        continue  # a mount point: never cross it
                    sub = os.open(name, _DIR, dir_fd=fd)
                    try:
                        self._empty(sub, dev, depth + 1)
                    finally:
                        os.close(sub)
                    os.rmdir(name, dir_fd=fd)
                else:
                    os.unlink(name, dir_fd=fd)  # a symlink is removed, never followed
            except OSError:
                continue

    # -- harvest ---------------------------------------------------------------------------------

    def manifest(self, execution_id: str) -> StagingManifest:
        self._check(execution_id)
        root = self._root_fd()
        try:
            fd = self._open_checked(root, execution_id)
        finally:
            os.close(root)
        try:
            state = _Scan(self._max_file, self._max_total, self._max_files, os.fstat(fd).st_dev)
            self._scan(fd, "", 0, state)
            return StagingManifest(tuple(state.files), tuple(state.rejected))
        finally:
            os.close(fd)

    def _scan(self, fd: int, prefix: str, depth: int, state: _Scan) -> None:
        try:
            names = sorted(os.listdir(fd))
        except OSError as exc:
            raise PortUnavailable("staging directory cannot be listed") from exc
        for name in names:
            state.entries += 1
            if state.entries > MAX_ENTRIES:
                raise StagingRefused("output_cap_exceeded")
            rel = f"{prefix}{name}"
            if not _NAME.match(name):
                state.reject(rel[:128], "bad_name")
                continue
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError as exc:
                raise PortUnavailable("staging entry cannot be read") from exc
            if stat.S_ISLNK(st.st_mode):
                state.reject(rel, "symlink")
            elif stat.S_ISDIR(st.st_mode):
                if depth + 1 > MAX_DEPTH or st.st_dev != state.dev:
                    state.reject(rel, "too_deep" if depth + 1 > MAX_DEPTH else "special_file")
                    continue
                if FsRuntimeDirs._has_acl(fd, name):
                    state.reject(rel, "acl")
                    continue
                try:
                    sub = os.open(name, _DIR, dir_fd=fd)
                except OSError as exc:
                    raise PortUnavailable("staging subdirectory cannot be opened") from exc
                try:
                    self._scan(sub, rel + "/", depth + 1, state)
                finally:
                    os.close(sub)
            elif not stat.S_ISREG(st.st_mode):
                state.reject(rel, "special_file")
            elif st.st_nlink != 1:
                state.reject(rel, "hard_link")
            elif FsRuntimeDirs._has_acl(fd, name):
                state.reject(rel, "acl")
            else:
                state.add(self._hash(fd, name, rel))

    def _hash(self, dirfd: int, name: str, rel: str) -> StagedFile:
        leaf = self._open_regular(dirfd, name)
        try:
            h, total = hashlib.sha256(), 0
            while chunk := os.read(leaf, 65536):
                total += len(chunk)
                if total > self._max_file:
                    raise StagingRefused("output_cap_exceeded")
                h.update(chunk)
            return StagedFile(rel, total, h.hexdigest())
        except OSError as exc:
            raise PortUnavailable("staged file cannot be read") from exc
        finally:
            os.close(leaf)

    @staticmethod
    def _open_regular(dirfd: int, name: str) -> int:
        """Open without following, then re-check what was actually opened (no lstat/open race)."""
        try:
            fd = os.open(name, _FILE, dir_fd=dirfd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENXIO):
                raise StagingRefused("not_a_regular_file") from exc
            raise PortUnavailable("staged file cannot be opened") from exc
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.close(fd)
            raise StagingRefused("not_a_regular_file")
        return fd

    def read(self, execution_id: str, path: str, offset: int, length: int) -> bytes:
        self._check(execution_id)
        parts = path.split("/")
        if (
            not 1 <= len(parts) <= MAX_DEPTH + 1
            or any(not _NAME.match(p) for p in parts)
            or offset < 0
            or not 0 < length <= MAX_CHUNK
        ):
            raise StagingRefused("bad_request")
        root = self._root_fd()
        try:
            cur = self._open_checked(root, execution_id)
        finally:
            os.close(root)
        try:
            for part in parts[:-1]:
                try:
                    nxt = os.open(part, _DIR, dir_fd=cur)
                except OSError as exc:
                    raise StagingRefused("not_found") from exc
                os.close(cur)
                cur = nxt
            leaf = self._open_regular(cur, parts[-1])
            try:
                if os.fstat(leaf).st_size > self._max_file:
                    raise StagingRefused("output_cap_exceeded")
                return os.pread(leaf, length, offset)
            except OSError as exc:
                raise PortUnavailable("staged file cannot be read") from exc
            finally:
                os.close(leaf)
        finally:
            os.close(cur)


class _Scan:
    def __init__(self, max_file: int, max_total: int, max_files: int, dev: int) -> None:
        self.max_file, self.max_total, self.max_files, self.dev = (
            max_file,
            max_total,
            max_files,
            dev,
        )
        self.files: list[StagedFile] = []
        self.rejected: list[StagedRejection] = []
        self.total = 0
        self.entries = 0

    def reject(self, path: str, reason: str) -> None:
        if len(self.rejected) < 64:
            self.rejected.append(StagedRejection(path, reason))

    def add(self, f: StagedFile) -> None:
        self.total += f.size
        if len(self.files) + 1 > self.max_files or self.total > self.max_total:
            raise StagingRefused("output_cap_exceeded")
        self.files.append(f)
