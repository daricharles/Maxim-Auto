"""``RuntimeDirPort`` over the filesystem (ADR-017 §5): per-execution directories, never followed.

Every operation goes through directory file descriptors with ``O_NOFOLLOW``; names are validated;
a directory whose device/inode differs from the one granted in the ack is left alone. Nothing is
removed that is not a plain file or socket inside a directory the reaper itself created.
"""

from __future__ import annotations

import errno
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
    RT_DIR_ACL_V1,
    RT_PARENT_ACL_V1,
    AclSubjects,
    observe_acl,
)
from app.reaper.models import UUID_RE, DirObservation, EntryObservation, ObservedEntry
from app.reaper.ports import PortUnavailable

_ENTRY = re.compile(r"^[a-z][a-z0-9_.-]{0,62}$")
_UNIX = Path("/proc/net/unix")
_MAX_ENTRIES = 64
_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class FsRuntimeDirs:
    def __init__(
        self,
        root: Path,
        identity: Callable[[str], tuple[int, int] | None],
        *,
        unix_table: Path = _UNIX,
        backend_uid: int | None = None,
        acl_subjects: Callable[[], AclSubjects] | None = None,
    ) -> None:
        self._root, self._identity, self._unix = root, identity, unix_table
        self._backend_uid = backend_uid
        self._acl_subjects = acl_subjects

    # -- helpers ---------------------------------------------------------------------------------

    def _root_fd(self) -> int:
        try:
            fd = os.open(self._root, _FLAGS)
            st = os.fstat(fd)
        except OSError as exc:
            raise PortUnavailable("runtime root unavailable") from exc
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            os.close(fd)
            raise PortUnavailable("runtime root is not private to the reaper")
        return fd

    @staticmethod
    def _check(execution_id: str) -> None:
        if not UUID_RE.match(execution_id):
            raise PortUnavailable("invalid execution id")

    def _open(self, root_fd: int, execution_id: str) -> int:
        return os.open(execution_id, _FLAGS, dir_fd=root_fd)

    def _matches(self, execution_id: str, st: os.stat_result) -> bool:
        want = self._identity(execution_id)
        return want is not None and want == (st.st_dev, st.st_ino)

    # -- RuntimeDirPort --------------------------------------------------------------------------

    def create(self, execution_id: str) -> tuple[int, int]:
        self._check(execution_id)
        root = self._root_fd()
        try:
            try:
                os.mkdir(execution_id, 0o700, dir_fd=root)
            except FileExistsError:
                pass  # a crash between mkdir and the ledger commit: adopt it only if still empty
            except OSError as exc:
                raise PortUnavailable("runtime directory cannot be created") from exc
            try:
                fd = self._open(root, execution_id)
            except OSError as exc:
                raise PortUnavailable("runtime directory cannot be opened") from exc
            try:
                st = os.fstat(fd)
                if st.st_uid != os.geteuid() or os.listdir(fd):
                    raise PortUnavailable("runtime directory is not a fresh private directory")
                self._grant(fd, st)
                return st.st_dev, st.st_ino
            finally:
                os.close(fd)
        finally:
            os.close(root)

    def _grant(self, fd: int, st: os.stat_result) -> None:
        """Give the closed ACL (ADR-020 §22.2) to a directory that is still private to the reaper.

        Without ACL subjects configured nothing is granted, and the independent verifiers then
        refuse the directory (they require the closed ACL). A directory left by a crash after the
        grant is adopted only if it already carries exactly that ACL.
        """
        if self._acl_subjects is None:
            if st.st_mode & 0o077:
                raise PortUnavailable("runtime directory is not a fresh private directory")
            return
        subjects = self._subjects()
        path = f"/proc/self/fd/{fd}"
        try:
            current = read_acl_text(path, subjects)
            if has_default_acl(path) or current not in ("", RT_DIR_ACL_V1):
                raise PortUnavailable("runtime directory already carries another ACL")
            if current == "" and st.st_mode & 0o077:
                raise PortUnavailable("runtime directory is not a fresh private directory")
            if current == RT_DIR_ACL_V1 and st.st_mode & 0o007:
                raise PortUnavailable("runtime directory is not a fresh private directory")
            apply_closed_acl(path, RT_DIR_ACL_V1, subjects)
        except AclApplyError as exc:
            raise PortUnavailable("runtime directory ACL cannot be applied") from exc

    def prepare_root(self) -> None:
        """Give the directory that holds every execution directory its closed ACL.

        ``--x`` for the backend and the daemon account and nothing readable, so execution ids
        cannot be listed. It lives on a tmpfs, so this runs on every start. A no-op without ACL
        subjects configured.
        """
        if self._acl_subjects is None:
            return
        root = self._root_fd()
        try:
            subjects = self._subjects()
            path = f"/proc/self/fd/{root}"
            try:
                if has_default_acl(path):
                    raise PortUnavailable("runtime root carries a default ACL")
                apply_closed_acl(path, RT_PARENT_ACL_V1, subjects)
            except AclApplyError as exc:
                raise PortUnavailable("runtime root ACL cannot be applied") from exc
        finally:
            os.close(root)

    def observe(self, execution_id: str) -> DirObservation:
        self._check(execution_id)
        root = self._root_fd()
        try:
            try:
                lst = os.stat(execution_id, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                return DirObservation(exists=False, sockets_bound=self._bound(execution_id))
            except OSError as exc:
                raise PortUnavailable("runtime directory cannot be read") from exc
            if not stat.S_ISDIR(lst.st_mode):
                return DirObservation(exists=True, identity_matches=False)
            try:
                fd = self._open(root, execution_id)
            except OSError:
                return DirObservation(exists=True, identity_matches=False)
            try:
                st = os.fstat(fd)
                entries: list[tuple[str, str]] = []
                with os.scandir(fd) as it:
                    for e in it:
                        m = e.stat(follow_symlinks=False).st_mode
                        kind = (
                            "socket" if stat.S_ISSOCK(m) else "file" if stat.S_ISREG(m)
                            else "dir" if stat.S_ISDIR(m) else "symlink" if stat.S_ISLNK(m)
                            else "other"
                        )  # fmt: skip
                        entries.append((e.name, kind))
                return DirObservation(
                    exists=True,
                    identity_matches=self._matches(execution_id, st),
                    entries=tuple(sorted(entries)),
                    sockets_bound=self._bound(execution_id),
                )
            finally:
                os.close(fd)
        finally:
            os.close(root)

    def _owner(self, uid: int) -> str:
        if uid == os.geteuid():
            return "reaper"
        if self._backend_uid is not None and uid == self._backend_uid:
            return "backend"
        return f"uid:{uid}"

    @staticmethod
    def _kind(mode: int) -> str:
        return (
            "socket" if stat.S_ISSOCK(mode) else "file" if stat.S_ISREG(mode)
            else "dir" if stat.S_ISDIR(mode) else "symlink" if stat.S_ISLNK(mode) else "other"
        )  # fmt: skip

    @staticmethod
    def _has_acl(fd: int, name: str) -> bool:
        """Any POSIX ACL xattr on the entry. A filesystem without xattrs cannot carry one."""
        try:
            leaf = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        except OSError as exc:
            raise PortUnavailable("entry cannot be opened for inspection") from exc
        try:
            try:
                names = os.listxattr(f"/proc/self/fd/{leaf}")
            except OSError as exc:
                if exc.errno in (errno.ENOTSUP, errno.ENODATA):
                    return False
                raise PortUnavailable("entry attributes cannot be read") from exc
        finally:
            os.close(leaf)
        return any(n.startswith("system.posix_acl_") for n in names)

    def _subjects(self) -> AclSubjects:
        if self._acl_subjects is not None:
            try:
                return self._acl_subjects()
            except (OSError, ValueError):
                pass  # unresolved subjects stay numeric, so nothing can match a symbolic policy
        return AclSubjects(backend_uid=self._backend_uid)

    @staticmethod
    def _read_acl(path: str, attr: str) -> bytes | None:
        try:
            return os.getxattr(path, attr)
        except OSError as exc:
            if exc.errno in (errno.ENODATA, errno.ENOTSUP):
                return None
            raise PortUnavailable("acl attribute cannot be read") from exc

    def _acl_text(self, fd: int, subjects: AclSubjects, *, with_default: bool) -> str:
        """Canonical ACL of the object behind ``fd``; a default ACL makes it unequal on purpose."""
        path = f"/proc/self/fd/{fd}"
        text = observe_acl(self._read_acl(path, "system.posix_acl_access"), subjects)
        if with_default and self._read_acl(path, "system.posix_acl_default") is not None:
            return f"{text};default-present"
        return text

    def _entry_acl(self, fd: int, name: str, subjects: AclSubjects) -> str:
        try:
            leaf = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        except OSError as exc:
            raise PortUnavailable("entry cannot be opened for inspection") from exc
        try:
            return self._acl_text(leaf, subjects, with_default=False)
        finally:
            os.close(leaf)

    def observe_entries(self, execution_id: str) -> EntryObservation:
        self._check(execution_id)
        root = self._root_fd()
        try:
            try:
                fd = self._open(root, execution_id)
            except OSError as exc:
                raise PortUnavailable("runtime directory cannot be opened") from exc
            try:
                if not self._matches(execution_id, os.fstat(fd)):
                    return EntryObservation(identity_matches=False)
                out: list[ObservedEntry] = []
                subjects = self._subjects()
                dir_acl = self._acl_text(fd, subjects, with_default=True)
                parent_acl = self._acl_text(root, subjects, with_default=True)
                with os.scandir(fd) as it:
                    names = sorted(e.name for e in it)
                if len(names) > _MAX_ENTRIES:
                    raise PortUnavailable("runtime directory has too many entries")
                for name in names:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    out.append(
                        ObservedEntry(
                            name=name,
                            kind=self._kind(st.st_mode),
                            owner=self._owner(st.st_uid),
                            mode=stat.S_IMODE(st.st_mode),
                            nlink=st.st_nlink,
                            size=st.st_size,
                            has_acl=self._has_acl(fd, name),
                            acl=self._entry_acl(fd, name, subjects),
                        )
                    )
                return EntryObservation(
                    identity_matches=True,
                    entries=tuple(out),
                    dir_acl=dir_acl,
                    parent_acl=parent_acl,
                )
            except OSError as exc:
                raise PortUnavailable("runtime directory entries cannot be read") from exc
            finally:
                os.close(fd)
        finally:
            os.close(root)

    def _bound(self, execution_id: str) -> bool:
        """A socket still bound under the directory. Unreadable means 'assume bound'."""
        prefix = f"{self._root}/{execution_id}/"
        try:
            for line in self._unix.read_text(errors="replace").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 8 and parts[7].startswith(prefix):
                    return True
        except OSError:
            return True
        return False

    def remove_entry(self, execution_id: str, name: str) -> None:
        self._check(execution_id)
        if not _ENTRY.match(name):
            raise PortUnavailable("invalid entry name")
        root = self._root_fd()
        try:
            fd = self._open(root, execution_id)
            try:
                st = os.fstat(fd)
                if not self._matches(execution_id, st):
                    raise PortUnavailable("runtime directory identity changed")
                m = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
                if not (stat.S_ISREG(m) or stat.S_ISSOCK(m)):
                    raise PortUnavailable("entry is not a file or socket")
                os.unlink(name, dir_fd=fd)
            finally:
                os.close(fd)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise PortUnavailable("entry cannot be removed") from exc
        finally:
            os.close(root)

    def remove_dir(self, execution_id: str, expect: tuple[int, int] | None = None) -> None:
        self._check(execution_id)
        root = self._root_fd()
        try:
            try:
                fd = self._open(root, execution_id)
            except FileNotFoundError:
                return
            try:
                st = os.fstat(fd)
                same = (
                    (st.st_dev, st.st_ino) == expect if expect else self._matches(execution_id, st)
                )
                if not same:
                    raise PortUnavailable("runtime directory identity changed")
            finally:
                os.close(fd)
            os.rmdir(execution_id, dir_fd=root)
        except OSError as exc:
            raise PortUnavailable("runtime directory cannot be removed") from exc
        finally:
            os.close(root)
