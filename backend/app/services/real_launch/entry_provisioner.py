"""The backend creates its own runtime-directory entries (ADR-020 §7.8.4 step 5, §22.2).

The reaper made the directory and gave the backend exactly one grant on it. For each declared entry
the backend creates the socket or protected file fd-relative, applies **only the declared closed
policy** (owner, mode, and the ACL from the table, never anything the request could widen), and
self-checks with ``lstat``. A self-check is not verification: the independent reaper observation
(``ReaperEntryEvidence``) still decides. Anything off removes what was created and refuses.

Nothing here is reachable from a request path yet and no control flag changes.
"""

from __future__ import annotations

import os
import socket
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
    RT_PROTECTED_FILE_ACL_V1,
    RT_SOCKET_ACL_V1,
    AclSubjects,
    is_canonical,
)
from app.creation_broker.records import EntrySlot, ProvisionRequest
from app.services.real_launch.content_source import MAX_CONTENT, ContentUnavailable
from app.services.real_launch.pipeline import EntryProvisioningError

_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# kind -> (owner class, mode, closed ACL): the table the declared policy must equal
_CLOSED = {
    "socket": ("backend", "0620", RT_SOCKET_ACL_V1),
    "file": ("backend", "0440", RT_PROTECTED_FILE_ACL_V1),
}


class RuntimeEntryProvisioner:
    def __init__(
        self,
        *,
        runtime_root: Path,
        reaper_uid: int,
        subjects: Callable[[], AclSubjects],
        content: Callable[[str, str], bytes] | None = None,
    ) -> None:
        self._root, self._reaper_uid, self._subjects = runtime_root, reaper_uid, subjects
        self._content = content  # (execution_id, entry name) -> bytes, for protected files only
        self._sockets: dict[str, dict[str, socket.socket]] = {}

    def take_sockets(self, execution_id: str) -> dict[str, socket.socket]:
        """The bound (not yet listening) sockets, handed over once to the transport."""
        return self._sockets.pop(execution_id, {})

    def take_socket(self, execution_id: str, name: str) -> socket.socket | None:
        """One bound socket by entry name, handed over once; the others stay for their owners."""
        held = self._sockets.get(execution_id)
        if held is None:
            return None
        sock = held.pop(name, None)
        if not held:
            self._sockets.pop(execution_id, None)
        return sock

    def close(self, execution_id: str) -> None:
        for sock in self._sockets.pop(execution_id, {}).values():
            sock.close()

    def create(self, request: ProvisionRequest) -> None:
        entries = [s for s in request.slots if isinstance(s, EntrySlot)]
        if not entries:
            return
        subjects = self._subjects()
        for slot in entries:  # refuse before touching the filesystem
            self._declared(slot)
        try:
            dfd = self._open_directory(request.execution_id, subjects)
        except OSError as exc:
            raise EntryProvisioningError("runtime_dir_unavailable") from exc
        made: list[str] = []
        try:
            for slot in entries:
                try:
                    made.append(slot.name)
                    if slot.entry_kind == "socket":
                        self._socket(dfd, request.execution_id, slot, subjects)
                    else:
                        self._file(dfd, request.execution_id, slot, subjects)
                except (OSError, AclApplyError) as exc:
                    raise EntryProvisioningError("entry_creation_failed") from exc
        except EntryProvisioningError:
            self.close(request.execution_id)
            for name in made:
                try:
                    os.unlink(name, dir_fd=dfd)
                except OSError:
                    pass  # it may not exist yet; the reaper's cleanup removes any remnant
            raise
        finally:
            os.close(dfd)

    # -- checks ---------------------------------------------------------------------------------

    @staticmethod
    def _declared(slot: EntrySlot) -> None:
        owner, mode, acl = _CLOSED[slot.entry_kind]
        policy = dict(slot.policy)
        if policy.get("acl") is None or not is_canonical(policy["acl"]):
            raise EntryProvisioningError("entry_policy_not_closed")
        if policy != {"owner": owner, "mode": mode, "acl": acl}:
            raise EntryProvisioningError("entry_policy_not_closed")

    def _open_directory(self, execution_id: str, subjects: AclSubjects) -> int:
        """The delegated directory: a real directory of the reaper with exactly the closed ACL."""
        # The parent is --x only (no read), so it can be traversed but not opened for reading.
        root = os.open(self._root, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            dfd = os.open(execution_id, _DIR, dir_fd=root)
        finally:
            os.close(root)
        try:
            st = os.fstat(dfd)
            path = f"/proc/self/fd/{dfd}"
            if st.st_uid != self._reaper_uid:
                raise EntryProvisioningError("runtime_dir_untrusted")
            if has_default_acl(path) or read_acl_text(path, subjects) != RT_DIR_ACL_V1:
                raise EntryProvisioningError("runtime_dir_acl_mismatch")
        except (OSError, AclApplyError, EntryProvisioningError) as exc:
            os.close(dfd)
            if isinstance(exc, EntryProvisioningError):
                raise
            raise EntryProvisioningError("runtime_dir_unavailable") from exc
        return dfd

    @staticmethod
    def _self_check(st: os.stat_result, *, kind: int, mode: int) -> None:
        if (
            stat.S_IFMT(st.st_mode) != kind
            or st.st_uid != os.geteuid()
            or st.st_nlink != 1
            or stat.S_IMODE(st.st_mode) != mode
        ):
            raise EntryProvisioningError("entry_self_check_failed")

    # -- creation --------------------------------------------------------------------------------

    def _socket(self, dfd: int, execution_id: str, slot: EntrySlot, subjects: AclSubjects) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(f"/proc/self/fd/{dfd}/{slot.name}")
            leaf = os.open(slot.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            try:
                path = f"/proc/self/fd/{leaf}"
                os.chmod(path, 0o600)  # owner only until the ACL gives the mapped uid its write
                apply_closed_acl(path, slot.policy["acl"], subjects)
                self._self_check(os.stat(slot.name, dir_fd=dfd, follow_symlinks=False),
                                 kind=stat.S_IFSOCK, mode=int(slot.policy["mode"], 8))  # fmt: skip
            finally:
                os.close(leaf)
        except BaseException:
            sock.close()
            raise
        self._sockets.setdefault(execution_id, {})[slot.name] = sock

    def _file(self, dfd: int, execution_id: str, slot: EntrySlot, subjects: AclSubjects) -> None:
        if self._content is None:
            raise EntryProvisioningError("entry_content_unavailable")
        try:
            data = self._content(execution_id, slot.name)
        except ContentUnavailable as exc:
            raise EntryProvisioningError("entry_content_unavailable") from exc
        if len(data) > MAX_CONTENT:
            raise EntryProvisioningError("entry_content_too_large")
        fd = os.open(
            slot.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dfd,
        )
        try:
            os.write(fd, data)  # write first: the closed profile leaves the owner read-only
            apply_closed_acl(fd, slot.policy["acl"], subjects)
            self._self_check(os.fstat(fd), kind=stat.S_IFREG, mode=int(slot.policy["mode"], 8))
        finally:
            os.close(fd)
