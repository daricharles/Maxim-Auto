"""Rootless Docker runtime support for CyberSentinelAI (Phase B/C qualification).

Design rationale (see docs/ARCHITECTURE.md ADR-008 to ADR-013):
- CyberSentinelAI targets the rootless Docker daemon for all tool container execution
  so that even a container escape lands as an unprivileged user.
- The rootless daemon runs under uid=1000; tool containers run as uid=65532:65532.
- The subordinate UID/GID ranges are whatever the host allocated to the daemon's
  account. They are read from `/proc/<child_pid>/{uid,gid}_map`, never assumed.
- The backend creates UDS sockets owned by its own host UID (mode 0660).
- After socket creation and validation, `RootlessUdsChowner.chown_for_container` performs
  `nsenter --user=/proc/<child_pid>/ns/user -- chown 65532:65532 <path>` to remap
  ownership to the host IDs that container 65532:65532 maps to, still mode 0660.
- The parent socket directory remains owned by the backend (mode 0700), which allows
  the backend to unlink socket files after the container exits.
- No world-writable sockets are ever created.

Security invariants:
- `RootlessUdsChowner` reads `child_pid` from the rootless daemon's state directory
  (`/run/user/<uid>/dockerd-rootless/child_pid`) and enters ONLY the user namespace.
- It never enters mount, network, or PID namespaces.
- Chown operations are limited to paths explicitly supplied by the caller, which the
  `ExecutionUdsTransportManager` restricts to per-execution subdirectories of `work_dir`.
- `RootlessDockerContext` explicitly selects the `rootless` Docker context via
  `--context rootless` in every subprocess argv; it never modifies the CLI default.
- The class raises `RootlessDaemonUnavailableError` (a subclass of RuntimeError) rather
  than silently falling back to the rootful daemon.
"""

from __future__ import annotations

import asyncio
import itertools
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from app.core.exceptions import ValidationAppError


class RootlessDaemonUnavailableError(RuntimeError):
    """Raised when the rootless Docker daemon or its state files are inaccessible."""


# ---------------------------------------------------------------------------
# Rootless daemon state paths
# ---------------------------------------------------------------------------


def _rootless_state_dir(uid: int | None = None) -> Path:
    """Return `/run/user/<uid>/dockerd-rootless`."""
    effective_uid = uid if uid is not None else os.getuid()
    return Path(f"/run/user/{effective_uid}/dockerd-rootless")


def _rootless_socket_path(uid: int | None = None) -> Path:
    """Return `/run/user/<uid>/docker.sock`."""
    effective_uid = uid if uid is not None else os.getuid()
    return Path(f"/run/user/{effective_uid}/docker.sock")


def _rootless_child_pid_path(uid: int | None = None) -> Path:
    """Return path to `child_pid` file written by rootlesskit."""
    return _rootless_state_dir(uid) / "child_pid"


# ---------------------------------------------------------------------------
# Rootless daemon availability
# ---------------------------------------------------------------------------


_ID_LIMIT = 2**32 - 1
_MAX_MAP_EXTENTS = 340  # kernel limit


@dataclass(frozen=True, slots=True)
class IdExtent:
    """One `inside outside count` line of an ID map."""

    inside: int
    outside: int
    count: int


@dataclass(frozen=True, slots=True)
class IdMap:
    extents: tuple[IdExtent, ...]

    def to_host(self, inside_id: int) -> int | None:
        for extent in self.extents:
            if extent.inside <= inside_id < extent.inside + extent.count:
                return extent.outside + (inside_id - extent.inside)
        return None


@dataclass(frozen=True, slots=True)
class RootlessDaemonInfo:
    """Confirmed facts about the running rootless Docker daemon."""

    uid: int
    socket_path: Path
    child_pid: int
    child_userns_path: Path
    uid_map: IdMap
    gid_map: IdMap

    @property
    def docker_context_name(self) -> str:
        return "rootless"


def probe_rootless_daemon(uid: int | None = None, gid: int | None = None) -> RootlessDaemonInfo:
    """Read rootless daemon state without spawning subprocesses.

    Returns a `RootlessDaemonInfo` if the rootless daemon is running and healthy.
    Raises `RootlessDaemonUnavailableError` with a descriptive message otherwise.
    """
    effective_uid = uid if uid is not None else os.getuid()

    sock_path = _rootless_socket_path(effective_uid)
    if not sock_path.exists():
        raise RootlessDaemonUnavailableError(
            f"Rootless Docker socket not found at {sock_path}. "
            "Start the rootless daemon with: systemctl --user start docker.service"
        )
    try:
        st = os.stat(sock_path)
    except OSError as exc:
        raise RootlessDaemonUnavailableError(
            f"Cannot stat rootless Docker socket {sock_path}: {exc}"
        ) from exc
    if not stat.S_ISSOCK(st.st_mode):
        raise RootlessDaemonUnavailableError(
            f"Path {sock_path} exists but is not a Unix domain socket."
        )

    child_pid_path = _rootless_child_pid_path(effective_uid)
    try:
        child_pid_raw = child_pid_path.read_text().strip()
        child_pid = int(child_pid_raw)
    except (OSError, ValueError) as exc:
        raise RootlessDaemonUnavailableError(
            f"Cannot read rootless daemon child_pid from {child_pid_path}: {exc}"
        ) from exc

    child_userns_path = Path(f"/proc/{child_pid}/ns/user")
    if not child_userns_path.exists():
        raise RootlessDaemonUnavailableError(
            f"Rootless daemon child PID {child_pid} is no longer alive "
            f"(proc namespace {child_userns_path} not found). "
            "Restart the rootless daemon."
        )

    uid_map = _read_id_map(child_pid, "uid_map")
    gid_map = _read_id_map(child_pid, "gid_map")
    effective_gid = gid if gid is not None else os.getgid()
    verify_rootless_id_map(
        uid_map, own_id=effective_uid, container_id=_CONTAINER_NONROOT_UID, label="uid_map"
    )
    verify_rootless_id_map(
        gid_map, own_id=effective_gid, container_id=_CONTAINER_NONROOT_GID, label="gid_map"
    )

    return RootlessDaemonInfo(
        uid=effective_uid,
        socket_path=sock_path,
        child_pid=child_pid,
        child_userns_path=child_userns_path,
        uid_map=uid_map,
        gid_map=gid_map,
    )


def _read_id_map(child_pid: int, label: str) -> IdMap:
    try:
        text = Path(f"/proc/{child_pid}/{label}").read_text()
    except OSError as exc:
        raise RootlessDaemonUnavailableError(
            f"Cannot read {label} for rootless child PID {child_pid}: {exc}"
        ) from exc
    return parse_id_map(text, label=label)


def parse_id_map(text: str, *, label: str) -> IdMap:
    """Parse `/proc/<pid>/{uid,gid}_map`, rejecting anything not strictly well formed."""
    lines = [line.split() for line in text.splitlines() if line.strip()]
    if not lines or len(lines) > _MAX_MAP_EXTENTS:
        raise RootlessDaemonUnavailableError(f"{label} is empty or has too many entries.")
    extents: list[IdExtent] = []
    for fields in lines:
        if len(fields) != 3 or not all(
            f.isascii() and f.isdigit() and len(f) <= 10 for f in fields
        ):
            raise RootlessDaemonUnavailableError(f"{label} has a malformed entry: {fields!r}")
        inside, outside, count = (int(f) for f in fields)
        # 4294967295 is the "no ID" value, so no range may reach it.
        if count < 1 or inside + count > _ID_LIMIT or outside + count > _ID_LIMIT:
            raise RootlessDaemonUnavailableError(f"{label} has an out-of-range entry: {fields!r}")
        extents.append(IdExtent(inside, outside, count))
    for side in ("inside", "outside"):
        ordered = sorted(extents, key=lambda e: getattr(e, side))
        for left, right in itertools.pairwise(ordered):
            if getattr(left, side) + left.count > getattr(right, side):
                raise RootlessDaemonUnavailableError(f"{label} has overlapping {side} ranges.")
    return IdMap(tuple(extents))


def verify_rootless_id_map(id_map: IdMap, *, own_id: int, container_id: int, label: str) -> None:
    """Require the rootless layout: namespace 0 is us, the rest are subordinate IDs.

    The subordinate base is whatever the host allocated. No subordinate range may
    reach host root or our own ID, and `container_id` must be mapped.
    """
    if IdExtent(0, own_id, 1) not in id_map.extents:
        raise RootlessDaemonUnavailableError(
            f"{label} does not map namespace ID 0 to host ID {own_id} alone."
        )
    for extent in id_map.extents:
        if extent.inside == 0:
            continue
        for forbidden in (0, own_id):
            if extent.outside <= forbidden < extent.outside + extent.count:
                raise RootlessDaemonUnavailableError(
                    f"{label} maps a subordinate range onto host ID {forbidden}."
                )
    if id_map.to_host(container_id) is None:
        raise RootlessDaemonUnavailableError(f"{label} does not cover container ID {container_id}.")


def container_uid_to_host_uid(container_uid: int, *, daemon: RootlessDaemonInfo) -> int:
    """Host UID that a UID inside the rootless namespace corresponds to."""
    return _translate(daemon.uid_map, container_uid, "UID")


def container_gid_to_host_gid(container_gid: int, *, daemon: RootlessDaemonInfo) -> int:
    """Host GID that a GID inside the rootless namespace corresponds to."""
    return _translate(daemon.gid_map, container_gid, "GID")


def _translate(id_map: IdMap, container_id: int, label: str) -> int:
    host_id = id_map.to_host(container_id)
    if host_id is None:
        raise ValidationAppError(
            f"Container {label} {container_id} is not mapped by the rootless user namespace."
        )
    return host_id


# ---------------------------------------------------------------------------
# Secure UDS socket chown for rootless containers
# ---------------------------------------------------------------------------

NSENTER_BINARY = "nsenter"
_CONTAINER_NONROOT_UID = 65532
_CONTAINER_NONROOT_GID = 65532


class RootlessUdsChowner:
    """Remaps UDS socket ownership from the backend user to container UID 65532.

    Uses `nsenter --user=/proc/<child_pid>/ns/user -- chown 65532:65532 <path>`
    to perform the ownership change inside the rootless daemon's user namespace,
    where container UID 65532 is writable by the calling process (the daemon's owner
    appears as container UID 0, which has CAP_CHOWN within the namespace).

    Security properties:
    - Only the user namespace is entered; mount, network, and PID namespaces are not.
    - nsenter is called without a shell (create_subprocess_exec).
    - Only explicitly provided paths are chowned; no glob expansion.
    - Calling chown does NOT grant the backend user access to the socket; it removes it
      (that user is no longer the owner after chown, and mode 0660 denies others).
    - The calling process still owns the PARENT directory (mode 0700), so it retains
      the ability to unlink the socket file on cleanup.
    """

    def __init__(self, *, daemon: RootlessDaemonInfo) -> None:
        self._daemon = daemon

    async def chown_for_container(self, socket_path: Path) -> None:
        """Chown `socket_path` to container UID:GID 65532:65532 via nsenter.

        Verifies the path is a real, non-symlink Unix socket before and after.
        Raises `ValidationAppError` if any security invariant is violated.
        Raises `RootlessDaemonUnavailableError` if nsenter fails.
        """
        path = socket_path  # keep the original path; resolve() must come AFTER symlink check

        # Pre-chown validation: socket must exist, be a real socket (not symlink),
        # and currently be owned by the host backend process.
        _validate_socket_for_chown(path, expected_uid=os.getuid())
        expected_host_uid = container_uid_to_host_uid(_CONTAINER_NONROOT_UID, daemon=self._daemon)
        expected_host_gid = container_gid_to_host_gid(_CONTAINER_NONROOT_GID, daemon=self._daemon)

        userns_path = str(self._daemon.child_userns_path)
        chown_spec = f"{_CONTAINER_NONROOT_UID}:{_CONTAINER_NONROOT_GID}"

        try:
            proc = await asyncio.create_subprocess_exec(
                NSENTER_BINARY,
                f"--user={userns_path}",
                "--",
                "chown",
                "--no-dereference",
                chown_spec,
                str(path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        except (FileNotFoundError, OSError) as exc:
            raise RootlessDaemonUnavailableError(
                f"nsenter binary not found or failed to exec: {exc}"
            ) from exc
        except TimeoutError as exc:
            raise RootlessDaemonUnavailableError(
                "nsenter chown timed out after 5 seconds."
            ) from exc

        if proc.returncode != 0:
            detail = stderr.decode("utf-8", errors="replace").strip()
            raise RootlessDaemonUnavailableError(
                f"nsenter chown failed (exit {proc.returncode}): {detail}"
            )

        # Post-chown validation: socket must now be owned by the mapped host UID.
        _validate_socket_after_chown(
            path, expected_host_uid=expected_host_uid, expected_host_gid=expected_host_gid
        )


def _validate_socket_for_chown(path: Path, *, expected_uid: int) -> None:
    """Fail closed unless the socket is a real non-symlink UDS owned by expected_uid."""
    if path.is_symlink():
        raise ValidationAppError(f"Refusing to chown a symlinked socket path: {path}")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValidationAppError(f"Cannot stat socket before chown: {path}: {exc}") from exc
    if not stat.S_ISSOCK(st.st_mode):
        raise ValidationAppError(f"Path is not a Unix domain socket before chown: {path}")
    if st.st_uid != expected_uid:
        raise ValidationAppError(
            f"Socket owner mismatch before chown (expected uid {expected_uid}, "
            f"got {st.st_uid}): {path}"
        )
    mode = stat.S_IMODE(st.st_mode)
    if mode & stat.S_IWOTH:
        raise ValidationAppError(
            f"Socket is world-writable before chown (mode={oct(mode)}): {path}"
        )


def _validate_socket_after_chown(
    path: Path, *, expected_host_uid: int, expected_host_gid: int
) -> None:
    """Confirm the socket is now owned by the expected mapped host UID."""
    if path.is_symlink():
        raise ValidationAppError(f"Socket path became a symlink after chown: {path}")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValidationAppError(f"Cannot stat socket after chown: {path}: {exc}") from exc
    if not stat.S_ISSOCK(st.st_mode):
        raise ValidationAppError(f"Path is no longer a Unix domain socket after chown: {path}")
    if st.st_uid != expected_host_uid:
        raise ValidationAppError(
            f"Socket owner mismatch after chown (expected host uid {expected_host_uid}, "
            f"got {st.st_uid}): {path}"
        )
    if st.st_gid != expected_host_gid:
        raise ValidationAppError(
            f"Socket group mismatch after chown (expected host gid {expected_host_gid}, "
            f"got {st.st_gid}): {path}"
        )
    mode = stat.S_IMODE(st.st_mode)
    if mode & stat.S_IWOTH:
        raise ValidationAppError(f"Socket is world-writable after chown (mode={oct(mode)}): {path}")


# ---------------------------------------------------------------------------
# RootlessDockerContext: explicit context selector for Docker CLI calls
# ---------------------------------------------------------------------------


class RootlessDockerContext:
    """Supplies `--context rootless` to Docker CLI argv so the rootless daemon is used.

    This class does NOT modify ~/.docker/config.json or the CLI default context.
    Every Docker command issued through this context carries an explicit
    `--context rootless` flag immediately after `docker`, making the target daemon
    unambiguous in every subprocess invocation.

    The application MUST check `is_available()` before creating this object and
    fail closed if the rootless daemon is not running.
    """

    def __init__(self, *, daemon: RootlessDaemonInfo) -> None:
        self._daemon = daemon

    @classmethod
    def from_running_daemon(cls, uid: int | None = None) -> RootlessDockerContext:
        """Probe the rootless daemon and return a RootlessDockerContext, or raise."""
        daemon = probe_rootless_daemon(uid=uid)
        return cls(daemon=daemon)

    @property
    def daemon(self) -> RootlessDaemonInfo:
        return self._daemon

    def inject_context_flag(self, argv: list[str]) -> list[str]:
        """Return a copy of `argv` with `--context rootless` inserted after `docker`.

        Input:  ["docker", "run", ...]
        Output: ["docker", "--context", "rootless", "run", ...]

        Raises `ValidationAppError` if argv does not start with a docker binary name.
        """
        if not argv:
            raise ValidationAppError("Docker argv must not be empty.")
        binary = argv[0]
        if not (binary == "docker" or binary.endswith("/docker")):
            raise ValidationAppError(f"Expected docker binary as argv[0], got {binary!r}.")
        return [binary, "--context", self._daemon.docker_context_name, *argv[1:]]

    @staticmethod
    def is_available(uid: int | None = None) -> bool:
        """Return True if the rootless daemon appears to be running (no subprocess)."""
        try:
            probe_rootless_daemon(uid=uid)
            return True
        except RootlessDaemonUnavailableError:
            return False
