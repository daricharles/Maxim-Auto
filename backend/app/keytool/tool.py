"""Key generation, pin files, rotation, revocation and checks (backlog spec A, host-free core).

Rules this module enforces:
* Root only (``Host.geteuid() == 0``); every verb refuses otherwise.
* Never overwrites a key; rotation is its own verb.
* Mode A2 pipes the raw key straight into ``systemd-creds encrypt``; no plaintext key file ever
  exists. Mode A1 is chosen explicitly (never a silent fallback): a ``0600`` file in a ``0700``
  holder directory. If the chosen mode is unavailable the tool refuses.
* All writes are temp-file plus atomic link/rename in an already-opened directory, with
  ``O_NOFOLLOW``; any symlink or wrongly owned or moded component is refused.
* History is append-only JSONL, hash-chained, and never holds key material.
* Private bytes are never returned, logged or printed.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.creation_broker.canonical import ClosedModel
from app.creation_broker.signing import (
    RecordSigner,
    RecordVerifier,
    SignatureError,
    SignedRecord,
    key_id,
    public_key_bytes,
)

KEYS = ("K1", "K2", "K3", "K4")
ROTATION_DOMAIN = b"cybersentinel.key-rotation.v1\x00"
Mode = Literal["a1", "a2"]

# Domains each key may sign in (what a pin file may list). K4 and K2's phase-switch domain are
# finalized for K2 and K4 with backlog item B; a key with no domain cannot be pinned.
KEY_DOMAINS: dict[str, tuple[str, ...]] = {
    "K1": ("cybersentinel.creation-broker.v1",),
    "K2": ("cybersentinel.creation-broker.v1", "cybersentinel.phase-request.v1"),
    "K3": (
        "cybersentinel.reaper.v1",
        "cybersentinel.reaper-forwarder-authz.v1",
        "cybersentinel.reaper-intent-snapshot.v1",
        "cybersentinel.reaper-no-assessment.v1",
    ),
    "K4": ("cybersentinel.phase-ack.v1",),
}
HOLDER_ACCOUNTS = {
    "K1": "cybersentinel",
    "K2": "cybersentinel-creator",
    "K3": "cybersentinel-reaper",
    "K4": "root",
}
_VERIFIER = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MAX_FILE = 1 << 20
_ZERO = "0" * 64
_HISTORY_FIELDS = {"n", "prev", "event", "key_id", "key", "at", "operator", "detail"}
_EVENTS = {
    "generate": "signing_key_generated",
    "pin": "signing_key_pinned",
    "rotate": "signing_key_rotated",
    "revoke": "signing_key_revoked",
    "promote": "signing_key_rotated",
}

# One distinct exit code per refusal class (spec A.3).
EXIT_CODES = {
    "bad_args": 2,
    "not_root": 10,
    "key_exists": 11,
    "holder_missing": 12,
    "bad_mode": 13,
    "mode_unavailable": 14,
    "key_absent": 15,
    "fingerprint_mismatch": 16,
    "rotation_pending": 17,
    "cannot_sign": 18,
    "unsafe_path": 19,
    "check_failed": 20,
    "domains_unspecified": 21,
    "key_revoked": 22,
    "pin_exists": 23,
    "fingerprint_missing": 24,
    "already_revoked": 25,
    "no_pending_key": 26,
    "pin_missing": 27,
    "statement_invalid": 28,
}


class ToolError(Exception):
    """A refusal. ``code`` is one of ``EXIT_CODES``; the message never holds key material."""

    def __init__(self, code: str, message: str = "") -> None:
        if code not in EXIT_CODES:
            raise ValueError(f"unknown refusal class {code!r}")
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code


class Host(Protocol):
    """Everything that touches the machine beyond plain file I/O in the layout."""

    def geteuid(self) -> int: ...
    def lookup_user(self, name: str) -> tuple[int, int] | None: ...
    def fchown(self, fd: int, uid: int, gid: int) -> None: ...
    def creds_available(self) -> bool: ...
    def creds_encrypt(self, name: str, data: bytes) -> bytes: ...
    def creds_decrypt(self, name: str, data: bytes) -> bytes: ...
    def now(self) -> str: ...
    def operator(self) -> str: ...
    def audit(self, event: str, fields: dict[str, str]) -> None: ...


@dataclass(frozen=True)
class Layout:
    etc: Path
    root_uid: int = 0
    root_gid: int = 0

    @property
    def credentials(self) -> Path:
        return self.etc / "credentials"

    @property
    def keys(self) -> Path:
        return self.etc / "keys"

    @property
    def pins(self) -> Path:
        return self.etc / "pins"

    @property
    def holders(self) -> Path:
        return self.etc / "holder-keys"

    def holder_dir(self, key: str) -> Path:
        return self.holders / key


@dataclass
class Finding:
    key: str
    problem: str


@dataclass
class KeyInfo:
    key: str
    key_id: str
    public_key: str  # base64 of the raw 32 bytes
    mode: str
    pending: bool = False


class KeyRotationStatement(ClosedModel):
    """K3 rotation: the old key vouches for the new one (ADR-019 B.3)."""

    kind: Literal["key_rotation"] = "key_rotation"
    key: str
    old_key_id: str
    new_key_id: str
    new_public_key: str
    at: str


# -- safe file primitives ------------------------------------------------------------------------


def _fail(code: str, message: str) -> ToolError:
    return ToolError(code, message)


def _open_dir(path: Path, *, uid: int, gid: int, mode: int, create: bool, host: Host) -> int:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not create:
            raise _fail("key_absent", f"{path.name} is missing") from None
        os.mkdir(path, 0o700)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(fd, mode)
            host.fchown(fd, uid, gid)
        except BaseException:
            os.close(fd)
            raise
        return fd
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise _fail("unsafe_path", f"{path.name} is not a plain directory")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    s = os.fstat(fd)
    if s.st_uid != uid:
        os.close(fd)
        raise _fail("unsafe_path", f"{path.name} has the wrong owner")
    if stat.S_IMODE(s.st_mode) != mode:
        os.close(fd)
        raise _fail("bad_mode", f"{path.name} must be {mode:04o}")
    return fd


class _Dirs:
    """Opens the layout's directories top-down, refusing symlinks and wrong owner or mode."""

    def __init__(self, layout: Layout, host: Host, *, create: bool) -> None:
        self.layout, self.host, self.create = layout, host, create
        self._fds: list[int] = []

    def __enter__(self) -> _Dirs:
        etc = self.layout.etc
        if os.path.realpath(etc.parent) != str(etc.parent):
            raise _fail("unsafe_path", "a parent of the configuration directory is a symlink")
        self.root_fd = self._root(etc, 0o755)
        return self

    def __exit__(self, *_exc: object) -> None:
        for fd in self._fds:
            with contextlib.suppress(OSError):
                os.close(fd)

    def _root(self, path: Path, mode: int) -> int:
        fd = _open_dir(
            path,
            uid=self.layout.root_uid,
            gid=self.layout.root_gid,
            mode=mode,
            create=self.create,
            host=self.host,
        )
        self._fds.append(fd)
        return fd

    def root_dir(self, path: Path, mode: int) -> int:
        return self._root(path, mode)

    def optional_dir(self, path: Path, mode: int) -> int | None:
        """The directory if it exists (still fully checked), else None. Never creates."""
        if not os.path.lexists(path):
            return None
        return self._root(path, mode)

    def holder_dir(self, key: str, holder: tuple[int, int]) -> int:
        self._root(self.layout.holders, 0o755)
        fd = _open_dir(
            self.layout.holder_dir(key),
            uid=holder[0],
            gid=holder[1],
            mode=0o700,
            create=self.create,
            host=self.host,
        )
        self._fds.append(fd)
        return fd


def _exists(dirfd: int, name: str) -> bool:
    try:
        os.lstat(name, dir_fd=dirfd)
    except FileNotFoundError:
        return False
    return True


def _write(
    dirfd: int, name: str, data: bytes, *, mode: int, uid: int, gid: int, replace: bool, host: Host
) -> None:
    tmp = f".{name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dirfd)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fchmod(fd, mode)
        host.fchown(fd, uid, gid)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        os.unlink(tmp, dir_fd=dirfd)
        raise
    os.close(fd)
    try:
        if replace:
            os.rename(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
        else:
            os.link(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd, follow_symlinks=False)
            os.unlink(tmp, dir_fd=dirfd)
    except FileExistsError:
        os.unlink(tmp, dir_fd=dirfd)
        raise _fail("key_exists", f"{name} already exists") from None
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=dirfd)
        raise
    os.fsync(dirfd)


def _read(dirfd: int, name: str, *, uid: int, mode: int) -> bytes:
    """Read a regular, single-link file with the expected owner and mode; never follows links."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd)
    except FileNotFoundError:
        raise _fail("key_absent", f"{name} is missing") from None
    except OSError as exc:
        raise _fail("unsafe_path", f"{name} cannot be opened safely") from exc
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise _fail("unsafe_path", f"{name} is not a single-link regular file")
        if s.st_uid != uid:
            raise _fail("unsafe_path", f"{name} has the wrong owner")
        if stat.S_IMODE(s.st_mode) != mode:
            raise _fail("bad_mode", f"{name} must be {mode:04o}")
        data = os.read(fd, _MAX_FILE + 1)
        if len(data) > _MAX_FILE:
            raise _fail("unsafe_path", f"{name} is too large")
        return data
    finally:
        os.close(fd)


def _raw_private(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )


def _canon(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


# -- tool ---------------------------------------------------------------------------------------


@dataclass
class KeyTool:
    layout: Layout
    host: Host
    _lock_fds: list[int] = field(default_factory=list, repr=False)

    # -- common ---------------------------------------------------------------------------------

    def _need_root(self) -> None:
        if self.host.geteuid() != 0:
            raise _fail("not_root", "this tool runs only as root")

    @staticmethod
    def _key(key: str) -> str:
        if key not in KEYS:
            raise _fail("bad_args", "key must be one of K1, K2, K3, K4")
        return key

    def _holder(self, key: str) -> tuple[int, int]:
        found = self.host.lookup_user(HOLDER_ACCOUNTS[key])
        if found is None:
            raise _fail("holder_missing", f"account {HOLDER_ACCOUNTS[key]} does not exist")
        return found

    def _slot(self, key: str, pending: bool) -> str:
        return f"{key}.next" if pending else key

    def _audit(self, event: str, key: str, **fields: str) -> None:
        self.host.audit(event, {"key": key, **fields})

    # -- history --------------------------------------------------------------------------------

    def _history_append(self, dirs: _Dirs, kind: str, key: str, kid: str, detail: str = "") -> None:
        keys_fd = dirs.root_dir(self.layout.keys, 0o755)
        lay = self.layout
        fd = os.open(
            "history.jsonl",
            os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
            0o644,
            dir_fd=keys_fd,
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != lay.root_uid:
                raise _fail("unsafe_path", "history is not a root-owned regular file")
            if stat.S_IMODE(s.st_mode) != 0o644:
                raise _fail("bad_mode", "history must be 0644")
            raw = b""
            while chunk := os.read(fd, 65536):
                raw += chunk
                if len(raw) > 64 << 20:
                    raise _fail("unsafe_path", "history is too large")
            lines = raw.splitlines()
            n = len(lines) + 1
            prev = hashlib.sha256(lines[-1]).hexdigest() if lines else _ZERO
            entry = {
                "n": n,
                "prev": prev,
                "event": _EVENTS[kind],
                "key_id": kid,
                "key": key,
                "at": self.host.now(),
                "operator": self.host.operator(),
                "detail": detail,
            }
            os.write(fd, _canon(entry) + b"\n")
            os.fsync(fd)
        finally:
            os.close(fd)

    def _history(self, dirs: _Dirs) -> list[dict[str, object]]:
        keys_fd = dirs.optional_dir(self.layout.keys, 0o755)
        if keys_fd is None or not _exists(keys_fd, "history.jsonl"):
            return []
        raw = _read(keys_fd, "history.jsonl", uid=self.layout.root_uid, mode=0o644)
        out: list[dict[str, object]] = []
        for line in raw.splitlines():
            doc = json.loads(line)
            if not isinstance(doc, dict):
                raise _fail("check_failed", "history line is not an object")
            out.append(doc)
        return out

    def _revoked_ids(self, dirs: _Dirs) -> set[str]:
        return {
            str(e["key_id"])
            for e in self._history(dirs)
            if e.get("event") == "signing_key_revoked" and "key_id" in e
        }

    # -- public records -------------------------------------------------------------------------

    def _pub_name(self, key: str, pending: bool) -> str:
        return f"{self._slot(key, pending)}.pub.json"

    def _load_pub(self, dirs: _Dirs, key: str, pending: bool) -> KeyInfo:
        keys_fd = dirs.root_dir(self.layout.keys, 0o755)
        raw = _read(keys_fd, self._pub_name(key, pending), uid=self.layout.root_uid, mode=0o644)
        try:
            doc = json.loads(raw)
            pub = base64.b64decode(doc["public_key"], validate=True)
            kid = doc["key_id"]
            mode = doc["mode"]
        except (ValueError, KeyError, TypeError) as exc:
            raise _fail("check_failed", f"{key} public record is unreadable") from exc
        if len(pub) != 32 or key_id(pub) != kid or mode not in ("a1", "a2"):
            raise _fail("check_failed", f"{key} public record is inconsistent")
        return KeyInfo(key, kid, doc["public_key"], mode, pending)

    def _store_private(
        self, dirs: _Dirs, key: str, raw: bytes, mode: Mode, pending: bool
    ) -> Callable[[], None]:
        """Install the private key; return an undo that removes exactly what was written."""
        name = self._slot(key, pending)
        lay = self.layout
        if mode == "a2":
            cred_fd = dirs.root_dir(lay.credentials, 0o700)
            if _exists(cred_fd, f"{name}.cred"):
                raise _fail("key_exists", f"{name} already exists")
            blob = self.host.creds_encrypt(key, raw)
            if raw in blob:
                raise _fail("mode_unavailable", "systemd-creds returned the plaintext key")
            _write(
                cred_fd, f"{name}.cred", blob,
                mode=0o600, uid=lay.root_uid, gid=lay.root_gid, replace=False, host=self.host,
            )  # fmt: skip
            return lambda: os.unlink(f"{name}.cred", dir_fd=cred_fd)
        holder = self._holder(key)
        hold_fd = dirs.holder_dir(key, holder)
        if _exists(hold_fd, f"{name}.key"):
            raise _fail("key_exists", f"{name} already exists")
        _write(
            hold_fd, f"{name}.key", raw,
            mode=0o600, uid=holder[0], gid=holder[1], replace=False, host=self.host,
        )  # fmt: skip
        return lambda: os.unlink(f"{name}.key", dir_fd=hold_fd)

    def _store_public(
        self, dirs: _Dirs, key: str, pub: bytes, mode: Mode, pending: bool
    ) -> Callable[[], None]:
        lay = self.layout
        keys_fd = dirs.root_dir(lay.keys, 0o755)
        name = self._pub_name(key, pending)
        doc = {
            "key_id": key_id(pub),
            "key": key,
            "public_key": base64.b64encode(pub).decode("ascii"),
            "mode": mode,
            "created_at": self.host.now(),
        }
        _write(
            keys_fd, name, _canon(doc),
            mode=0o644, uid=lay.root_uid, gid=lay.root_gid, replace=False, host=self.host,
        )  # fmt: skip
        return lambda: os.unlink(name, dir_fd=keys_fd)

    def _present(self, dirs: _Dirs, key: str, pending: bool) -> bool:
        keys_fd = dirs.optional_dir(self.layout.keys, 0o755)
        return keys_fd is not None and _exists(keys_fd, self._pub_name(key, pending))

    def _current_mode(self, dirs: _Dirs, key: str) -> Mode:
        return self._load_pub(dirs, key, False).mode  # type: ignore[return-value]

    def _create(self, dirs: _Dirs, key: str, mode: Mode, pending: bool) -> KeyInfo:
        priv = Ed25519PrivateKey.generate()
        raw = _raw_private(priv)
        pub = public_key_bytes(priv.public_key())
        undo_priv = self._store_private(dirs, key, raw, mode, pending)
        try:
            self._store_public(dirs, key, pub, mode, pending)
        except BaseException:
            with contextlib.suppress(OSError):
                undo_priv()
            raise
        return KeyInfo(key, key_id(pub), base64.b64encode(pub).decode("ascii"), mode, pending)

    # -- verbs ----------------------------------------------------------------------------------

    def generate(self, key: str, mode: Mode = "a2") -> KeyInfo:
        self._need_root()
        key = self._key(key)
        if mode not in ("a1", "a2"):
            raise _fail("bad_args", "mode must be a1 or a2")
        if mode == "a2" and not self.host.creds_available():
            raise _fail("mode_unavailable", "systemd-creds is not usable here; use --mode a1")
        self._holder(key)
        with _Dirs(self.layout, self.host, create=True) as dirs:
            if self._present(dirs, key, False):
                raise _fail("key_exists", f"{key} already exists; use rotate")
            info = self._create(dirs, key, mode, False)
            self._history_append(dirs, "generate", key, info.key_id, f"mode={mode}")
        self._audit("signing_key_generated", key, key_id=info.key_id, mode=mode)
        return info

    def show(self, key: str, *, pending: bool = False) -> KeyInfo:
        self._need_root()
        key = self._key(key)
        with _Dirs(self.layout, self.host, create=False) as dirs:
            return self._load_pub(dirs, key, pending)

    def pin_file(
        self,
        key: str,
        verifier: str,
        fingerprint: str | None,
        *,
        domains: list[str] | None = None,
        pending: bool = False,
    ) -> Path:
        self._need_root()
        key = self._key(key)
        if not _VERIFIER.match(verifier):
            raise _fail("bad_args", "verifier name is not valid")
        if not fingerprint:
            raise _fail("fingerprint_missing", "the out-of-band fingerprint is required")
        allowed = KEY_DOMAINS[key]
        if not allowed:
            raise _fail("domains_unspecified", f"{key} has no specified signing domain yet")
        chosen = tuple(sorted(set(domains))) if domains else allowed
        if not set(chosen) <= set(allowed):
            raise _fail("bad_args", "a domain is not one this key may sign in")
        lay = self.layout
        with _Dirs(self.layout, self.host, create=True) as dirs:
            info = self._load_pub(dirs, key, pending)
            if not _HEX64.match(fingerprint) or not hmac.compare_digest(
                fingerprint.encode("ascii"), info.key_id.encode("ascii")
            ):
                raise _fail("fingerprint_mismatch", "fingerprint does not match the stored key")
            if info.key_id in self._revoked_ids(dirs):
                raise _fail("key_revoked", "a revoked key is never re-pinned")
            dirs.root_dir(lay.pins, 0o755)
            vdir = lay.pins / verifier
            vfd = dirs.root_dir(vdir, 0o755)
            name = self._pub_name(key, pending)
            if _exists(vfd, name):
                have = json.loads(_read(vfd, name, uid=lay.root_uid, mode=0o644))
                if have.get("key_id") == info.key_id:
                    return vdir / name
                raise _fail("pin_exists", "a different key is pinned; revoke it first")
            doc = {
                "key_id": info.key_id,
                "public_key": info.public_key,
                "domains": list(chosen),
                "created_at": self.host.now(),
            }
            _write(
                vfd, name, _canon(doc),
                mode=0o644, uid=lay.root_uid, gid=lay.root_gid, replace=False, host=self.host,
            )  # fmt: skip
            self._history_append(dirs, "pin", key, info.key_id, f"verifier={verifier}")
        self._audit("signing_key_pinned", key, key_id=info.key_id, verifier=verifier)
        return vdir / name

    def rotate(self, key: str) -> KeyInfo:
        self._need_root()
        key = self._key(key)
        with _Dirs(self.layout, self.host, create=False) as dirs:
            old = self._load_pub(dirs, key, False)
            if self._present(dirs, key, True):
                raise _fail("rotation_pending", f"{key} already has a pending rotation")
            old_signer = self._old_signer(dirs, old) if key == "K3" else None
            new = self._create(dirs, key, old.mode, True)  # type: ignore[arg-type]
            if old_signer is not None:
                self._write_statement(dirs, old_signer, old, new)
            self._history_append(dirs, "rotate", key, new.key_id, f"pending; old={old.key_id}")
        self._audit("signing_key_rotated", key, key_id=new.key_id, old_key_id=old.key_id)
        return new

    def _old_signer(self, dirs: _Dirs, old: KeyInfo) -> RecordSigner:
        """K3 only. The old key must be able to sign; otherwise there is no rotation."""
        lay = self.layout
        try:
            if old.mode == "a2":
                blob = _read(
                    dirs.root_dir(lay.credentials, 0o700), "K3.cred",
                    uid=lay.root_uid, mode=0o600,
                )  # fmt: skip
                raw = self.host.creds_decrypt("K3", blob)
            else:
                hold = self._holder("K3")
                raw = _read(dirs.holder_dir("K3", hold), "K3.key", uid=hold[0], mode=0o600)
            priv = Ed25519PrivateKey.from_private_bytes(raw)
        except (ToolError, ValueError, OSError) as exc:
            raise _fail("cannot_sign", "the current K3 cannot sign a rotation statement") from exc
        if key_id(public_key_bytes(priv.public_key())) != old.key_id:
            raise _fail("cannot_sign", "the stored K3 does not match its public record")
        return RecordSigner(priv, ROTATION_DOMAIN)

    def _write_statement(
        self, dirs: _Dirs, signer: RecordSigner, old: KeyInfo, new: KeyInfo
    ) -> None:
        lay = self.layout
        stmt = KeyRotationStatement(
            key=old.key,
            old_key_id=old.key_id,
            new_key_id=new.key_id,
            new_public_key=new.public_key,
            at=self.host.now(),
        )
        signed = signer.sign(stmt)
        _write(
            dirs.root_dir(lay.keys, 0o755), f"K3.rotation.{new.key_id}.json",
            _canon(signed.model_dump()),
            mode=0o644, uid=lay.root_uid, gid=lay.root_gid, replace=False, host=self.host,
        )  # fmt: skip

    def promote(self, key: str, fingerprint: str | None) -> KeyInfo:
        """Make the pending key current. Requires the out-of-band fingerprint of the NEW key.

        Order (each step is atomic and the whole verb can be re-run after a crash): pin files,
        public record, private key, history. The old key is then revoked in the history, which
        keeps it from ever being pinned again. Refuses before changing anything if a verifier
        that pins the old key has no ``.next`` pin for the new one.
        """
        self._need_root()
        key = self._key(key)
        if not fingerprint:
            raise _fail("fingerprint_missing", "the out-of-band fingerprint is required")
        lay = self.layout
        with _Dirs(self.layout, self.host, create=False) as dirs:
            cur = self._load_pub(dirs, key, False)
            if self._present(dirs, key, True):
                new = self._load_pub(dirs, key, True)
                old_id = cur.key_id
                resumed = False
            else:
                found = self._rotation_old_id(dirs, key, cur)
                if found is None:
                    raise _fail("no_pending_key", f"{key} has no pending key")
                new, old_id, resumed = cur, found, True
            if not _HEX64.match(fingerprint) or not hmac.compare_digest(
                fingerprint.encode("ascii"), new.key_id.encode("ascii")
            ):
                raise _fail("fingerprint_mismatch", "fingerprint does not match the new key")
            if new.key_id in self._revoked_ids(dirs):
                raise _fail("key_revoked", "a revoked key cannot be promoted")
            if not resumed:
                if key == "K3":
                    self._verify_statement(dirs, cur, new)
                self._require_next_pins(dirs, old_id, new)
            self._move_pins(dirs, key, new)
            keys_fd = dirs.root_dir(lay.keys, 0o755)
            if not resumed:
                os.rename(
                    self._pub_name(key, True), self._pub_name(key, False),
                    src_dir_fd=keys_fd, dst_dir_fd=keys_fd,
                )  # fmt: skip
                os.fsync(keys_fd)
            self._move_private(dirs, key, new.mode)
            entries = self._history(dirs)
            if not any(
                e.get("event") == "signing_key_revoked" and e.get("key_id") == old_id
                for e in entries
            ):
                self._history_append(dirs, "revoke", key, old_id, f"superseded_by={new.key_id}")
            if not any(
                e.get("event") == "signing_key_rotated"
                and e.get("key_id") == new.key_id
                and str(e.get("detail", "")).startswith("promoted")
                for e in entries
            ):
                self._history_append(dirs, "promote", key, new.key_id, f"promoted; old={old_id}")
        self._audit("signing_key_promoted", key, key_id=new.key_id, old_key_id=old_id)
        return KeyInfo(key, new.key_id, new.public_key, new.mode, False)

    def _rotation_old_id(self, dirs: _Dirs, key: str, cur: KeyInfo) -> str | None:
        """After a crash past the public-record swap: the old key id, from the rotate entry."""
        for e in reversed(self._history(dirs)):
            if e.get("event") == "signing_key_rotated" and e.get("key_id") == cur.key_id:
                m = re.fullmatch(r"(?:pending|promoted); old=([0-9a-f]{64})", str(e.get("detail")))
                if m and e.get("key") == key:
                    return m.group(1)
        return None

    def _verify_statement(self, dirs: _Dirs, old: KeyInfo, new: KeyInfo) -> None:
        keys_fd = dirs.root_dir(self.layout.keys, 0o755)
        try:
            raw = _read(
                keys_fd, f"K3.rotation.{new.key_id}.json", uid=self.layout.root_uid, mode=0o644
            )
            stmt = RecordVerifier(base64.b64decode(old.public_key), ROTATION_DOMAIN).verify(
                SignedRecord.model_validate_json(raw), KeyRotationStatement, "key_rotation"
            )
        except (ToolError, SignatureError, ValueError, OSError) as exc:
            raise _fail("statement_invalid", "the K3 rotation statement does not verify") from exc
        if (stmt.key, stmt.old_key_id, stmt.new_key_id, stmt.new_public_key) != (
            "K3", old.key_id, new.key_id, new.public_key,
        ):  # fmt: skip
            raise _fail("statement_invalid", "the K3 rotation statement names other keys")

    def _pin_ids(self, dirs: _Dirs, vfd: int, name: str) -> str | None:
        if not _exists(vfd, name):
            return None
        try:
            doc = json.loads(_read(vfd, name, uid=self.layout.root_uid, mode=0o644))
        except ValueError as exc:
            raise _fail("check_failed", f"pin {name} is unreadable") from exc
        kid = doc.get("key_id") if isinstance(doc, dict) else None
        return kid if isinstance(kid, str) else None

    def _require_next_pins(self, dirs: _Dirs, old_id: str, new: KeyInfo) -> None:
        lay = self.layout
        key = new.key
        pins_fd = dirs.optional_dir(lay.pins, 0o755)
        if pins_fd is None:
            return
        for vname in sorted(os.listdir(pins_fd)):
            vfd = dirs.root_dir(lay.pins / vname, 0o755)
            if (
                self._pin_ids(dirs, vfd, f"{key}.pub.json") == old_id
                and self._pin_ids(dirs, vfd, f"{key}.next.pub.json") != new.key_id
            ):
                raise _fail("pin_missing", f"verifier {vname} has no pin for the new {key}")

    def _move_pins(self, dirs: _Dirs, key: str, new: KeyInfo) -> None:
        lay = self.layout
        pins_fd = dirs.optional_dir(lay.pins, 0o755)
        if pins_fd is None:
            return
        for vname in sorted(os.listdir(pins_fd)):
            vfd = dirs.root_dir(lay.pins / vname, 0o755)
            if self._pin_ids(dirs, vfd, f"{key}.next.pub.json") == new.key_id:
                os.rename(f"{key}.next.pub.json", f"{key}.pub.json", src_dir_fd=vfd, dst_dir_fd=vfd)
                os.fsync(vfd)

    def _move_private(self, dirs: _Dirs, key: str, mode: str) -> None:
        lay = self.layout
        if mode == "a2":
            fd = dirs.root_dir(lay.credentials, 0o700)
            src, dst = f"{key}.next.cred", f"{key}.cred"
        else:
            fd = dirs.holder_dir(key, self._holder(key))
            src, dst = f"{key}.next.key", f"{key}.key"
        if _exists(fd, src):
            os.rename(src, dst, src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        elif not _exists(fd, dst):
            raise _fail("key_absent", f"{key} has no private key to promote")

    def revoke(self, key: str) -> list[Path]:
        self._need_root()
        key = self._key(key)
        lay = self.layout
        removed: list[Path] = []
        with _Dirs(self.layout, self.host, create=False) as dirs:
            info = self._load_pub(dirs, key, False)
            if info.key_id in self._revoked_ids(dirs):
                raise _fail("already_revoked", f"{key} is already revoked")
            self._history_append(dirs, "revoke", key, info.key_id, "revoked_at")
            pins_fd = dirs.optional_dir(lay.pins, 0o755)
            if pins_fd is not None:
                for vname in sorted(os.listdir(pins_fd)):
                    vdir = lay.pins / vname
                    vfd = dirs.root_dir(vdir, 0o755)
                    for fname in (f"{key}.pub.json", f"{key}.next.pub.json"):
                        if not _exists(vfd, fname):
                            continue
                        doc = json.loads(_read(vfd, fname, uid=lay.root_uid, mode=0o644))
                        if doc.get("key_id") == info.key_id:
                            os.unlink(fname, dir_fd=vfd)
                            removed.append(vdir / fname)
        self._audit("signing_key_revoked", key, key_id=info.key_id)
        return removed

    # -- check ----------------------------------------------------------------------------------

    def check(self) -> list[Finding]:
        self._need_root()
        findings: list[Finding] = []
        if not os.path.lexists(self.layout.etc):
            return findings

        def bad(key: str, problem: str) -> None:
            findings.append(Finding(key, problem))

        def guarded(key: str, what: str, fn: Callable[[], None]) -> None:
            try:
                fn()
            except ToolError as exc:
                bad(key, f"{what}: {exc.code}")
            except (ValueError, KeyError, TypeError, OSError):
                bad(key, f"{what}: unreadable")

        with _Dirs(self.layout, self.host, create=False) as dirs:
            revoked: set[str] = set()
            guarded("history", "history", lambda: self._check_history(dirs, findings))
            with contextlib.suppress(ToolError, ValueError, OSError):
                revoked = self._revoked_ids(dirs)
            for key in KEYS:
                for pending in (False, True):
                    guarded(
                        key,
                        "next" if pending else "current",
                        lambda k=key, p=pending: self._check_key(dirs, k, p, revoked, findings),  # type: ignore[misc]
                    )
            guarded("pins", "pins", lambda: self._check_pins(dirs, revoked, findings))
        for f in findings:
            self._audit("signing_key_check_failed", f.key, problem=f.problem)
        return findings

    def _check_key(
        self, dirs: _Dirs, key: str, pending: bool, revoked: set[str], out: list[Finding]
    ) -> None:
        lay = self.layout
        name = self._slot(key, pending)
        has_pub = self._present(dirs, key, pending)
        cred_fd = dirs.optional_dir(lay.credentials, 0o700)
        has_cred = cred_fd is not None and _exists(cred_fd, f"{name}.cred")
        holder_dir = lay.holder_dir(key)
        has_key = False
        hold_fd = -1
        if os.path.lexists(holder_dir):
            hold = self._holder(key)
            hold_fd = dirs.holder_dir(key, hold)
            has_key = _exists(hold_fd, f"{name}.key")
        if not (has_pub or has_cred or has_key):
            return  # nothing generated in this slot
        if not has_pub:
            out.append(Finding(key, f"{name}: private key present without a public record"))
            return
        info = self._load_pub(dirs, key, pending)
        if has_cred and has_key:
            out.append(Finding(key, f"{name}: both a credential and a plain key file exist"))
        if info.mode == "a2":
            if has_key:
                out.append(Finding(key, f"{name}: stray private-key file for an A2 key"))
            if cred_fd is None or not has_cred:
                out.append(Finding(key, f"{name}: credential is missing"))
            else:
                blob = _read(cred_fd, f"{name}.cred", uid=lay.root_uid, mode=0o600)
                try:
                    raw = self.host.creds_decrypt(key, blob)
                    ok = (
                        key_id(
                            public_key_bytes(Ed25519PrivateKey.from_private_bytes(raw).public_key())
                        )
                        == info.key_id
                    )
                except (ToolError, ValueError):
                    ok = False
                if not ok:
                    out.append(Finding(key, f"{name}: credential does not load or match"))
        else:
            if has_cred:
                out.append(Finding(key, f"{name}: stray credential for an A1 key"))
            if not has_key:
                out.append(Finding(key, f"{name}: key file is missing"))
            else:
                hold = self._holder(key)
                raw = _read(hold_fd, f"{name}.key", uid=hold[0], mode=0o600)
                try:
                    ok = (
                        key_id(
                            public_key_bytes(Ed25519PrivateKey.from_private_bytes(raw).public_key())
                        )
                        == info.key_id
                    )
                except ValueError:
                    ok = False
                if not ok:
                    out.append(Finding(key, f"{name}: key file does not match its public record"))
        if info.key_id in revoked and not pending:
            out.append(Finding(key, f"{name}: key is revoked but still installed"))

    def _check_pins(self, dirs: _Dirs, revoked: set[str], out: list[Finding]) -> None:
        lay = self.layout
        pins_fd = dirs.optional_dir(lay.pins, 0o755)
        if pins_fd is None:
            return
        for vname in sorted(os.listdir(pins_fd)):
            vdir = lay.pins / vname
            vfd = dirs.root_dir(vdir, 0o755)
            for fname in sorted(os.listdir(vfd)):
                label = f"{vname}/{fname}"
                m = re.fullmatch(r"(K[1-4])(\.next)?\.pub\.json", fname)
                if m is None:
                    out.append(Finding("pins", f"{label}: unexpected file"))
                    continue
                key, pending = m.group(1), m.group(2) is not None
                try:
                    doc = json.loads(_read(vfd, fname, uid=lay.root_uid, mode=0o644))
                    pub = base64.b64decode(doc["public_key"], validate=True)
                except ToolError as exc:
                    out.append(Finding(key, f"{label}: {exc.code}"))
                    continue
                except (ValueError, KeyError, TypeError):
                    out.append(Finding(key, f"{label}: unreadable"))
                    continue
                if len(pub) != 32 or key_id(pub) != doc.get("key_id"):
                    out.append(Finding(key, f"{label}: key_id is not the hash of the public key"))
                    continue
                try:
                    stored = self._load_pub(dirs, key, pending)
                except ToolError:
                    out.append(Finding(key, f"{label}: pinned key has no public record"))
                    continue
                if stored.key_id != doc["key_id"]:
                    out.append(Finding(key, f"{label}: pin differs from the stored key"))
                if doc["key_id"] in revoked:
                    out.append(Finding(key, f"{label}: revoked key is pinned"))
                if not set(doc.get("domains", [])) <= set(KEY_DOMAINS[key]):
                    out.append(Finding(key, f"{label}: pin lists a domain the key may not sign in"))

    def _check_history(self, dirs: _Dirs, out: list[Finding]) -> None:
        prev = _ZERO
        keys_fd = dirs.optional_dir(self.layout.keys, 0o755)
        if keys_fd is None or not _exists(keys_fd, "history.jsonl"):
            return
        raw = _read(keys_fd, "history.jsonl", uid=self.layout.root_uid, mode=0o644)
        for i, line in enumerate(raw.splitlines(), start=1):
            try:
                doc = json.loads(line)
            except ValueError:
                out.append(Finding("history", f"line {i}: not JSON"))
                return
            if not isinstance(doc, dict) or set(doc) - _HISTORY_FIELDS:
                out.append(Finding("history", f"line {i}: unexpected fields"))
                return
            if doc.get("n") != i:
                out.append(Finding("history", f"line {i}: sequence gap"))
                return
            if doc.get("prev") != prev:
                out.append(Finding("history", f"line {i}: chain broken (earlier line changed)"))
                return
            if any(isinstance(v, str) and len(v) > 256 for v in doc.values()):
                out.append(Finding("history", f"line {i}: oversized value"))
                return
            prev = hashlib.sha256(line).hexdigest()
