"""Backend transport modes and systemd socket activation (ADR-015).

Exactly one mode is active for the life of a process. There is no unauthenticated
mode and no fallback from one transport to the other:

- `development_tcp`: loopback TCP with a mandatory bearer token on every route.
- `system_unix` (production): a listening AF_UNIX socket inherited from systemd. Access
  is controlled by that socket's filesystem permissions, so no token is used.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import stat
from collections.abc import MutableMapping
from enum import StrEnum

SD_LISTEN_FDS_START = 3
MIN_API_TOKEN_LENGTH = 32
_PLACEHOLDER_TOKEN_PREFIX = "replace-with-"  # noqa: S105 - matches .env.example
_ACTIVATION_VARIABLES = ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "LISTEN_PIDFDID")
# Bumped when the desktop client and backend stop being compatible.
API_CONTRACT = 1


class TransportMode(StrEnum):
    DEVELOPMENT_TCP = "development_tcp"
    SYSTEM_UNIX = "system_unix"


class TransportConfigError(RuntimeError):
    """The selected transport cannot be established safely; the backend must not start."""


def is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_tcp_mode(
    *, api_token: str | None, backend_host: str, environ: MutableMapping[str, str]
) -> None:
    """Refuse TCP mode without a usable token, off loopback, or under socket activation."""
    # Messages must never include the token.
    if api_token is None:
        raise TransportConfigError(
            "development_tcp requires CYBERSENTINEL_API_TOKEN; there is no unauthenticated mode."
        )
    if (
        len(api_token) < MIN_API_TOKEN_LENGTH
        or not all("!" <= ch <= "~" for ch in api_token)
        or api_token.lower().startswith(_PLACEHOLDER_TOKEN_PREFIX)
    ):
        raise TransportConfigError(
            f"CYBERSENTINEL_API_TOKEN is invalid: use at least {MIN_API_TOKEN_LENGTH} printable "
            "ASCII characters without spaces, generated randomly (not the example placeholder)."
        )
    if not is_loopback_host(backend_host):
        raise TransportConfigError("TCP transport may only be configured for a loopback host.")
    if environ.get("LISTEN_PID") == str(os.getpid()):
        raise TransportConfigError(
            "A systemd socket was passed to this process but the transport is 'tcp'. "
            "Set CYBERSENTINEL_TRANSPORT=system_unix."
        )


def bind_loopback(host: str, port: int) -> socket.socket:
    """Create the development listener; the address is verified, not trusted."""
    if not is_loopback_host(host):
        raise TransportConfigError("development_tcp may only bind a loopback address.")
    family, kind, proto, _name, address = socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE
    )[0]
    if not ipaddress.ip_address(address[0]).is_loopback:
        raise TransportConfigError("The development host did not resolve to a loopback address.")
    sock = socket.socket(family, kind, proto)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(address)
        sock.listen(128)
    except OSError as exc:
        sock.close()
        raise TransportConfigError(f"Cannot listen on {host}:{port}: {exc}") from exc
    return sock


def take_activation_socket(
    environ: MutableMapping[str, str], *, fd: int = SD_LISTEN_FDS_START
) -> socket.socket:
    """Validate systemd socket activation and return the single inherited listener.

    On success the activation variables are removed and the descriptor is made
    non-inheritable, so child processes (Docker CLI, git) never receive it.
    `fd` differs from 3 only in tests.
    """
    if environ.get("LISTEN_PID") != str(os.getpid()):
        raise TransportConfigError("LISTEN_PID is missing or does not name this process.")
    if environ.get("LISTEN_FDS") != "1":
        raise TransportConfigError("Exactly one activation descriptor is required (LISTEN_FDS=1).")
    try:
        if not stat.S_ISSOCK(os.fstat(fd).st_mode):
            raise TransportConfigError("The activation descriptor is not a socket.")
        sock = socket.socket(fileno=fd)
    except OSError as exc:
        raise TransportConfigError("The activation descriptor is not usable.") from exc
    try:
        _validate_listener(sock)
    except (TransportConfigError, OSError) as exc:
        sock.detach()  # leave a rejected descriptor as it was found
        if isinstance(exc, OSError):
            raise TransportConfigError("The activation socket could not be inspected.") from exc
        raise
    for name in _ACTIVATION_VARIABLES:
        environ.pop(name, None)
    sock.set_inheritable(False)
    return sock


def _validate_listener(sock: socket.socket) -> None:
    if sock.family != socket.AF_UNIX:
        raise TransportConfigError("The activation socket is not AF_UNIX.")
    if sock.type != socket.SOCK_STREAM:
        raise TransportConfigError("The activation socket is not a stream socket.")
    if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1:
        raise TransportConfigError("The activation socket is not listening.")
    path = sock.getsockname()
    # Abstract sockets (bytes) have no file permissions, so anyone could connect.
    if not isinstance(path, str) or not path.startswith("/"):
        raise TransportConfigError("The activation socket must be bound to an absolute path.")
    info = os.lstat(path)
    if not stat.S_ISSOCK(info.st_mode):
        raise TransportConfigError("The activation socket path is not a socket.")
    if stat.S_IMODE(info.st_mode) & (stat.S_IRWXG | stat.S_IRWXO):
        raise TransportConfigError(
            "The activation socket must be accessible to its owner only (mode 0600)."
        )
