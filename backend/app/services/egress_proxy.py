"""Per-execution target-scoped egress proxy over Unix domain socket (Milestone 3 Remediation).

Network-layer enforcement architecture:
- Real tool containers attach strictly to a Docker `--internal` network (zero default
  gateway, zero direct NAT, zero direct TCP/UDP/raw-socket/DNS bypass).
- Supported target protocols: HTTP/1.1 forward requests and HTTPS `CONNECT <host>:<port>`
  tunnels mediated exclusively through this backend-owned proxy mounted at an
  execution-scoped Unix domain socket (`<work_dir>/egress_sockets/<execution_id>/egress.sock`).
- Unsupported protocols (arbitrary raw TCP/UDP/ICMP, non-allowlisted ports, non-HTTP
  protocols) fail closed.
- Connection-time enforcement:
  1. Requires execution-scoped `Proxy-Authorization: Basic` credential unique to this execution.
  2. Validates requested host against the execution's immutable authorized hostname allowlist.
  3. Validates port against the execution's explicit allowed port set.
  4. Dials ONLY the freshly validated, pinned target IP address (zero connect-time DNS
     resolution -> immune to DNS rebinding; blocks cloud metadata `169.254.169.254`,
     `fd00:ec2::254`, loopback `127.0.0.1`/`::1`, link-local, and unauthorized RFC1918).
  5. For HTTP forward requests, inspects upstream 3xx `Location` redirects and blocks any
     redirect whose target host/scheme/port violates engagement policy (`redirect_policy`).
  6. Never acts as an unrestricted forward proxy; cannot be reached by sibling executions.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import logging
import os
import secrets
import socket
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from app.core.exceptions import ValidationAppError
from app.domain.target_canonicalizer import canonicalize_hostname
from app.services.network_policy import validate_egress_destination_ip
from app.services.uds_common import ConnectionTracker, ensure_private_dir

logger = logging.getLogger(__name__)

MAX_EGRESS_HTTP_BODY_BYTES = 1024 * 1024  # 1 MiB per proxied HTTP request
DEFAULT_ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})
PROXY_ERROR_HEADER = "X-CS-Egress-Error"


@dataclass(frozen=True, slots=True)
class TargetEgressScope:
    """Immutable, execution-bound target allowlist enforced at connection time."""

    execution_id: str
    allowed_hostnames: tuple[str, ...]
    pinned_ips: tuple[str, ...]
    allowed_ports: tuple[int, ...] = (80, 443)
    allow_private_targets: bool = False
    allow_same_origin_redirects: bool = False

    def __post_init__(self) -> None:
        try:
            parsed = UUID(self.execution_id)
        except ValueError as exc:
            raise ValidationAppError(
                "TargetEgressScope execution_id must be canonical UUID."
            ) from exc
        if str(parsed) != self.execution_id:
            raise ValidationAppError("TargetEgressScope execution_id must be lowercase UUID.")
        # A scope may name no hostname at all (an IP-literal target): then only the pinned IPs
        # themselves are reachable and every hostname is outside the scope.
        if not self.pinned_ips:
            raise ValidationAppError("TargetEgressScope requires at least one pinned target IP.")

        canon_hosts = tuple(sorted({canonicalize_hostname(h) for h in self.allowed_hostnames}))
        validated_ips = tuple(
            sorted(
                {
                    validate_egress_destination_ip(
                        ip, allow_private_targets=self.allow_private_targets
                    )
                    for ip in self.pinned_ips
                }
            )
        )
        for port in self.allowed_ports:
            if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
                raise ValidationAppError(f"Invalid allowed target port: {port!r}.")
        object.__setattr__(self, "allowed_hostnames", canon_hosts)
        object.__setattr__(self, "pinned_ips", validated_ips)
        object.__setattr__(self, "allowed_ports", tuple(sorted(set(self.allowed_ports))))

    def authorize_destination(self, host: str, port: int) -> str:
        """Validate `(host, port)` against immutable scope and return a pinned IP to dial."""
        if not host or not host.strip():
            raise ValidationAppError("Target destination host is empty.")
        if port not in self.allowed_ports:
            raise ValidationAppError(f"Destination port {port} is outside authorized target ports.")
        try:
            canon = canonicalize_hostname(host)
        except ValidationAppError:
            # Check if caller supplied an IP literal explicitly present in pinned_ips.
            norm_ip = validate_egress_destination_ip(
                host, allow_private_targets=self.allow_private_targets
            )
            if norm_ip not in self.pinned_ips:
                raise ValidationAppError(
                    f"Destination IP '{norm_ip}' is outside authorized pinned target IPs."
                ) from None
            return norm_ip

        if canon not in self.allowed_hostnames:
            raise ValidationAppError(
                f"Destination host '{canon}' is outside authorized target scope."
            )
        return self.pinned_ips[0]

    def validate_redirect_location(
        self, location: str, *, origin_host: str, origin_port: int
    ) -> None:
        """Validate an upstream HTTP 3xx `Location` header against scope and redirect policy."""
        if not self.allow_same_origin_redirects:
            raise ValidationAppError("HTTP redirect blocked by engagement redirect_policy (deny).")
        parsed = urlsplit(location.strip())
        if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
            raise ValidationAppError(f"Redirect scheme '{parsed.scheme}' is prohibited.")
        if parsed.hostname:
            dest_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            dest_host = canonicalize_hostname(parsed.hostname)
            if dest_host != canonicalize_hostname(origin_host) or dest_port != origin_port:
                raise ValidationAppError(
                    f"Cross-origin redirect to '{dest_host}:{dest_port}' is prohibited."
                )
            self.authorize_destination(dest_host, dest_port)


UpstreamDialer = Callable[
    [str, int],
    Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]],
]


async def _default_pinned_dialer(
    pinned_ip: str,
    port: int,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Dial a validated IP literal directly (zero connect-time DNS resolution)."""
    return await asyncio.open_connection(pinned_ip, port)


class ExecutionEgressProxy:
    """Per-execution Unix-domain-socket HTTP/CONNECT proxy enforcing pinned target egress."""

    def __init__(
        self,
        *,
        scope: TargetEgressScope,
        socket_dir: Path | None,
        dialer: UpstreamDialer | None = None,
        connect_timeout: float = 10.0,
    ) -> None:
        """``socket_dir=None`` is the ``real`` mode: the socket is a runtime-directory entry that
        the backend already created and the reaper owns (``serve_on``); this class then creates,
        unlinks and removes no path of its own."""
        self._scope = scope
        self._external = socket_dir is None
        self._socket_path: Path | None = None
        if socket_dir is not None:
            self._socket_dir = socket_dir.resolve()
            candidate = self._socket_dir / scope.execution_id / "egress.sock"
            if len(str(candidate).encode("utf-8")) > 96:
                runtime_root = Path(tempfile.gettempdir()) / f"cs-{os.getuid()}" / "eg"
                ensure_private_dir(runtime_root.parent)
                ensure_private_dir(runtime_root)
                candidate = runtime_root / scope.execution_id[:16] / "e.sock"
            self._socket_path = candidate
        self._dialer = dialer or _default_pinned_dialer
        self._connect_timeout = connect_timeout
        self._username = f"cs-egress-{scope.execution_id[:8]}"
        self._password = secrets.token_urlsafe(32)
        self._expected_auth = base64.b64encode(
            f"{self._username}:{self._password}".encode("ascii")
        ).decode("ascii")
        self._server: asyncio.Server | None = None
        self._revoked = False
        self._connections = ConnectionTracker()

    @property
    def socket_path(self) -> Path:
        if self._socket_path is None:
            raise RuntimeError("this proxy serves a pre-bound socket and owns no path")
        return self._socket_path

    @property
    def proxy_auth_header_value(self) -> str:
        return f"Basic {self._expected_auth}"

    @property
    def proxy_auth_token(self) -> str:
        """The base64 credential alone (what follows ``Basic ``)."""
        return self._expected_auth

    def revoke(self) -> None:
        """Reject new proxy requests and sever established connections and tunnels."""
        self._revoked = True
        self._connections.abort_all()

    async def start(self) -> Path:
        path = self.socket_path
        ensure_private_dir(path.parent)
        if path.exists():
            path.unlink()
        self._server = await asyncio.start_unix_server(
            self._handle_client,
            path=str(path),
        )
        os.chmod(path, 0o660)
        return path

    async def serve_on(self, sock: socket.socket) -> None:
        """Listen on a socket the caller already bound (and secured); ``real`` mode only."""
        if not self._external or self._server is not None or self._revoked:
            raise RuntimeError("serve_on is for a fresh pre-bound proxy")
        self._server = await asyncio.start_unix_server(self._handle_client, sock=sock)

    async def stop(self) -> None:
        self.revoke()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._socket_path is None:
            return  # a pre-bound entry belongs to the reaper's directory, which it removes
        if self._socket_path.exists():
            self._socket_path.unlink(missing_ok=True)
        parent = self._socket_path.parent
        if parent.exists() and not any(parent.iterdir()):
            parent.rmdir()

    def _is_authorized_header(self, headers: dict[str, str]) -> bool:
        raw = headers.get("proxy-authorization", "").strip()
        if not raw.lower().startswith("basic "):
            return False
        provided = raw[6:].strip()
        return hmac.compare_digest(provided, self._expected_auth)

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._connections.register(writer)
        try:
            req_line_b = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not req_line_b:
                return
            req_line = req_line_b.decode("latin-1").strip()
            parts = req_line.split(" ", 2)
            if len(parts) != 3:
                await self._send_error(writer, 400, "Bad Request", "Malformed proxy request.")
                return
            method, target, version = parts

            raw_headers: list[tuple[str, str]] = []
            headers_lower: dict[str, str] = {}
            for _ in range(64):
                line_b = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not line_b or line_b in (b"\r\n", b"\n"):
                    break
                line = line_b.decode("latin-1").strip()
                if ":" in line:
                    k, v = line.split(":", 1)
                    raw_headers.append((k.strip(), v.strip()))
                    headers_lower[k.strip().lower()] = v.strip()

            if self._revoked:
                await self._send_error(writer, 403, "Forbidden", "Execution egress revoked.")
                return
            if not self._is_authorized_header(headers_lower):
                writer.write(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b'Proxy-Authenticate: Basic realm="cybersentinel-egress"\r\n'
                    b"X-CS-Egress-Error: 1\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
                await writer.drain()
                return

            if method.upper() == "CONNECT":
                await self._handle_connect(target, reader, writer)
                return

            await self._handle_http_forward(
                method.upper(), target, version, raw_headers, headers_lower, reader, writer
            )
        except Exception:
            logger.debug("Execution egress proxy connection terminated", exc_info=True)
        finally:
            writer.close()
            await writer.wait_closed()

    async def _handle_connect(
        self,
        authority: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if ":" not in authority:
            await self._send_error(client_writer, 400, "Bad Request", "CONNECT requires host:port.")
            return
        host, port_str = authority.rsplit(":", 1)
        host = host.strip("[]")
        try:
            port = int(port_str)
        except ValueError:
            await self._send_error(client_writer, 400, "Bad Request", "Invalid CONNECT port.")
            return

        try:
            pinned_ip = self._scope.authorize_destination(host, port)
        except ValidationAppError as exc:
            await self._send_error(client_writer, 403, "Forbidden", str(exc))
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(
                self._dialer(pinned_ip, port),
                timeout=self._connect_timeout,
            )
        except Exception:
            await self._send_error(client_writer, 502, "Bad Gateway", "Target dial failed.")
            return

        self._connections.register(up_writer)
        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()

            async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                while not self._revoked:
                    chunk = await src.read(16384)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()

            await asyncio.gather(
                _pipe(client_reader, up_writer),
                _pipe(up_reader, client_writer),
                return_exceptions=True,
            )
        finally:
            up_writer.close()
            await up_writer.wait_closed()

    async def _handle_http_forward(
        self,
        method: str,
        target_url: str,
        version: str,
        raw_headers: list[tuple[str, str]],
        headers_lower: dict[str, str],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            await self._send_error(
                client_writer, 405, "Method Not Allowed", "Unsupported HTTP method."
            )
            return

        parsed = urlsplit(target_url)
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            await self._send_error(
                client_writer, 400, "Bad Request", "Forward proxy supports http:// URLs only."
            )
            return
        port = parsed.port or 80
        try:
            pinned_ip = self._scope.authorize_destination(parsed.hostname, port)
        except ValidationAppError as exc:
            await self._send_error(client_writer, 403, "Forbidden", str(exc))
            return

        content_length = int(headers_lower.get("content-length", "0"))
        if content_length < 0 or content_length > MAX_EGRESS_HTTP_BODY_BYTES:
            await self._send_error(
                client_writer, 413, "Payload Too Large", "Request exceeds proxy body limit."
            )
            return
        body = (
            await asyncio.wait_for(client_reader.readexactly(content_length), timeout=10.0)
            if content_length > 0
            else b""
        )

        try:
            up_reader, up_writer = await asyncio.wait_for(
                self._dialer(pinned_ip, port),
                timeout=self._connect_timeout,
            )
        except Exception:
            await self._send_error(client_writer, 502, "Bad Gateway", "Target dial failed.")
            return

        self._connections.register(up_writer)
        try:
            path_q = parsed.path or "/"
            if parsed.query:
                path_q = f"{path_q}?{parsed.query}"
            fwd_lines = [f"{method} {path_q} {version}\r\n"]
            for k, v in raw_headers:
                if k.lower() in ("proxy-authorization", "proxy-connection", "connection"):
                    continue
                fwd_lines.append(f"{k}: {v}\r\n")
            fwd_lines.append("Connection: close\r\n\r\n")
            up_writer.write("".join(fwd_lines).encode("latin-1") + body)
            await up_writer.drain()

            status_line_b = await asyncio.wait_for(up_reader.readline(), timeout=15.0)
            if not status_line_b:
                await self._send_error(
                    client_writer, 502, "Bad Gateway", "Empty upstream response."
                )
                return
            resp_header_lines: list[bytes] = [status_line_b]
            location_val: str | None = None
            for _ in range(64):
                hline = await asyncio.wait_for(up_reader.readline(), timeout=15.0)
                resp_header_lines.append(hline)
                if hline in (b"\r\n", b"\n", b""):
                    break
                decoded = hline.decode("latin-1").strip()
                if decoded.lower().startswith("location:"):
                    location_val = decoded.split(":", 1)[1].strip()

            status_parts = status_line_b.decode("latin-1").split(" ", 2)
            status_code = (
                int(status_parts[1])
                if len(status_parts) >= 2 and status_parts[1].isdigit()
                else 502
            )
            if 300 <= status_code < 400 and location_val is not None:
                try:
                    self._scope.validate_redirect_location(
                        location_val, origin_host=parsed.hostname, origin_port=port
                    )
                except ValidationAppError as exc:
                    await self._send_error(client_writer, 403, "Forbidden", str(exc))
                    return

            client_writer.write(b"".join(resp_header_lines))
            await client_writer.drain()
            while True:
                chunk = await up_reader.read(16384)
                if not chunk:
                    break
                client_writer.write(chunk)
                await client_writer.drain()
        finally:
            up_writer.close()
            await up_writer.wait_closed()

    @staticmethod
    async def _send_error(
        writer: asyncio.StreamWriter,
        code: int,
        reason: str,
        detail: str,
    ) -> None:
        payload = detail.encode("utf-8")
        head = (
            f"HTTP/1.1 {code} {reason}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            # Lets a client tell the proxy's own refusal from the target's answer.
            f"{PROXY_ERROR_HEADER}: 1\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head + payload)
        await writer.drain()
