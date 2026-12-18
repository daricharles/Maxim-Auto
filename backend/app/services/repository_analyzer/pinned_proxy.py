"""Ephemeral, loopback-only, IP-pinned HTTP CONNECT proxy for Git clones (Milestone 1).

Security invariants:
- Eliminates DNS rebinding / TOCTOU between URL validation and `git clone` by
  forcing libcurl/Git to tunnel through a single-operation loopback proxy that
  connects strictly to pre-validated, Tier 3 public IP addresses by IP literal
  (never performing a second DNS lookup on the hostname).
- Preserves original hostname for end-to-end TLS SNI, full certificate verification,
  and HTTP `Host` handling (`http.sslVerify=true` remains enforced by Git).
- Requires a per-clone 256-bit random `Proxy-Authorization` credential passed only
  via the sanitized child process environment (never CLI args, never logged).
- Accepts ONLY `CONNECT <allowed_host>:443 HTTP/1.1`; rejects all other HTTP
  methods, ports, hostnames, and IP literals with `403 Forbidden`.
- Re-validates every pinned IP via `classify_ip_address()` immediately before
  opening the TCP socket, failing closed if any address is non-public.
- Shuts down and closes all active tunnels immediately on exit or cancellation.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import secrets
from collections.abc import Awaitable, Callable

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import AddressPolicyTier, classify_ip_address

_MAX_REQUEST_LINE_BYTES = 4096
_MAX_HEADER_LINES = 32
_TUNNEL_BUFFER_BYTES = 65536
_CONNECT_TIMEOUT_SECONDS = 15.0

SocketOpener = Callable[
    [str, int],
    Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]],
]


class PinnedGitConnectProxy:
    """Single-clone loopback CONNECT proxy pinned to one validated host and its public IPs."""

    def __init__(
        self,
        *,
        allowed_host: str,
        pinned_ips: tuple[str, ...],
        allowed_port: int = 443,
        socket_opener: SocketOpener | None = None,
    ) -> None:
        cleaned_host = allowed_host.strip().lower().rstrip(".")
        if not cleaned_host:
            raise ValidationAppError("PinnedGitConnectProxy requires a non-empty allowed_host.")
        if allowed_port != 443:
            raise ValidationAppError("PinnedGitConnectProxy permits HTTPS port 443 only.")
        if not pinned_ips:
            raise ValidationAppError("PinnedGitConnectProxy requires at least one pinned IP.")

        validated_ips: list[str] = []
        for raw_ip in pinned_ips:
            classification = classify_ip_address(raw_ip)
            if classification.tier is not AddressPolicyTier.TIER_3_PUBLIC_GLOBAL:
                raise ValidationAppError(
                    f"Refusing to pin non-public IP address ({classification.category.value})."
                )
            if classification.normalized_address not in validated_ips:
                validated_ips.append(classification.normalized_address)

        self._allowed_host = cleaned_host
        self._allowed_port = allowed_port
        self._pinned_ips = tuple(validated_ips)
        self._socket_opener: SocketOpener = socket_opener or asyncio.open_connection
        self._auth_user = "cs"
        self._auth_secret = secrets.token_hex(32)
        expected_raw = f"{self._auth_user}:{self._auth_secret}".encode("ascii")
        self._expected_proxy_auth = f"Basic {base64.b64encode(expected_raw).decode('ascii')}"

        self._server: asyncio.Server | None = None
        self._port: int | None = None
        self._active_writers: set[asyncio.StreamWriter] = set()
        self.connected_endpoints: list[tuple[str, int]] = []
        self.rejected_targets: list[str] = []

    @property
    def proxy_url(self) -> str:
        """Return the authenticated loopback proxy URL for the child process environment."""
        if self._port is None:
            raise RuntimeError("PinnedGitConnectProxy has not been started.")
        return f"http://{self._auth_user}:{self._auth_secret}@127.0.0.1:{self._port}"

    @property
    def port(self) -> int:
        if self._port is None:
            raise RuntimeError("PinnedGitConnectProxy has not been started.")
        return self._port

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await asyncio.start_server(
            self._handle_client,
            host="127.0.0.1",
            port=0,
        )
        sockets = self._server.sockets
        if not sockets:
            await self.close()
            raise RuntimeError("PinnedGitConnectProxy failed to bind loopback socket.")
        self._port = int(sockets[0].getsockname()[1])

    async def close(self) -> None:
        for writer in list(self._active_writers):
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        self._active_writers.clear()
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None
        self._port = None

    async def __aenter__(self) -> PinnedGitConnectProxy:
        await self.start()
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.close()

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        self._active_writers.add(client_writer)
        remote_writer: asyncio.StreamWriter | None = None
        try:
            raw_line = await asyncio.wait_for(
                client_reader.readline(),
                timeout=5.0,
            )
            if not raw_line or len(raw_line) > _MAX_REQUEST_LINE_BYTES:
                await self._send_error(client_writer, 400, "Bad Request")
                return

            request_line = raw_line.decode("latin-1").strip()
            parts = request_line.split(" ")
            if len(parts) != 3:
                await self._send_error(client_writer, 400, "Bad Request")
                return

            method, authority, version = parts
            if method != "CONNECT" or not version.startswith("HTTP/1."):
                self.rejected_targets.append(f"{method} {authority}")
                await self._send_error(client_writer, 403, "Forbidden")
                return

            proxy_auth: str | None = None
            for _ in range(_MAX_HEADER_LINES):
                hline = await asyncio.wait_for(client_reader.readline(), timeout=5.0)
                if not hline or hline in {b"\r\n", b"\n"}:
                    break
                decoded = hline.decode("latin-1").strip()
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    if k.strip().lower() == "proxy-authorization":
                        proxy_auth = v.strip()

            if proxy_auth is None or not hmac.compare_digest(proxy_auth, self._expected_proxy_auth):
                await self._send_error(
                    client_writer,
                    407,
                    "Proxy Authentication Required",
                    extra_headers='Proxy-Authenticate: Basic realm="cybersentinel"\r\n',
                )
                return

            host, port = self._parse_authority(authority)
            if host != self._allowed_host or port != self._allowed_port:
                self.rejected_targets.append(authority)
                await self._send_error(client_writer, 403, "Forbidden")
                return

            remote_reader, remote_writer = await self._open_pinned_connection()
            self._active_writers.add(remote_writer)

            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()

            t1 = asyncio.create_task(self._pipe(client_reader, remote_writer))
            t2 = asyncio.create_task(self._pipe(remote_reader, client_writer))
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            for task in done:
                with contextlib.suppress(Exception):
                    await task
        except Exception:
            with contextlib.suppress(Exception):
                await self._send_error(client_writer, 502, "Bad Gateway")
        finally:
            self._active_writers.discard(client_writer)
            client_writer.close()
            with contextlib.suppress(Exception):
                await client_writer.wait_closed()
            if remote_writer is not None:
                self._active_writers.discard(remote_writer)
                remote_writer.close()
                with contextlib.suppress(Exception):
                    await remote_writer.wait_closed()

    async def _open_pinned_connection(
        self,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        last_err: Exception | None = None
        for pinned_ip in self._pinned_ips:
            # Defense-in-depth re-check right before socket creation
            classification = classify_ip_address(pinned_ip)
            if classification.tier is not AddressPolicyTier.TIER_3_PUBLIC_GLOBAL:
                raise ValidationAppError("Blocked non-public pinned destination at connect time.")
            try:
                reader, writer = await asyncio.wait_for(
                    self._socket_opener(pinned_ip, self._allowed_port),
                    timeout=_CONNECT_TIMEOUT_SECONDS,
                )
                self.connected_endpoints.append((pinned_ip, self._allowed_port))
                return reader, writer
            except Exception as exc:
                last_err = exc
                continue
        raise OSError(f"Failed to connect to any pinned public IP: {last_err}")

    @staticmethod
    def _parse_authority(authority: str) -> tuple[str | None, int | None]:
        if ":" not in authority:
            return None, None
        host_part, port_part = authority.rsplit(":", 1)
        cleaned_host = host_part.strip().lower().rstrip(".")
        if not cleaned_host or cleaned_host.startswith("["):
            return None, None
        try:
            port = int(port_part)
        except ValueError:
            return None, None
        return cleaned_host, port

    @staticmethod
    async def _send_error(
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        *,
        extra_headers: str = "",
    ) -> None:
        payload = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"{extra_headers}"
            "Connection: close\r\n"
            "Content-Length: 0\r\n\r\n"
        )
        writer.write(payload.encode("ascii"))
        await writer.drain()

    @staticmethod
    async def _pipe(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        while True:
            chunk = await reader.read(_TUNNEL_BUFFER_BYTES)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
