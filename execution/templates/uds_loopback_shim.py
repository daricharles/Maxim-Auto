#!/usr/bin/env python3
"""Minimal, zero-dependency in-container loopback-to-UDS forwarder (Milestone 3).

Security invariants:
- Binds strictly to `127.0.0.1` inside the tool container's isolated network namespace.
- Refuses any non-loopback bind address.
- Verifies every target path is a real Unix domain socket (never a symlink or regular file)
  and fails closed if unavailable.
- Never performs DNS resolution, never dials external hosts directly, and never falls back
  to direct networking.
- Forwards ONLY to the execution-specific mounted broker and egress Unix domain sockets.
"""

from __future__ import annotations

import asyncio
import os
import signal
import stat
import sys
from pathlib import Path


def validate_uds_socket(socket_path: Path) -> Path:
    """Fail closed unless `socket_path` exists, is not a symlink, and is a Unix socket."""
    if socket_path.is_symlink():
        raise PermissionError(f"Refusing symlinked UDS socket path: {socket_path}")
    st = os.lstat(socket_path)
    if not stat.S_ISSOCK(st.st_mode):
        raise PermissionError(f"Target path is not a Unix domain socket: {socket_path}")
    if not os.access(socket_path, os.R_OK | os.W_OK):
        raise PermissionError(f"Insufficient permissions for UDS socket: {socket_path}")
    return socket_path


class LoopbackToUdsForwarder:
    """Forwards strictly from `127.0.0.1:<port>` to a single validated Unix domain socket."""

    def __init__(self, *, bind_host: str, bind_port: int, uds_path: Path) -> None:
        if bind_host != "127.0.0.1":
            raise ValueError(
                f"LoopbackToUdsForwarder refuses non-loopback bind host: {bind_host!r}."
            )
        self._bind_host = bind_host
        self._bind_port = bind_port
        self._uds_path = validate_uds_socket(uds_path)
        self._server: asyncio.Server | None = None
        self._bound_port: int | None = None
        self._connections: set[asyncio.Task[object]] = set()

    @property
    def bound_port(self) -> int:
        if self._bound_port is None:
            raise RuntimeError("LoopbackToUdsForwarder is not running.")
        return self._bound_port

    async def start(self) -> int:
        validate_uds_socket(self._uds_path)
        self._server = await asyncio.start_server(
            self._handle_connection,
            host=self._bind_host,
            port=self._bind_port,
        )
        sockets = self._server.sockets
        if not sockets:
            raise RuntimeError("Failed to bind loopback forwarder socket.")
        self._bound_port = int(sockets[0].getsockname()[1])
        return self._bound_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            # wait_closed() blocks on open connections, so cancel their handlers first.
            for task in tuple(self._connections):
                task.cancel()
            await self._server.wait_closed()
            self._server = None
            self._bound_port = None

    async def _handle_connection(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        uds_writer: asyncio.StreamWriter | None = None
        task = asyncio.current_task()
        if task is not None:
            self._connections.add(task)
            task.add_done_callback(self._connections.discard)
        try:
            validate_uds_socket(self._uds_path)
            uds_reader, uds_writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self._uds_path)),
                timeout=5.0,
            )

            async def _pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                while True:
                    data = await src.read(16384)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
                if dst.can_write_eof():
                    dst.write_eof()

            await asyncio.gather(
                _pump(client_reader, uds_writer),
                _pump(uds_reader, client_writer),
                return_exceptions=True,
            )
        except Exception:
            pass
        except asyncio.CancelledError:
            # Drop unflushed data so a peer that stopped reading cannot stall shutdown.
            client_writer.transport.abort()
            if uds_writer is not None:
                uds_writer.transport.abort()
            raise
        finally:
            if uds_writer is not None:
                uds_writer.close()
                await uds_writer.wait_closed()
            client_writer.close()
            await client_writer.wait_closed()


async def _run_cli(args: list[str]) -> int:
    """CLI entrypoint: `uds_loopback_shim.py <port:uds_path> [<port:uds_path> ...]`."""
    if not args:
        sys.stderr.write("Usage: uds_loopback_shim.py <port:uds_path> [...]\n")
        return 2

    forwarders: list[LoopbackToUdsForwarder] = []
    for spec in args:
        if ":" not in spec:
            sys.stderr.write(f"Invalid mapping spec (expected port:uds_path): {spec!r}\n")
            return 2
        port_str, raw_path = spec.split(":", 1)
        fwd = LoopbackToUdsForwarder(
            bind_host="127.0.0.1",
            bind_port=int(port_str),
            uds_path=Path(raw_path),
        )
        await fwd.start()
        forwarders.append(fwd)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)
    await stop_event.wait()

    for fwd in forwarders:
        await fwd.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_run_cli(sys.argv[1:])))
