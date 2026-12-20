"""Docker-free regressions for UDS teardown, revocation and socket directory privacy."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import stat
from pathlib import Path
from uuid import uuid4

import pytest

from app.core.exceptions import ValidationAppError
from app.services.egress_proxy import ExecutionEgressProxy, TargetEgressScope
from app.services.uds_common import ensure_private_dir
from app.services.uds_transport import SHIM_TEMPLATE_PATH


async def test_shim_stop_returns_with_client_still_connected(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location("shim_under_test", SHIM_TEMPLATE_PATH)
    assert spec is not None and spec.loader is not None
    shim = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shim)

    held: list[asyncio.StreamWriter] = []
    connected = asyncio.Event()

    def _hold(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        held.append(w)
        connected.set()

    sock = tmp_path / "u.sock"
    upstream = await asyncio.start_unix_server(_hold, path=str(sock))
    forwarder = shim.LoopbackToUdsForwarder(bind_host="127.0.0.1", bind_port=0, uds_path=sock)
    port = await forwarder.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"x")
    await asyncio.wait_for(connected.wait(), timeout=3)

    await asyncio.wait_for(forwarder.stop(), timeout=3)

    assert await asyncio.wait_for(reader.read(), timeout=3) == b""
    writer.close()
    held[0].close()
    upstream.close()


@pytest.mark.parametrize("action", ["revoke", "stop"])
async def test_egress_severs_established_tunnel(tmp_path: Path, action: str) -> None:
    held: list[asyncio.StreamWriter] = []
    target = await asyncio.start_server(lambda r, w: held.append(w), "127.0.0.1", 0)
    target_port = target.sockets[0].getsockname()[1]

    async def dialer(ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.open_connection("127.0.0.1", target_port)

    proxy = ExecutionEgressProxy(
        scope=TargetEgressScope(
            execution_id=str(uuid4()),
            allowed_hostnames=("app.example.com",),
            pinned_ips=("93.184.216.34",),
        ),
        socket_dir=tmp_path,
        dialer=dialer,
    )
    reader, writer = await asyncio.open_unix_connection(str(await proxy.start()))
    writer.write(
        f"CONNECT app.example.com:443 HTTP/1.1\r\n"
        f"Proxy-Authorization: {proxy.proxy_auth_header_value}\r\n\r\n".encode()
    )
    assert b"200" in await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3)

    if action == "revoke":
        proxy.revoke()
    else:
        await asyncio.wait_for(proxy.stop(), timeout=3)

    assert await asyncio.wait_for(reader.read(), timeout=3) == b""
    writer.close()
    await asyncio.wait_for(proxy.stop(), timeout=3)
    for w in held:
        w.close()
    target.close()


def test_private_dir_is_tightened_and_symlinks_refused(tmp_path: Path) -> None:
    loose = tmp_path / "loose"
    loose.mkdir()
    os.chmod(loose, 0o777)  # noqa: S103 - the condition being repaired
    ensure_private_dir(loose)
    assert stat.S_IMODE(os.lstat(loose).st_mode) == 0o700

    link = tmp_path / "link"
    link.symlink_to(loose)
    with pytest.raises(ValidationAppError):
        ensure_private_dir(link)
