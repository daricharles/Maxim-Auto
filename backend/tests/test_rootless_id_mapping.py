"""Rootless user-namespace ID mapping with host-allocated subordinate ranges (ADR-014).

No daemon needed: maps are supplied as text.
"""

from __future__ import annotations

import asyncio
import os
import socket
import tempfile
from pathlib import Path

import pytest

from app.core.exceptions import ValidationAppError
from app.services import rootless_docker
from app.services.rootless_docker import (
    RootlessDaemonInfo,
    RootlessDaemonUnavailableError,
    RootlessUdsChowner,
    container_gid_to_host_gid,
    container_uid_to_host_uid,
    parse_id_map,
    verify_rootless_id_map,
)


def _map(*lines: tuple[int, int, int]) -> str:
    return "".join(f"{a:>10} {b:>10} {c:>10}\n" for a, b, c in lines)


def _verified(text: str, own_id: int) -> rootless_docker.IdMap:
    id_map = parse_id_map(text, label="uid_map")
    verify_rootless_id_map(id_map, own_id=own_id, container_id=65532, label="uid_map")
    return id_map


def _daemon(uid_map: str, gid_map: str, *, uid: int, gid: int) -> RootlessDaemonInfo:
    return RootlessDaemonInfo(
        uid=uid,
        socket_path=Path("/nonexistent"),
        child_pid=1,
        child_userns_path=Path("/proc/1/ns/user"),
        uid_map=_verified(uid_map, uid),
        gid_map=_verified(gid_map, gid),
    )


@pytest.mark.parametrize(
    ("own_id", "lines", "expected"),
    [
        (1000, [(0, 1000, 1), (1, 100000, 65536)], 165531),  # this workstation
        (1001, [(0, 1001, 1), (1, 165536, 65536)], 231067),  # proposed service account
        (985, [(0, 985, 1), (1, 524288, 65536)], 589819),
        (1000, [(0, 1000, 1), (1, 100000, 1000), (1001, 300000, 70000)], 364531),
        (1000, [(1, 100000, 65532), (0, 1000, 1)], 165531),  # minimal coverage, any order
    ],
)
def test_container_ids_translate_through_the_actual_map(
    own_id: int, lines: list[tuple[int, int, int]], expected: int
) -> None:
    daemon = _daemon(_map(*lines), _map(*lines), uid=own_id, gid=own_id)
    assert container_uid_to_host_uid(0, daemon=daemon) == own_id
    assert container_uid_to_host_uid(65532, daemon=daemon) == expected
    assert container_gid_to_host_gid(65532, daemon=daemon) == expected


def test_uid_and_gid_ranges_are_independent() -> None:
    daemon = _daemon(
        _map((0, 1001, 1), (1, 165536, 65536)),
        _map((0, 1002, 1), (1, 231072, 65536)),
        uid=1001,
        gid=1002,
    )
    assert container_uid_to_host_uid(65532, daemon=daemon) == 231067
    assert container_gid_to_host_gid(65532, daemon=daemon) == 296603


def test_range_boundaries() -> None:
    daemon = _daemon(*[_map((0, 1000, 1), (1, 100000, 65536))] * 2, uid=1000, gid=1000)
    assert container_uid_to_host_uid(1, daemon=daemon) == 100000
    assert container_uid_to_host_uid(65536, daemon=daemon) == 165535
    for outside in (65537, -1, 2**32):
        with pytest.raises(ValidationAppError, match="not mapped"):
            container_uid_to_host_uid(outside, daemon=daemon)
    top = 2**32 - 1 - 65536
    assert _verified(_map((0, 1000, 1), (1, top, 65536)), 1000).to_host(65536) == 2**32 - 2


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n  \n",
        "garbage",
        "0 1000\n",
        "0 1000 1 7\n",
        "0 1000 -1\n",
        "-0 1000 1\n",
        "0x0 1000 1\n",
        "0 1000 \u0661\n",
        "0 1000 0\n",
        "0 1000 4294967296\n",
        "0 1000 99999999999999999999\n",
        _map((0, 1000, 1), (1, 4294967000, 65536)),
        _map((0, 1000, 1), (4294967000, 100000, 65536)),
        _map((0, 1000, 1), (1, 100000, 65536), (2, 300000, 1)),  # overlapping inside
        _map((0, 1000, 1), (1, 100000, 65536), (70000, 100005, 1)),  # overlapping outside
        "".join(f"{i} {i + 5000} 1\n" for i in range(341)),
    ],
)
def test_malformed_maps_are_rejected(text: str) -> None:
    with pytest.raises(RootlessDaemonUnavailableError):
        parse_id_map(text, label="uid_map")


@pytest.mark.parametrize(
    ("lines", "match"),
    [
        ([(1, 100000, 65536)], "namespace ID 0"),
        ([(0, 2000, 1), (1, 100000, 65536)], "namespace ID 0"),
        ([(0, 1000, 2), (2, 100000, 65536)], "namespace ID 0"),
        ([(0, 0, 4294967295)], "namespace ID 0"),  # not a user namespace at all
        ([(0, 1000, 1), (1, 0, 500)], "host ID 0"),
        ([(0, 1000, 1), (1, 900, 65536)], "overlapping outside"),
        ([(0, 1000, 1)], "does not cover"),
        ([(0, 1000, 1), (1, 100000, 65531)], "does not cover"),
        ([(0, 1000, 1), (70000, 100000, 65536)], "does not cover"),
    ],
)
def test_unexpected_or_insufficient_maps_fail_closed(
    lines: list[tuple[int, int, int]], match: str
) -> None:
    with pytest.raises(RootlessDaemonUnavailableError, match=match):
        _verified(_map(*lines), 1000)


@pytest.mark.parametrize("broken", ["uid_map", "gid_map"])
@pytest.mark.parametrize("failure", ["missing", "insufficient"])
def test_probe_requires_both_maps(
    broken: str, failure: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with tempfile.TemporaryDirectory(prefix="cs-m-") as directory:
        sock_path = Path(directory) / "docker.sock"
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(sock_path))
            pid_file = tmp_path / "child_pid"
            pid_file.write_text(str(os.getpid()))
            monkeypatch.setattr(rootless_docker, "_rootless_socket_path", lambda _: sock_path)
            monkeypatch.setattr(rootless_docker, "_rootless_child_pid_path", lambda _: pid_file)

            def read(_pid: int, label: str) -> rootless_docker.IdMap:
                count = 65536
                if label == broken:
                    if failure == "missing":
                        raise RootlessDaemonUnavailableError(f"Cannot read {label}")
                    count = 10
                return parse_id_map(_map((0, 1001, 1), (1, 165536, count)), label=label)

            monkeypatch.setattr(rootless_docker, "_read_id_map", read)
            with pytest.raises(RootlessDaemonUnavailableError, match=broken):
                rootless_docker.probe_rootless_daemon(uid=1001, gid=1001)


@pytest.mark.parametrize("wrong", ["uid", "gid"])
async def test_chown_verifies_the_mapped_owner_and_group(
    wrong: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A chown that "succeeds" without producing the mapped IDs is rejected."""

    class _Process:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", b""

    async def fake_exec(*_: object, **__: object) -> _Process:
        return _Process()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    uid, gid = os.getuid(), os.getgid()
    # A map that sends container 65532 to our own IDs for the side meant to match.
    target_uid = uid if wrong == "gid" else uid + 500000
    target_gid = gid if wrong == "uid" else gid + 500000

    def fixed(target: int) -> rootless_docker.IdMap:
        return rootless_docker.IdMap((rootless_docker.IdExtent(65532, target, 1),))

    daemon = RootlessDaemonInfo(
        uid=uid,
        socket_path=Path("/nonexistent"),
        child_pid=1,
        child_userns_path=Path("/proc/1/ns/user"),
        uid_map=fixed(target_uid),
        gid_map=fixed(target_gid),
    )
    with tempfile.TemporaryDirectory(prefix="cs-m-") as directory:
        path = Path(directory) / "s.sock"
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(path))
            os.chmod(path, 0o660)
            expected = "owner mismatch" if wrong == "uid" else "group mismatch"
            with pytest.raises(ValidationAppError, match=expected):
                await RootlessUdsChowner(daemon=daemon).chown_for_container(path)
