"""systemd socket activation (``sd_listen_fds(3)``) without libsystemd.

The service accepts exactly one inherited listening ``AF_UNIX`` stream socket on fd 3 and refuses
anything else, so a mis-set unit cannot make it listen somewhere unintended. The socket's owner and
mode come from the ``.socket`` unit, which means the peer ACL is the unit's, not ours.
"""

from __future__ import annotations

import os
import socket
import stat
from collections.abc import MutableMapping

SD_LISTEN_FDS_START = 3


class ActivationError(Exception):
    pass


def inherited_listener(
    env: MutableMapping[str, str] | None = None,
    pid: int | None = None,
    fd: int = SD_LISTEN_FDS_START,
) -> socket.socket:
    env = os.environ if env is None else env
    pid = os.getpid() if pid is None else pid
    try:
        if int(env.get("LISTEN_PID", "")) != pid:
            raise ActivationError("the sockets were not passed to this process")
        count = int(env.get("LISTEN_FDS", ""))
    except ValueError as exc:
        raise ActivationError("no socket activation environment") from exc
    if count != 1:
        raise ActivationError("exactly one inherited socket is expected")
    try:
        if not stat.S_ISSOCK(os.fstat(fd).st_mode):
            raise ActivationError("fd 3 is not a socket")
        os.set_inheritable(fd, False)
        sock = socket.socket(fileno=fd)
    except OSError as exc:
        raise ActivationError("fd 3 cannot be used") from exc
    if (
        sock.family != socket.AF_UNIX
        or sock.type != socket.SOCK_STREAM
        or not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
    ):
        sock.detach()
        raise ActivationError("fd 3 is not a listening AF_UNIX stream socket")
    for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        env.pop(key, None)
    return sock
