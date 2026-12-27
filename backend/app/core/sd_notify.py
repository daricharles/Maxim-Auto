"""``READY=1`` to systemd, for ``Type=notify`` units. Standard library only; best effort.

The phase switch sends it only after deny-all is applied and read back, so units ordered
``After=`` it (``user@999.service``) cannot start before the network gate is closed.
"""

from __future__ import annotations

import os
import socket
from collections.abc import Mapping


def notify_ready(env: Mapping[str, str] | None = None) -> bool:
    """Send ``READY=1`` to ``$NOTIFY_SOCKET``. False when there is none or it cannot be used."""
    path = (os.environ if env is None else env).get("NOTIFY_SOCKET", "")
    if not path or not (path.startswith("/") or path.startswith("@")) or "\x00" in path:
        return False
    addr = "\0" + path[1:] if path.startswith("@") else path
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as s:
            s.settimeout(2.0)
            s.connect(addr)
            s.sendall(b"READY=1")
    except OSError:
        return False
    return True
