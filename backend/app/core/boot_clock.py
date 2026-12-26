"""The host's boot identity and ``CLOCK_BOOTTIME`` (the clock every signed message is bound to).

Both root-owned services (forwarder, phase switch) use this. ``/proc/sys/kernel/random/boot_id`` is
read once; a service restart on the same boot keeps the id, a reboot changes it.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_BOOT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class BootClock:
    """``boot_id`` plus a monotonic boot-time counter that keeps counting across suspend."""

    def __init__(self, boot_id_path: Path = BOOT_ID_PATH) -> None:
        text = boot_id_path.read_text(encoding="ascii").strip().lower()
        if not _BOOT_ID.match(text):
            raise ValueError("the kernel boot id is not a UUID")
        self.boot_id = text

    def boot_ns(self) -> int:
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
