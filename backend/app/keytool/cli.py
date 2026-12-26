"""Command line for ``cybersentinel-keys``. ``RealHost`` is the only code that runs processes."""

from __future__ import annotations

import argparse
import datetime
import json
import logging
import os
import pwd
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from app.keytool.tool import EXIT_CODES, KEYS, Host, KeyTool, Layout, ToolError

DEFAULT_ETC = Path("/etc/cybersentinel")
_CREDS_TIMEOUT = 30
log = logging.getLogger("cybersentinel.keys")


class RealHost:
    """Binds the tool to the machine. ``systemd-creds`` behaviour is unverified (spec A.10)."""

    def geteuid(self) -> int:
        return os.geteuid()

    def lookup_user(self, name: str) -> tuple[int, int] | None:
        try:
            p = pwd.getpwnam(name)
        except KeyError:
            return None
        return p.pw_uid, p.pw_gid

    def fchown(self, fd: int, uid: int, gid: int) -> None:
        os.fchown(fd, uid, gid)

    def _creds(self) -> str | None:
        return shutil.which("systemd-creds")

    def creds_available(self) -> bool:
        exe = self._creds()
        if exe is None:
            return False
        try:
            r = subprocess.run(  # noqa: S603 - fixed argv, no shell
                [exe, "--version"], capture_output=True, timeout=_CREDS_TIMEOUT, check=False
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return r.returncode == 0

    def _run(self, verb: str, name: str, data: bytes) -> bytes:
        exe = self._creds()
        if exe is None:
            raise ToolError("mode_unavailable", "systemd-creds is not installed")
        try:
            r = subprocess.run(  # noqa: S603 - fixed argv, key bytes go via stdin only
                [exe, verb, f"--name={name}", "-", "-"],
                input=data,
                capture_output=True,
                timeout=_CREDS_TIMEOUT,
                check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ToolError("mode_unavailable", f"systemd-creds {verb} did not run") from exc
        if r.returncode != 0 or not r.stdout:
            raise ToolError("mode_unavailable", f"systemd-creds {verb} failed")
        return r.stdout

    def creds_encrypt(self, name: str, data: bytes) -> bytes:
        return self._run("encrypt", name, data)

    def creds_decrypt(self, name: str, data: bytes) -> bytes:
        return self._run("decrypt", name, data)

    def now(self) -> str:
        return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    def operator(self) -> str:
        return os.environ.get("SUDO_USER") or "root"

    def audit(self, event: str, fields: dict[str, str]) -> None:
        log.info(json.dumps({"event": event, **fields}, sort_keys=True))


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cybersentinel-keys", description="Root-only key tool")
    p.add_argument("--etc", type=Path, default=DEFAULT_ETC, help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="verb", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--key", required=True, choices=KEYS)
    g.add_argument("--mode", choices=("a1", "a2"), default="a2")
    s = sub.add_parser("show")
    s.add_argument("--key", required=True, choices=KEYS)
    s.add_argument("--pending", action="store_true")
    f = sub.add_parser("pin-file")
    f.add_argument("--key", required=True, choices=KEYS)
    f.add_argument("--verifier", required=True)
    f.add_argument("--fingerprint", default=None)
    f.add_argument("--domain", action="append", default=None)
    f.add_argument("--pending", action="store_true")
    r = sub.add_parser("rotate")
    r.add_argument("--key", required=True, choices=KEYS)
    q = sub.add_parser("promote")
    q.add_argument("--key", required=True, choices=KEYS)
    q.add_argument("--fingerprint", default=None)
    v = sub.add_parser("revoke")
    v.add_argument("--key", required=True, choices=KEYS)
    sub.add_parser("check")
    return p


def main(
    argv: Sequence[str] | None = None,
    *,
    host: Host | None = None,
    layout: Layout | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_CODES["bad_args"] if exc.code else 0
    tool = KeyTool(layout or Layout(args.etc), host or RealHost())
    try:
        if args.verb == "generate":
            i = tool.generate(args.key, args.mode)
            print(
                f"key={i.key} mode={i.mode}\nkey_id={i.key_id}\npublic_key={i.public_key}", file=out
            )
        elif args.verb == "show":
            i = tool.show(args.key, pending=args.pending)
            print(
                f"key={i.key} mode={i.mode}\nkey_id={i.key_id}\npublic_key={i.public_key}", file=out
            )
        elif args.verb == "pin-file":
            path = tool.pin_file(
                args.key, args.verifier, args.fingerprint,
                domains=args.domain, pending=args.pending,
            )  # fmt: skip
            print(f"pinned {path}", file=out)
        elif args.verb == "rotate":
            i = tool.rotate(args.key)
            print(f"pending key_id={i.key_id}\npublic_key={i.public_key}", file=out)
        elif args.verb == "promote":
            i = tool.promote(args.key, args.fingerprint)
            print(f"{i.key} promoted\nkey_id={i.key_id}", file=out)
        elif args.verb == "revoke":
            for path in tool.revoke(args.key):
                print(f"removed pin {path}", file=out)
            print(f"{args.key} revoked", file=out)
        else:
            findings = tool.check()
            for f in findings:
                print(f"FAIL {f.key}: {f.problem}", file=err)
            print("check failed" if findings else "check ok", file=err if findings else out)
            return EXIT_CODES["check_failed"] if findings else 0
    except ToolError as exc:
        print(f"refused: {exc}", file=err)
        return EXIT_CODES[exc.code]
    return 0


if __name__ == "__main__":
    sys.exit(main())
