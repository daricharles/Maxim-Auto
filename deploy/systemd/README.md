# systemd unit templates (untested)

Templates for the `system_unix` transport (ADR-014, ADR-015, ADR-016). Nothing in this repository
installs them, and **they have never been run under systemd**. Only socket activation itself is
tested, with `systemd-socket-activate` as an ordinary user. Installing them needs separate
approval.

| Template | Installs to |
|---|---|
| `cybersentinel.tmpfiles.conf` | `/etc/tmpfiles.d/cybersentinel.conf` |
| `cybersentinel.socket` | `/etc/systemd/system/` |
| `cybersentinel.service` | `/etc/systemd/system/` |
| `cybersentinel.service.d/10-hardening.conf` | `/etc/systemd/system/cybersentinel.service.d/` |
| `backend.env.example` | `/etc/cybersentinel/backend.env` |

Replace `@DESKTOP_USER@` with the one desktop account and `@SERVICE_UID@` with the numeric ID of
the `cybersentinel` account. The staged backend tree comes from `scripts/build_backend_release.sh`
and belongs at `/opt/cybersentinel`, owned by root.

- There is deliberately no `ExecStartPre` (the backend migrates itself under its instance lock), no
  `RuntimeDirectory` (it would remove the socket's directory) and no `Backlog` (uvicorn overrides
  it).
- `ProtectHome`, `PrivateTmp` and `RestrictNamespaces` are deliberately left out of the hardening
  drop-in. Each needs to be tried against the rootless runtime first.
- Stop the socket with the service, or the next request starts it again:
  `sudo systemctl stop cybersentinel.socket cybersentinel.service`.
- Stopping the service does **not** stop containers. See `docs/MANUAL_RECOVERY.md`.
