# ADR-015: Explicit Backend Transport and Authentication Modes

**Status:** Accepted  
**Date:** 2026-12-20

## Context

The backend accepted every request when no API token was configured, and could only be reached
over loopback TCP, where any local user can connect.

## Decision

`CYBERSENTINEL_TRANSPORT` selects exactly one mode for the life of the process. There is no
unauthenticated mode and no fallback between modes.

| | `development_tcp` (default) | `system_unix` (production) |
|---|---|---|
| Start | `python -m app.serve` | `python -m app.serve` |
| Access control | Bearer token on a loopback connection | Permissions of the systemd-owned socket |
| Token | Required: 32+ printable characters, not the example placeholder | Must not be set |
| Refuses | Missing or invalid token, non-loopback host, a systemd socket | Anything but one valid activation socket |

- `development_tcp` is the backend's default so that the desktop supervisor keeps working; it cannot
  start without a token. The desktop picks its own default: `development_tcp` in debug builds,
  `system_unix` in release builds.
- `python -m app.serve` is the only entry point. `app.main` no longer exposes a module-level `app`.
- A single ASGI guard runs before routing, so it covers every route, the schema and docs pages,
  unknown paths and future endpoints. In `development_tcp` mode non-loopback peers are refused; in `system_unix` mode
  anything that arrived over TCP is refused.
- **Activation checks:** `LISTEN_PID` names this process, `LISTEN_FDS=1`, and descriptor 3 is a
  listening `AF_UNIX` stream socket bound to an existing filesystem path (not abstract) with no
  permissions for group or other. The descriptor is then made non-inheritable and the variables removed.
- Readiness reflects the database only. Docker daemon availability is reported separately.

### No unauthenticated routes

Health and readiness need the token in `development_tcp`, like every other route. Health also
reports `transport` and `api_contract`; the desktop refuses a mismatch.

## Desktop client checks

In `system_unix` mode the desktop uses `/run/cybersentinel/api.sock` only, with no token, no child
process and no fallback. Before each request it requires: a socket (not a symlink) owned by the
current user with no group or other permissions, in a directory owned by root and not writable by
others. Connection pooling is off, so each request connects afresh.

## Peer credentials

Observed on Linux with real sockets (`tests/test_transport_modes.py`), using a second process of
the same user as a stand-in for systemd:

- `SO_PEERCRED` on the **accepted** socket reports the client as it was at `connect()`.
- `SO_PEERCRED` on the **client** socket reports whoever last called `listen()` before that
  connection was made, not the process that calls `accept()`.
- uvicorn calls `listen()` again on the inherited socket. Once it has, new clients see the
  backend's credentials, **not** those of the socket's creator.

So a client must not require peer UID 0. A connection queued before the backend's `listen()` is
expected to show systemd's credentials, later ones the service account's. Behaviour under real
systemd and across different UIDs still needs confirming at qualification. The backend performs no
peer-credential check: the socket permissions are the control.

## Alternatives rejected

- Loopback TCP with a provisioned token in production: any local user can connect, and another
  process can take the port while the service is down and collect the token.
- A custom uvicorn protocol for peer checks: it adds little over `SocketMode=0600`.

## Amendment (2026-12-21, scoped, pending)

Socket permissions remain the control for ordinary routes. For routes that write secrets
([ADR-019](ADR-019-service-account-key-management.md)) and for emergency stop/reset, a real
`SO_PEERCRED` check **and** the ADR-016 controlling-session authorization are **both required**
(a peer UID alone does not prove the request came from the controlling session) before those routes are
enabled in `system_unix` (roadmap WP-1). Behaviour under real systemd and across different UIDs
remains unconfirmed until qualified on a disposable host.
