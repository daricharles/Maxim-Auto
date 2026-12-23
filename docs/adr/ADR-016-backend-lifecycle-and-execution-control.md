# ADR-016: Backend Lifecycle and Execution Control

**Status:** Accepted
**Date:** 2026-12-20

## Context

With a backend that can outlive the desktop, closing a window no longer ends execution. Stop,
authorization expiry, restarts and abandoned requests need defined outcomes.

## Decision

### One backend per database

`python -m app.serve` takes an exclusive `flock` on `<database>.lock` and keeps it until exit, then
refuses to continue if an older process has the database open (found through `/proc`; an idle
connection holds no SQLite lock, so a lock probe would miss it). Alembic takes the same lock, which
is reentrant within one process, so manual migrations are refused while a backend runs. A hard-linked
database is refused. The lock file is never deleted.

The lock is taken where the database is used: `DatabaseManager` acquires it, so no code path can
switch a file to WAL without owning it. `create_app` accepts only a database that `app.serve` has
locked and migrated (`env=testing`, which is confined to temporary files, excepted) and refuses a
manager that names a different file.

### Explicit storage paths

`CYBERSENTINEL_DATABASE_URL` and `CYBERSENTINEL_WORK_DIR` have no default. SQLite and work paths
must be absolute; `file:` URIs and query options are refused. A rejected relative path is reported
with the location it would have meant, and nothing is moved or copied.

### Migration and backup

Every command first runs on a read-only connection. `alembic current` and a no-op upgrade finish
there. If the command has something to write and the database has tables, an online backup is
written to `backups/` (mode 0600, integrity check, row counts, SHA-256, fsync) from a read-only
source, then the command runs again for real. A failed backup leaves the database and its WAL
byte-identical; a failed migration means no serving. A database that cannot be read without
recovery (a hot rollback journal) is left for the operator. Nothing is restored, downgraded or
recreated automatically.

Downgrades across revisions 0016–0018 are refused while the emergency stop is latched, interrupted
work is unresolved, an execution is unfinished or container cleanup is unverified. They cannot be
emitted as offline SQL, and there is no force option.

| Exit code | Meaning |
|---|---|
| 75 | Database in use |
| 76 | Database unsafe, backup or migration failed |
| 78 | Configuration refused |

### Emergency stop

The latch is committed before anything is cancelled, and repeating a stop is harmless.

| State | Meaning |
|---|---|
| `stopping` | Cancelling and verifying within the deadline (30 s) |
| `stopped` | Everything terminal and verified |
| `stop_unconfirmed` | Cannot be observed, ownership unknown, deadline passed or unverified build |
| `stop_failed` | Positive evidence that something is still running or cannot be removed |

The worst state wins. Reset is possible only from `stopped`; there is no override, and it restores
no cancelled work. A build interrupted before it could be verified stays unresolved, which keeps new
work blocked. See `docs/MANUAL_RECOVERY.md`.

### Authorization expiry

The testing window is the authorization's `valid_from`..`valid_until`. A deadline on
`CLOCK_BOOTTIME` is set at launch from the remaining validity and can only move earlier, so a wall
clock moved backwards cannot extend it. Revocation, shortened validity and an inactive engagement
are checked every second; five seconds of failed checks cancels too. Partial output is kept as raw
evidence, marked partial in the audit log, and not parsed. Scope and exclusion changes made during
a run are **not** re-evaluated.

### Controlling session (`system_unix` only)

One desktop controls the backend: renewal every 10 s, 60 s lifetime on `CLOCK_BOOTTIME`, and
renewal needs session ID, epoch and secret. There is no takeover; others can read and stop. Expiry
or release cancels queued and active work. After a backend restart the session is `recovering` for
60 s. A session grants no authorization. In `development_tcp` it is not enforced.

### Requests

Every change except stop and session calls carries `Idempotency-Key` and `X-Request-Expires-At`
(at most 60 s ahead). They are required when the session is enforced, and honoured when present
otherwise. The key is committed before any side effect and a duplicate is never executed again. The
desktop never retries a change other than stop; an unanswered one is reported as `outcome_unknown`.

### Closing the desktop

With work active, or the state unreadable, the desktop sends a stop and waits up to 20 s. Only
`stopped` closes silently; otherwise the actual state is shown with "Close anyway". A stop that could
not be delivered is sent on reconnect before the session is renewed. The system service is never
signalled.

### Test isolation

`scripts/run_tests.sh` runs tests in a mount namespace where the real data directories are empty and
unreadable. `pytest` refuses to start unless that is true; a marker variable alone is not believed.

## Limitations

- `cargo test` run directly, and `pytest --noconftest`, are not refused.
- The `-shm` index of a WAL database may be created or rewritten by a read-only inspection.
- Downgrades below revision 0016 have no state checks; they still take a backup.

- A database rolled back while the backend is down cannot be detected.
- Processes of other users that hold the database without locks are invisible to the holder check.
- Build timeouts are not recorded as unverified work.
- Unit templates in `deploy/systemd/` have never run under systemd.
- An independent reaper for containers is **required before any real third-party tool is run**. It is
  not part of this decision.

## Amendment (2026-12-21, scoped)

The reaper is specified in [ADR-017](ADR-017-independent-execution-reaper-and-recovery-watchdog.md).

- **Holder check:** the reaper uses its own database (`reaper.db`) and never opens the main database,
  so the single-holder rule (flock plus `/proc` holder check) is unchanged and not relaxed.
- **Stop latch:** the backend and the reaper each persist a latch; if either is set both behave as
  latched. Reset needs both `stopped`; the no-override rule of this ADR applies to both.
- **Cleanup authority:** the reaper's ledger is authoritative for container, network and ephemeral
  runtime-file cleanup verdicts; `execution_cleanup_tasks` becomes a projection updated only from
  signature-verified (Ed25519) reaper attestations, and `verified` stays final in both. The backend
  also stores the highest accepted reaper checkpoint (rollback detection) and secret version marks
  ([ADR-019](ADR-019-service-account-key-management.md)); these are added by later migrations, not here.
