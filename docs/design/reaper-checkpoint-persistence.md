# Design: persisting the reaper ledger checkpoint (DRAFT, awaiting migration approval)

Status: **draft for review. No migration exists and none will be written until the owner approves
this design.** `backend/migrations/` is untouched. `real` stays denied (all control flags `False`,
`accepted_classes` empty).

## 1. Problem

The reaper's ledger has an epoch, a sequence and a head hash (`Checkpoint`, `app/reaper/models.py`).
A reaper whose ledger was restored from an older copy would have forgotten intents, so the backend
should say "the last ledger state I saw was (epoch, seq, head_hash)" in `hello`, and the reaper
answers `rollback_suspected` when it is behind that (`engine.hello`). Today the backend sends
`last_checkpoint=None` on every `hello` (`heartbeat.py`), so **rollback detection is off**. Two things
are missing:

1. **The backend has nowhere to store a checkpoint** (a backend-writable durable location).
2. **No reaper reply carries a checkpoint.** `hello`, `status` and `get_attestation` return the state,
   not `(epoch, seq, head_hash)`; an attestation has `ledger_head_hash` but no ledger sequence.
   A migration alone therefore cannot work: the reaper protocol must expose the value first.

## 2. Proposed change (three parts, reviewed together)

### 2.1 Reaper: return the checkpoint in `hello` (and `status`)

`Reply.data` of a successful `hello` gains `{"checkpoint": {"epoch", "seq", "head_hash"}}`, read from
`ledger.checkpoint()` *after* the rollback comparison. Backend role only; the broker's and
forwarder's verbs are unchanged. The value is taken over the backend-only socket (mode 0600, the
backend's account). It is not signed: it is the reaper's own claim about its own ledger, and its only
use is to be compared with what the same reaper said before. A forged value can only make the backend
refuse a healthy reaper (fail closed), never accept a rolled-back one, because acceptance still
requires the reaper's own comparison against the value the backend echoes.

### 2.2 Schema (migration `20261224_0027`, one new table, no change to existing tables)

```sql
CREATE TABLE reaper_ledger_checkpoints (
    installation_id TEXT    NOT NULL,            -- AttestationConfig.installation_id
    ledger_epoch    TEXT    NOT NULL,            -- RealLaunchConfig.expected_epoch (32 hex)
    seq             INTEGER NOT NULL,            -- ledger sequence, >= 0
    head_hash       TEXT    NOT NULL,            -- 64 lowercase hex
    reaper_boot_id  TEXT    NOT NULL,            -- boot the value was read in (diagnostic)
    observed_at     DATETIME NOT NULL,
    PRIMARY KEY (installation_id, ledger_epoch),
    CHECK (seq >= 0),
    CHECK (length(head_hash) = 64),
    CHECK (ledger_epoch = lower(ledger_epoch))
);
```

One row per (installation, epoch), advanced in place, because only the latest value is ever echoed.
Evidence of earlier values is the audit trail, not this table.

SQLite triggers (the 0025 pattern):

* `BEFORE UPDATE`: abort unless `NEW.seq > OLD.seq`, **or** `NEW.seq = OLD.seq AND NEW.head_hash =
  OLD.head_hash` (an idempotent re-observation). A lower sequence or a different hash at the same
  sequence is the rollback signal and must never be stored over the higher one.
* `BEFORE UPDATE`: abort if `installation_id` or `ledger_epoch` changes.
* `BEFORE DELETE`: abort (the row is the memory that makes rollback detectable).

Downgrade: `require_nothing_to_lose` (the existing guard), drop triggers, drop table. Downgrading
loses rollback detection, so it is refused while any cleanup is unverified, like 0025.

### 2.3 Backend behaviour

* New `CheckpointStore` (`real_launch/checkpoint_store.py`): `load(installation, epoch) ->
  Checkpoint | None`, `advance(installation, epoch, checkpoint, boot_id, now) -> bool`; both over a
  session factory; `advance` is one transaction and returns `False` (stores nothing) on a regression.
* `ReaperHeartbeat._hello` loads the stored checkpoint, sends it, and after an `ok` reply parses
  `data.checkpoint` strictly (epoch equals the pinned `expected_epoch`, `seq` int >= 0, `head_hash`
  64 hex) and advances the store. A reply without a valid checkpoint is a failed handshake
  (`checkpoint_missing`/`checkpoint_malformed`), **not** an accepted one: once the store holds a row,
  a reaper that stops reporting a checkpoint is treated as suspect.
* First start (no row): send `None`, store what comes back (trust on first use, recorded as an audit
  event); the operator can see this in the log.
* `rollback_suspected` stays fatal and sticky (existing behaviour). A reply whose checkpoint is
  *lower* than the stored one is also fatal even if the reaper itself did not object (defence in
  depth against a reaper that forgot to compare).
* An unreadable or unwritable store fails closed: the heartbeat reports unhealthy
  (`checkpoint_store_unavailable`) and the launch gateway refuses. No silent fallback to `None`.
* The row is **not** part of any authorization decision; it only gates health.

## 3. What this does not do

* It does not make the checkpoint tamper-proof against someone who can write the backend database
  (that account already holds K1). It detects an honest-but-stale reaper ledger (restored backup,
  disk revert), which is the failure it exists for.
* Epoch rotation (a deliberately new ledger) is an operator action: change `expected_epoch` in the
  config together with the reaper's accepted epoch; the new epoch starts a new row.

## 4. Tests to write first (all host-free; temporary databases only)

Migration (`tests/test_migration_0027_reaper_checkpoints.py`, same fixtures as 0021/0025):

1. upgrade creates the table with the three checks and the triggers; downgrade removes them;
2. `UPDATE` to a higher `seq` succeeds; the same `seq` and `head_hash` is idempotent;
3. `UPDATE` to a lower `seq`, or the same `seq` with a different hash, aborts;
4. changing `installation_id` or `ledger_epoch` aborts; `DELETE` aborts;
5. bad data (`seq < 0`, `head_hash` of the wrong length, upper-case epoch) is refused by the checks;
6. downgrade with an unverified cleanup is refused (the guard).

Reaper (`tests/test_reaper_*`): `hello` returns the current checkpoint for the backend role only;
a stale `last_checkpoint` is still `rollback_suspected` and returns no checkpoint.

Store and heartbeat (`tests/test_real_launch_checkpoint_store.py`, extends the heartbeat tests):

7. first start sends `None` and stores the first value; the next `hello` echoes it;
8. a higher checkpoint advances the row; an equal one is idempotent; a lower one is fatal and stores
   nothing;
9. a missing, malformed, wrong-epoch or non-increasing checkpoint after a row exists fails the
   handshake and leaves the row unchanged;
10. a store that cannot be read or written makes the heartbeat unhealthy and the gateway refuse;
11. `rollback_suspected` from the reaper remains fatal and never advances the store;
12. concurrent `advance` calls leave the maximum (the triggers, not the application, enforce it).

## 5. Decisions needed from the owner before any migration is written

1. Approve the table shape and the trigger rules in 2.2 (or ask for changes).
2. Approve the reaper protocol change in 2.1 (a reaper release and the lab host's reaper restart come
   with it; the reaper and backend must roll out together because a backend that requires the
   checkpoint cannot talk to a reaper that does not send it).
3. Approve trust-on-first-use for the first row, or require the operator to seed it.
