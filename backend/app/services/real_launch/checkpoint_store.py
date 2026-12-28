"""The persisted reaper ledger checkpoint (ADR-020 §22.18, ADR-017 rollback detection).

The backend remembers the last ledger position (sequence and head hash) it accepted from the
reaper and echoes it in ``hello``. A reaper whose ledger was restored from an older copy reports an
earlier position, which is refused. One row per ``(installation, epoch)``; it only moves forward.

* **First start** (no row): the first valid position the reaper reports is stored (trust on first
  use); the caller logs it.
* **Same position, same head**: nothing to write.
* **Higher sequence**: the row advances.
* **Lower sequence, or the same sequence with another head**: ``REGRESSION``; nothing is written.
  The database triggers (migration 0027) refuse the same writes as a backstop.

Every database problem raises; the heartbeat treats that as "the reaper cannot be trusted now"
(unhealthy), never as permission to send no checkpoint.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.reaper_checkpoint import ReaperLedgerCheckpointModel
from app.reaper.models import Checkpoint


class CheckpointOutcome(StrEnum):
    FIRST = "first"  # trust on first use: nothing was stored before
    ADVANCED = "advanced"
    UNCHANGED = "unchanged"
    REGRESSION = "regression"  # lower sequence, or the same sequence with another head


class SqlCheckpointStore:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        installation_id: str,
        epoch: str,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._sessions, self._clock = sessions, clock
        self.installation_id, self.epoch = installation_id, epoch

    async def load(self) -> Checkpoint | None:
        async with self._sessions() as session:
            row = await session.get(ReaperLedgerCheckpointModel, (self.installation_id, self.epoch))
            return None if row is None else Checkpoint(row.ledger_epoch, row.seq, row.head_hash)

    async def record(self, observed: Checkpoint, boot_id: str = "unreported") -> CheckpointOutcome:
        """Store ``observed`` if it is the first or a later position; refuse an earlier one."""
        if observed.epoch != self.epoch:
            return CheckpointOutcome.REGRESSION  # another ledger is never "newer"
        for attempt in (1, 2):
            try:
                return await self._record_once(observed, boot_id)
            except IntegrityError:
                if attempt == 2:  # a concurrent first insert: re-read once, then give up loudly
                    raise
        raise AssertionError("unreachable")  # pragma: no cover

    async def _record_once(self, observed: Checkpoint, boot_id: str) -> CheckpointOutcome:
        async with self._sessions() as session:
            row = await session.get(ReaperLedgerCheckpointModel, (self.installation_id, self.epoch))
            if row is None:
                session.add(
                    ReaperLedgerCheckpointModel(
                        installation_id=self.installation_id,
                        ledger_epoch=self.epoch,
                        seq=observed.seq,
                        head_hash=observed.head_hash,
                        reaper_boot_id=boot_id,
                        observed_at=self._clock(),
                    )
                )
                await session.commit()
                return CheckpointOutcome.FIRST
            if observed.seq < row.seq or (
                observed.seq == row.seq and observed.head_hash != row.head_hash
            ):
                await session.rollback()
                return CheckpointOutcome.REGRESSION
            if observed.seq == row.seq:
                await session.rollback()
                return CheckpointOutcome.UNCHANGED
            await session.execute(
                update(ReaperLedgerCheckpointModel)
                .where(
                    ReaperLedgerCheckpointModel.installation_id == self.installation_id,
                    ReaperLedgerCheckpointModel.ledger_epoch == self.epoch,
                )
                .values(
                    seq=observed.seq,
                    head_hash=observed.head_hash,
                    reaper_boot_id=boot_id,
                    observed_at=self._clock(),
                )
            )
            await session.commit()
            return CheckpointOutcome.ADVANCED
