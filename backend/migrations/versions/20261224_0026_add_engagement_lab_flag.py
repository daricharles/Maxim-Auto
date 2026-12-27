"""Add the owner-set engagement lab flag (ADR-018 §5, ADR-020 §20)

Revision ID: 20261224_0026
Revises: 20261224_0025
Create Date: 2026-12-27

Adds `engagements.lab_host_attested` (0/1, default 0). It is one of the two inputs to the c0
lab gate; the other is the root-owned host-class record. A value of 0 denies, so every existing
engagement stays "not lab".

Two triggers keep the flag from moving once it matters:

* it can be set to 1 only while the engagement is a `draft` (insert and update);
* it can never change once any `execution_launch_decisions` row exists for the engagement, nor
  once the engagement has left `draft`.

The triggers defend against buggy writers; the owner-only API route is the supported writer.
Downgrade refuses while any engagement has the flag set (SQLite only).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.core.database_guard import DatabaseGuardError
from app.db.migration_guard import require_nothing_to_lose

revision = "20261224_0026"
down_revision = "20261224_0025"
branch_labels = None
depends_on = None

_TRIGGERS = {
    "trg_engagements_lab_flag_draft_insert": """
        BEFORE INSERT ON engagements
        WHEN NEW.lab_host_attested = 1 AND NEW.status != 'draft'
        BEGIN
            SELECT RAISE(ABORT, 'The lab flag can be set only while the engagement is a draft');
        END
    """,
    "trg_engagements_lab_flag_locked_update": """
        BEFORE UPDATE OF lab_host_attested ON engagements
        WHEN NEW.lab_host_attested IS NOT OLD.lab_host_attested AND (
            OLD.status != 'draft'
            OR NEW.status != 'draft'
            OR EXISTS (
                SELECT 1 FROM execution_launch_decisions d WHERE d.engagement_id = OLD.id
            )
        )
        BEGIN
            SELECT RAISE(ABORT, 'The lab flag is locked once the engagement is used or active');
        END
    """,
}


def _sqlite_only() -> None:
    if op.get_bind().dialect.name != "sqlite":
        raise DatabaseGuardError("Migration 20261224_0026 supports SQLite only (fail closed).")


def upgrade() -> None:
    _sqlite_only()
    with op.batch_alter_table("engagements", recreate="never") as batch:
        batch.add_column(
            sa.Column(
                "lab_host_attested",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("0"),
            )
        )
    # Column CHECKs cannot be added after the fact in SQLite without a table rebuild, so the
    # 0/1 domain is enforced by triggers (a Boolean column accepts any integer in SQLite).
    op.execute(
        "CREATE TRIGGER trg_engagements_lab_flag_domain_insert BEFORE INSERT ON engagements "
        "WHEN NEW.lab_host_attested NOT IN (0, 1) "
        "BEGIN SELECT RAISE(ABORT, 'lab_host_attested must be 0 or 1'); END"
    )
    op.execute(
        "CREATE TRIGGER trg_engagements_lab_flag_domain_update "
        "BEFORE UPDATE OF lab_host_attested ON engagements "
        "WHEN NEW.lab_host_attested NOT IN (0, 1) "
        "BEGIN SELECT RAISE(ABORT, 'lab_host_attested must be 0 or 1'); END"
    )
    for name, body in _TRIGGERS.items():
        op.execute(f"CREATE TRIGGER {name} {body}")


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    _sqlite_only()
    flagged = (
        op.get_bind()
        .execute(sa.text("SELECT COUNT(*) FROM engagements WHERE lab_host_attested = 1"))
        .scalar_one()
    )
    if flagged:
        raise DatabaseGuardError(
            "Downgrade refused because an engagement carries the lab flag "
            "(it is part of the authorization record)."
        )
    for name in (
        *_TRIGGERS,
        "trg_engagements_lab_flag_domain_insert",
        "trg_engagements_lab_flag_domain_update",
    ):
        op.execute(f"DROP TRIGGER IF EXISTS {name}")
    with op.batch_alter_table("engagements", recreate="never") as batch:
        batch.drop_column("lab_host_attested")
