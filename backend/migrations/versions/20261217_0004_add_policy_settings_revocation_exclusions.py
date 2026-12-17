"""Add engagement policy settings, authorization revocation, and scope_exclusions (Phase 3B.1).

Revision ID: 20261217_0004
Revises: 20261217_0003
Create Date: 2026-12-17 22:45:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "20261217_0004"
down_revision: str | None = "20261217_0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. Extend `engagements` in-place (never drop/recreate existing tables)
    op.add_column(
        "engagements",
        sa.Column(
            "allow_private_targets",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.add_column(
        "engagements",
        sa.Column(
            "redirect_policy",
            sa.String(length=32),
            nullable=False,
            server_default="deny",
        ),
    )

    # 2. Extend `authorization_records` in-place with explicit revocation timestamp
    op.add_column(
        "authorization_records",
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )

    if is_sqlite:
        # Enforce redirect_policy enum and valid_until > valid_from at the SQLite layer
        # without dropping or recreating tables referenced by foreign keys.
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_engagements_valid_redirect_policy_insert
                BEFORE INSERT ON engagements
                WHEN NEW.redirect_policy NOT IN ('deny', 'allow_in_scope')
                BEGIN
                    SELECT RAISE(ABORT, 'Invalid engagement redirect_policy value');
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_engagements_valid_redirect_policy_update
                BEFORE UPDATE OF redirect_policy ON engagements
                WHEN NEW.redirect_policy NOT IN ('deny', 'allow_in_scope')
                BEGIN
                    SELECT RAISE(ABORT, 'Invalid engagement redirect_policy value');
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_authorization_records_valid_dates_insert
                BEFORE INSERT ON authorization_records
                WHEN (NEW.valid_from IS NOT NULL AND julianday(NEW.valid_from) IS NULL)
                     OR (NEW.valid_until IS NOT NULL AND julianday(NEW.valid_until) IS NULL)
                     OR (
                         NEW.valid_from IS NOT NULL
                         AND NEW.valid_until IS NOT NULL
                         AND julianday(NEW.valid_until) <= julianday(NEW.valid_from)
                     )
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'Authorization valid_from and valid_until must be valid timestamps with valid_until greater than valid_from'
                    );
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_authorization_records_valid_dates_update
                BEFORE UPDATE OF valid_from, valid_until ON authorization_records
                WHEN (NEW.valid_from IS NOT NULL AND julianday(NEW.valid_from) IS NULL)
                     OR (NEW.valid_until IS NOT NULL AND julianday(NEW.valid_until) IS NULL)
                     OR (
                         NEW.valid_from IS NOT NULL
                         AND NEW.valid_until IS NOT NULL
                         AND julianday(NEW.valid_until) <= julianday(NEW.valid_from)
                     )
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'Authorization valid_from and valid_until must be valid timestamps with valid_until greater than valid_from'
                    );
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_authorization_records_immutable_when_revoked
                BEFORE UPDATE ON authorization_records
                WHEN OLD.revoked_at IS NOT NULL
                BEGIN
                    SELECT RAISE(ABORT, 'Revoked authorization records are immutable');
                END;
                """
            )
        )
    else:
        op.create_check_constraint(
            "ck_engagements_valid_redirect_policy",
            "engagements",
            "redirect_policy IN ('deny', 'allow_in_scope')",
        )
        op.create_check_constraint(
            "ck_authorization_records_valid_date_window",
            "authorization_records",
            "valid_from IS NULL OR valid_until IS NULL OR valid_until > valid_from",
        )

    # 3. Create engagement-owned `scope_exclusions` table
    op.create_table(
        "scope_exclusions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("exclusion_type", sa.String(length=16), nullable=False),
        sa.Column("submitted_value", sa.String(length=2048), nullable=False),
        sa.Column("canonical_value", sa.String(length=2048), nullable=False),
        sa.Column(
            "include_subdomains",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "exclusion_type IN ('hostname', 'ip', 'cidr', 'url')",
            name=op.f("ck_scope_exclusions_valid_exclusion_type"),
        ),
        sa.CheckConstraint(
            "exclusion_type = 'hostname' OR include_subdomains = 0",
            name=op.f("ck_scope_exclusions_subdomains_hostname_only"),
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_scope_exclusions_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scope_exclusions")),
        sa.UniqueConstraint(
            "engagement_id",
            "exclusion_type",
            "canonical_value",
            "include_subdomains",
            name="uq_scope_exclusions_engagement_type_value_subdomains",
        ),
    )
    op.create_index(
        op.f("ix_scope_exclusions_engagement_id"),
        "scope_exclusions",
        ["engagement_id"],
        unique=False,
    )
    op.create_index(
        "ix_scope_exclusions_engagement_created",
        "scope_exclusions",
        ["engagement_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.drop_index("ix_scope_exclusions_engagement_created", table_name="scope_exclusions")
    op.drop_index(op.f("ix_scope_exclusions_engagement_id"), table_name="scope_exclusions")
    op.drop_table("scope_exclusions")

    if is_sqlite:
        op.execute(
            sa.text("DROP TRIGGER IF EXISTS trg_authorization_records_immutable_when_revoked;")
        )
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_authorization_records_valid_dates_update;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_authorization_records_valid_dates_insert;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_engagements_valid_redirect_policy_update;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_engagements_valid_redirect_policy_insert;"))
    else:
        op.drop_constraint(
            "ck_authorization_records_valid_date_window",
            "authorization_records",
            type_="check",
        )
        op.drop_constraint(
            "ck_engagements_valid_redirect_policy",
            "engagements",
            type_="check",
        )

    op.drop_column("authorization_records", "revoked_at")
    op.drop_column("engagements", "redirect_policy")
    op.drop_column("engagements", "allow_private_targets")
