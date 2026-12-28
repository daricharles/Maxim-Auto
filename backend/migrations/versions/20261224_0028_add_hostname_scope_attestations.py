"""Add HTTPS hostname-scope attestations (ADR-020 §7.7 Model B, §26)

Revision ID: 20261224_0028
Revises: 20261224_0027
Create Date: 2026-12-28

One row per attestation: the engagement owner states, with evidence and an expiry, that a pinned
IPv4 address serves only the listed hostnames. It is an attested residual risk, not a technical
control, and is the only way an HTTPS hostname target can pass the launch evaluator.

An attestation is immutable except for one transition: ``revoked_at`` may be set once, and a
revocation is final. Rows are never deleted (the record of what was attested is audit evidence).
The service validates the window length and the hostname forms; the triggers are the backstop
against a buggy writer:

* every claimed column is frozen after insert;
* ``revoked_at`` may go from NULL to a value only; it never changes again;
* rows are never deleted.

Downgrade drops the table and is refused while any attestation exists (SQLite only).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.core.database_guard import DatabaseGuardError
from app.db.migration_guard import require_nothing_to_lose

revision = "20261224_0028"
down_revision = "20261224_0027"
branch_labels = None
depends_on = None

_TRIGGERS = {
    "trg_hostname_attestations_frozen": """
        BEFORE UPDATE ON hostname_scope_attestations
        WHEN NEW.id != OLD.id
            OR NEW.engagement_id != OLD.engagement_id
            OR NEW.pinned_ip != OLD.pinned_ip
            OR NEW.hostnames_json != OLD.hostnames_json
            OR NEW.evidence != OLD.evidence
            OR NEW.attested_by != OLD.attested_by
            OR NEW.valid_from != OLD.valid_from
            OR NEW.valid_until != OLD.valid_until
            OR NEW.content_hash != OLD.content_hash
            OR NEW.created_at != OLD.created_at
        BEGIN
            SELECT RAISE(ABORT, 'A hostname scope attestation cannot be edited');
        END
    """,
    "trg_hostname_attestations_revocation_final": """
        BEFORE UPDATE OF revoked_at ON hostname_scope_attestations
        WHEN OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at
        BEGIN
            SELECT RAISE(ABORT, 'A hostname scope attestation revocation is final');
        END
    """,
    "trg_hostname_attestations_no_delete": """
        BEFORE DELETE ON hostname_scope_attestations
        BEGIN
            SELECT RAISE(ABORT, 'Hostname scope attestations cannot be deleted');
        END
    """,
}


def _sqlite_only() -> None:
    if op.get_bind().dialect.name != "sqlite":
        raise DatabaseGuardError("Migration 20261224_0028 supports SQLite only (fail closed).")


def upgrade() -> None:
    _sqlite_only()
    op.create_table(
        "hostname_scope_attestations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("pinned_ip", sa.String(15), nullable=False),
        sa.Column("hostnames_json", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("attested_by", sa.String(256), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(["engagement_id"], ["engagements.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("valid_until > valid_from", name="valid_attestation_window"),
        sa.CheckConstraint("length(trim(evidence)) > 0", name="attestation_evidence_present"),
        sa.CheckConstraint(
            "length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'",
            name="valid_attestation_hash",
        ),
    )
    op.create_index(
        "ix_hostname_scope_attestations_engagement_id",
        "hostname_scope_attestations",
        ["engagement_id"],
    )
    op.create_index(
        "ix_hostname_attestations_engagement_ip",
        "hostname_scope_attestations",
        ["engagement_id", "pinned_ip"],
    )
    for name, body in _TRIGGERS.items():
        op.execute(f"CREATE TRIGGER {name} {body}")


def downgrade() -> None:
    bind = op.get_bind()
    require_nothing_to_lose(bind)
    _sqlite_only()
    if bind.execute(sa.text("SELECT COUNT(*) FROM hostname_scope_attestations")).scalar_one():
        raise DatabaseGuardError(
            "Downgrade refused because hostname scope attestations exist (audit evidence)."
        )
    for name in _TRIGGERS:
        op.execute(f"DROP TRIGGER IF EXISTS {name}")
    op.drop_index("ix_hostname_attestations_engagement_ip", "hostname_scope_attestations")
    op.drop_index("ix_hostname_scope_attestations_engagement_id", "hostname_scope_attestations")
    op.drop_table("hostname_scope_attestations")
