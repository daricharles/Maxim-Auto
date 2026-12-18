"""Harden Checkpoint B snapshot trigger with SQLite JSON1 Schema v1.0 checks (Phase 3D.2.1.1).

Revision ID: 20261218_0010
Revises: 20261218_0009
Create Date: 2026-12-18 11:40:00+00:00

Remediates Phase 3D.2.1 audit finding L-1 without modifying migrations 0001-0009.

Requires SQLite compiled with the standard JSON1 functions (`json_valid`,
`json_extract`, `json_type`, `json_each`, `json_array_length`). Fails safely
during upgrade if JSON1 is unavailable rather than falling back to a weaker
trigger condition.

Enforces for `NEW.checkpoint_b_outcome = 'allow'`:
- `decision_outcome = 'indeterminate'` (Schema v1.0 passing offline evaluation;
  offline `deny` never satisfies Checkpoint B `allow`).
- `json_valid(canonical_json) = 1`.
- `$.policy_decision.outcome = 'indeterminate'`.
- `$.policy_decision.allows_execution` is JSON boolean `false`.
- `$.policy_decision.reason_codes` is a JSON array containing `'SCOPE_MATCHED_OFFLINE'`.
- `$.dns_context.applicable` is strictly JSON boolean `false` with
  `$.dns_context.status = 'not_applicable'`, OR strictly JSON boolean `true` with
  `$.dns_context.status = 'valid'` and a non-empty `$.dns_context.pinned_destinations`
  JSON array.

For `NEW.checkpoint_b_outcome != 'allow'` (`deny`/`indeterminate` -> `policy_blocked`),
preserves existing engagement, target, and `checkpoint = 'pre_execution'` provenance
checks without weakening any other constraint or trigger.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0010"
down_revision: str | None = "20261218_0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _assert_sqlite_json1_available(bind: sa.Connection) -> None:
    """Fail safely if required SQLite JSON1 functions are unavailable."""
    try:
        row = bind.exec_driver_sql(
            """
            SELECT
                json_valid('{"a":[1]}'),
                json_type('{"a":true}', '$.a'),
                json_extract('{"a":"ok"}', '$.a'),
                json_array_length('{"a":[1]}', '$.a'),
                (SELECT COUNT(*) FROM json_each('{"a":[1]}', '$.a'))
            """
        ).fetchone()
    except Exception as exc:
        raise RuntimeError(
            "SQLite JSON1 support (json_valid, json_type, json_extract, json_array_length, "
            "json_each) is required for migration 20261218_0010; refusing unsafe fallback."
        ) from exc
    if row != (1, "true", "ok", 1, 1):
        raise RuntimeError(
            "SQLite JSON1 capability probe returned unexpected results; refusing unsafe fallback."
        )


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        return

    _assert_sqlite_json1_available(bind)

    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_snap_b_belongs_to_context;"))
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_snap_b_belongs_to_context
            BEFORE INSERT ON assessment_executions
            WHEN NOT EXISTS (
                SELECT 1 FROM policy_snapshots
                WHERE id = NEW.checkpoint_b_snapshot_id
                  AND engagement_id = NEW.engagement_id
                  AND target_id = NEW.target_id
                  AND checkpoint = 'pre_execution'
                  AND (
                      NEW.checkpoint_b_outcome != 'allow'
                      OR (
                          decision_outcome = 'indeterminate'
                          AND json_valid(canonical_json) = 1
                          AND json_extract(canonical_json, '$.policy_decision.outcome') = 'indeterminate'
                          AND json_type(canonical_json, '$.policy_decision.allows_execution') = 'false'
                          AND json_type(canonical_json, '$.policy_decision.reason_codes') = 'array'
                          AND EXISTS (
                              SELECT 1
                              FROM json_each(canonical_json, '$.policy_decision.reason_codes')
                              WHERE value = 'SCOPE_MATCHED_OFFLINE'
                          )
                          AND (
                              (
                                  json_type(canonical_json, '$.dns_context.applicable') = 'false'
                                  AND json_extract(canonical_json, '$.dns_context.status') = 'not_applicable'
                              )
                              OR (
                                  json_type(canonical_json, '$.dns_context.applicable') = 'true'
                                  AND json_extract(canonical_json, '$.dns_context.status') = 'valid'
                                  AND json_type(canonical_json, '$.dns_context.pinned_destinations') = 'array'
                                  AND json_array_length(canonical_json, '$.dns_context.pinned_destinations') >= 1
                              )
                          )
                      )
                  )
            )
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Execution checkpoint_b_snapshot_id must match context, pre_execution, and Schema v1.0 allow snapshot invariants'
                );
            END;
            """
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        return

    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_snap_b_belongs_to_context;"))
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_snap_b_belongs_to_context
            BEFORE INSERT ON assessment_executions
            WHEN NOT EXISTS (
                SELECT 1 FROM policy_snapshots
                WHERE id = NEW.checkpoint_b_snapshot_id
                  AND engagement_id = NEW.engagement_id
                  AND target_id = NEW.target_id
                  AND checkpoint = 'pre_execution'
                  AND (NEW.checkpoint_b_outcome != 'allow' OR decision_outcome != 'deny')
            )
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Execution checkpoint_b_snapshot_id must match context, pre_execution, and allow outcome consistency'
                );
            END;
            """
        )
    )
