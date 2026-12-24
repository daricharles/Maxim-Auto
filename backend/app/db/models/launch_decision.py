"""ORM models for append-only launch decisions and their artifacts (ADR-020 section 8, 0022).

Integrity (append-only, execution binding, hash equality) is enforced by SQLite triggers
created in migration 0022; these models only describe the columns.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class ExecutionLaunchDecisionModel(Base):
    __tablename__ = "execution_launch_decisions"
    __table_args__ = (
        CheckConstraint(
            "(stage = 'prelaunch' AND outcome IN ('provision_authorized', 'denied')) "
            "OR (stage = 'fence' AND outcome IN ('launch_permitted', 'denied'))",
            name="valid_stage_outcome_pairing",
        ),
        CheckConstraint(
            "execution_class IN ('simulation', 'real')", name="decision_recorded_class"
        ),
        CheckConstraint(
            "network_mode IN ('none', 'internal_only', 'restricted_egress')",
            name="decision_recorded_network_mode",
        ),
        CheckConstraint(
            "hostname_scope_basis IN ('http_host_header', 'tls_intercept', "
            "'attested_dedicated_ip', 'not_applicable_ip_target', "
            "'not_applicable_no_network', 'not_enforced')",
            name="valid_hostname_scope_basis",
        ),
        CheckConstraint(
            "json_valid(reason_codes_json) AND json_type(reason_codes_json) = 'array'",
            name="reason_codes_is_array",
        ),
        CheckConstraint(
            "json_valid(engagement_permitted_classes_json) "
            "AND json_type(engagement_permitted_classes_json) = 'array'",
            name="permitted_classes_is_array",
        ),
        CheckConstraint(
            "outcome = 'denied' OR (provision_request_hash IS NOT NULL "
            "AND length(provision_request_hash) = 64)",
            name="authorizing_decision_binds_request",
        ),
        CheckConstraint(
            "outcome = 'denied' OR (runtime_kind IS NOT NULL AND daemon_id IS NOT NULL "
            "AND policy_snapshot_id IS NOT NULL)",
            name="authorizing_decision_has_identity_and_snapshot",
        ),
        UniqueConstraint("execution_id", "stage", name="uq_launch_decision_execution_stage"),
        Index("ix_launch_decisions_execution", "execution_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessment_executions.id", ondelete="RESTRICT"), nullable=False
    )
    assessment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    engagement_id: Mapped[str] = mapped_column(String(36), nullable=False)
    target_id: Mapped[str] = mapped_column(String(36), nullable=False)
    run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    stage: Mapped[str] = mapped_column(String(16), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    reason_codes_json: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    execution_class: Mapped[str] = mapped_column(String(16), nullable=False)
    adapter_id: Mapped[str] = mapped_column(String(128), nullable=False)
    adapter_version: Mapped[str] = mapped_column(String(64), nullable=False)
    network_mode: Mapped[str] = mapped_column(String(24), nullable=False)
    # NULL only on a denial (an execution can lack a runtime identity); never when authorizing.
    runtime_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    daemon_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    deployment_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    controls_manifest_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    boot_id: Mapped[str] = mapped_column(String(64), nullable=False)
    engagement_permitted_classes_json: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    policy_snapshot_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    pinned_target_set_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pins_valid_until_boot_ns: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    lifetime_deadline_boot_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    authority_valid_until_boot_ns: Mapped[int] = mapped_column(BigInteger, nullable=False)
    hostname_scope_basis: Mapped[str] = mapped_column(String(32), nullable=False)
    provision_request_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    envelope_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resource_requirements_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Fence-stage only (migration 0023).
    provision_decision_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    provision_receipt_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    final_spec_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reaper_intent_ack_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decided_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class ExecutionLaunchArtifactModel(Base):
    __tablename__ = "execution_launch_artifacts"
    __table_args__ = (
        CheckConstraint(
            "kind IN ('provision_request', 'provision_record', 'provision_receipt', "
            "'final_spec', 'launch_record')",
            name="valid_artifact_kind",
        ),
        CheckConstraint("length(sha256) = 64", name="artifact_sha256_length"),
        CheckConstraint("length(canonical_json) <= 65536", name="artifact_bounded_size"),
        CheckConstraint("json_valid(canonical_json)", name="artifact_is_json"),
        UniqueConstraint("execution_id", "kind", name="uq_launch_artifact_execution_kind"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessment_executions.id", ondelete="RESTRICT"), nullable=False
    )
    assessment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    engagement_id: Mapped[str] = mapped_column(String(36), nullable=False)
    target_id: Mapped[str] = mapped_column(String(36), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    canonical_json: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    boot_id: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    signer_key_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


__all__: list[Any] = ["ExecutionLaunchArtifactModel", "ExecutionLaunchDecisionModel"]
