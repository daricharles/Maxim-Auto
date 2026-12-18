"""Pydantic schemas for LLM Providers, Tool Configuration, and Environment Prep (Milestone 2)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.domain.environments import (
    BuilderIsolationMode,
    EnvironmentBuildStatus,
    PreparationPlan,
    ToolConfigurationRecord,
    ToolEnvironmentRecord,
)
from app.domain.llm import (
    MAX_BASE_URL_LEN,
    MAX_MODEL_NAME_LEN,
    MAX_PROVIDER_NAME_LEN,
    LLMHealthCheckResult,
    LLMHealthStatus,
    LLMProviderKind,
    LLMProviderLocality,
    LLMProviderRecord,
)


class LLMProviderCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=MAX_PROVIDER_NAME_LEN)
    provider_kind: LLMProviderKind
    base_url: str = Field(..., min_length=1, max_length=MAX_BASE_URL_LEN)
    default_model: str = Field(..., min_length=1, max_length=MAX_MODEL_NAME_LEN)
    api_key: str | None = Field(default=None, max_length=512)


class LLMProviderTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow_external_probe: bool = Field(default=False)


class LLMProviderRead(BaseModel):
    id: str
    name: str
    provider_kind: LLMProviderKind
    locality: LLMProviderLocality
    base_url: str
    default_model: str
    credential_configured: bool
    external_consent_required: bool
    is_enabled: bool
    last_health_status: LLMHealthStatus
    last_health_error: str | None
    last_checked_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, rec: LLMProviderRecord) -> LLMProviderRead:
        return cls(
            id=rec.id,
            name=rec.name,
            provider_kind=rec.provider_kind,
            locality=rec.locality,
            base_url=rec.base_url,
            default_model=rec.default_model,
            credential_configured=rec.credential_configured,
            external_consent_required=rec.external_consent_required,
            is_enabled=rec.is_enabled,
            last_health_status=rec.last_health_status,
            last_health_error=rec.last_health_error,
            last_checked_at=rec.last_checked_at,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )


class LLMProviderListResponse(BaseModel):
    items: list[LLMProviderRead]


class LLMHealthCheckRead(BaseModel):
    provider_id: str
    status: LLMHealthStatus
    detail: str
    available_models: list[str]
    checked_at: datetime

    @classmethod
    def from_domain(cls, res: LLMHealthCheckResult) -> LLMHealthCheckRead:
        return cls(
            provider_id=res.provider_id,
            status=res.status,
            detail=res.detail,
            available_models=list(res.available_models),
            checked_at=res.checked_at,
        )


class ToolConfigFieldSpecRead(BaseModel):
    name: str
    required: bool
    is_secret: bool
    default_value: str | None
    evidence_path: str
    uncertain: bool
    description: str


class PreparationPlanRead(BaseModel):
    tool_profile_id: str
    pinned_commit_sha: str | None
    compatible: bool
    compatibility_reason: str
    build_method: str
    dockerfile_path: str | None
    base_images: list[str]
    mutable_dependency_risks: list[str]
    blocking_security_findings: list[str]
    config_fields: list[ToolConfigFieldSpecRead]
    llm_required: bool
    llm_providers_detected: list[str]
    builder_isolation_mode: BuilderIsolationMode
    builder_isolation_note: str
    can_prepare: bool

    @classmethod
    def from_domain(cls, plan: PreparationPlan) -> PreparationPlanRead:
        return cls(
            tool_profile_id=plan.tool_profile_id,
            pinned_commit_sha=plan.pinned_commit_sha,
            compatible=plan.compatible,
            compatibility_reason=plan.compatibility_reason,
            build_method=plan.build_method,
            dockerfile_path=plan.dockerfile_path,
            base_images=list(plan.base_images),
            mutable_dependency_risks=list(plan.mutable_dependency_risks),
            blocking_security_findings=list(plan.blocking_security_findings),
            config_fields=[
                ToolConfigFieldSpecRead(
                    name=f.name,
                    required=f.required,
                    is_secret=f.is_secret,
                    default_value=f.default_value,
                    evidence_path=f.evidence_path,
                    uncertain=f.uncertain,
                    description=f.description,
                )
                for f in plan.config_fields
            ],
            llm_required=plan.llm_required,
            llm_providers_detected=list(plan.llm_providers_detected),
            builder_isolation_mode=plan.builder_isolation_mode,
            builder_isolation_note=plan.builder_isolation_note,
            can_prepare=plan.can_prepare,
        )


class ToolConfigurationSaveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    non_secret_values: dict[str, str] = Field(default_factory=dict)
    secret_values: dict[str, str] = Field(default_factory=dict)
    llm_provider_id: UUID | None = None
    llm_model: str | None = Field(default=None, max_length=MAX_MODEL_NAME_LEN)
    operator_approved: bool = False


class ToolConfigurationRead(BaseModel):
    id: str
    tool_profile_id: str
    non_secret_values: dict[str, str]
    secret_fields_configured: list[str]
    llm_provider_id: str | None
    llm_model: str | None
    operator_approved: bool
    approved_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, rec: ToolConfigurationRecord) -> ToolConfigurationRead:
        return cls(
            id=rec.id,
            tool_profile_id=rec.tool_profile_id,
            non_secret_values=dict(rec.non_secret_values),
            secret_fields_configured=sorted(rec.secret_field_refs.keys()),
            llm_provider_id=rec.llm_provider_id,
            llm_model=rec.llm_model,
            operator_approved=rec.operator_approved,
            approved_at=rec.approved_at,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )


class ToolEnvironmentPrepareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operator_approved: bool


class ToolEnvironmentRead(BaseModel):
    id: str
    tool_profile_id: str
    pinned_commit_sha: str
    build_method: str
    builder_isolation_mode: BuilderIsolationMode
    status: EnvironmentBuildStatus
    operator_approved: bool
    base_images: list[str]
    mutable_dependency_risks: list[str]
    image_ref: str | None
    image_digest: str | None
    health_check_passed: bool
    health_check_detail: str | None
    cleanup_verified: bool
    build_logs_excerpt: str | None
    troubleshooting_advice: str | None
    error_message: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, rec: ToolEnvironmentRecord) -> ToolEnvironmentRead:
        return cls(
            id=rec.id,
            tool_profile_id=rec.tool_profile_id,
            pinned_commit_sha=rec.pinned_commit_sha,
            build_method=rec.build_method,
            builder_isolation_mode=rec.builder_isolation_mode,
            status=rec.status,
            operator_approved=rec.operator_approved,
            base_images=list(rec.base_images),
            mutable_dependency_risks=list(rec.mutable_dependency_risks),
            image_ref=rec.image_ref,
            image_digest=rec.image_digest,
            health_check_passed=rec.health_check_passed,
            health_check_detail=rec.health_check_detail,
            cleanup_verified=rec.cleanup_verified,
            build_logs_excerpt=rec.build_logs_excerpt,
            troubleshooting_advice=rec.troubleshooting_advice,
            error_message=rec.error_message,
            started_at=rec.started_at,
            finished_at=rec.finished_at,
            created_at=rec.created_at,
            updated_at=rec.updated_at,
        )


class ToolEnvironmentListResponse(BaseModel):
    items: list[ToolEnvironmentRead]
