//! Typed backend DTOs, validation, and pagination bounds for Assessments (Phase 3C.3).
//!
//! Security boundaries:
//! - Mirrors Phase 3C.2 FastAPI assessment schemas strictly (`deny_unknown_fields`).
//! - Rejects unknown assessment statuses or policy outcomes during deserialization.
//! - Hard-enforces `allows_execution == false` on every validated backend response.
//! - Never accepts or exposes backend credentials, arbitrary URLs, or execution flags.

use crate::backend::client::BackendClientError;
use crate::backend::engagements::ValidatedUuid;
use serde::{Deserialize, Serialize};

pub const MAX_ASSESSMENT_NAME_LEN: usize = 256;
pub const MAX_ASSESSMENT_DESCRIPTION_LEN: usize = 2000;
pub const MAX_CANCELLATION_REASON_LEN: usize = 512;
pub const DEFAULT_ASSESSMENTS_LIMIT: u32 = 50;
pub const MAX_ASSESSMENTS_LIMIT: u32 = 100;
pub const MAX_ASSESSMENTS_OFFSET: u32 = 1_000_000;

/// Assessment lifecycle statuses matching Phase 3C.1/3C.2 `AssessmentStatus`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentStatus {
    PolicyVerified,
    PolicyDenied,
    PolicyIndeterminate,
    Cancelled,
}

impl AssessmentStatus {
    pub const fn as_query_value(self) -> &'static str {
        match self {
            Self::PolicyVerified => "policy_verified",
            Self::PolicyDenied => "policy_denied",
            Self::PolicyIndeterminate => "policy_indeterminate",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Checkpoint A policy decision outcome matching `PolicyOutcome`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOutcome {
    Allow,
    Deny,
    Indeterminate,
}

fn validate_required_text(raw: &str, max_len: usize) -> Result<String, BackendClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > max_len {
        return Err(BackendClientError::InvalidRequest);
    }
    Ok(trimmed.to_string())
}

fn validate_optional_text(
    raw: Option<&str>,
    max_len: usize,
) -> Result<Option<String>, BackendClientError> {
    match raw {
        None => Ok(None),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.chars().count() > max_len {
                Err(BackendClientError::InvalidRequest)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
    }
}

/// Validated pagination and status filter for `GET /api/v1/engagements/{engagement_id}/assessments`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssessmentsListQuery {
    pub limit: u32,
    pub offset: u32,
    pub status: Option<AssessmentStatus>,
}

impl AssessmentsListQuery {
    pub fn validate(
        limit: Option<u32>,
        offset: Option<u32>,
        status: Option<AssessmentStatus>,
    ) -> Result<Self, BackendClientError> {
        let resolved_limit = limit.unwrap_or(DEFAULT_ASSESSMENTS_LIMIT);
        let resolved_offset = offset.unwrap_or(0);
        if !(1..=MAX_ASSESSMENTS_LIMIT).contains(&resolved_limit)
            || resolved_offset > MAX_ASSESSMENTS_OFFSET
        {
            return Err(BackendClientError::InvalidRequest);
        }
        Ok(Self {
            limit: resolved_limit,
            offset: resolved_offset,
            status,
        })
    }
}

/// Outbound JSON payload for `POST /api/v1/engagements/{engagement_id}/assessments`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendAssessmentCreatePayload {
    pub target_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl BackendAssessmentCreatePayload {
    pub fn new(
        target_id: &str,
        name: &str,
        description: Option<&str>,
    ) -> Result<Self, BackendClientError> {
        let validated_target = ValidatedUuid::parse(target_id)?;
        let cleaned_name = validate_required_text(name, MAX_ASSESSMENT_NAME_LEN)?;
        let cleaned_desc = validate_optional_text(description, MAX_ASSESSMENT_DESCRIPTION_LEN)?;
        Ok(Self {
            target_id: validated_target.as_str().to_string(),
            name: cleaned_name,
            description: cleaned_desc,
        })
    }
}

/// Outbound JSON payload for `POST /api/v1/assessments/{assessment_id}/cancel`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendAssessmentCancelPayload {
    pub reason: String,
}

impl BackendAssessmentCancelPayload {
    pub fn new(reason: &str) -> Result<Self, BackendClientError> {
        let cleaned_reason = validate_required_text(reason, MAX_CANCELLATION_REASON_LEN)?;
        Ok(Self {
            reason: cleaned_reason,
        })
    }
}

/// Strict deserialization of FastAPI `AssessmentRead`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendAssessmentPayload {
    pub id: String,
    pub engagement_id: String,
    pub target_id: String,
    pub name: String,
    pub description: Option<String>,
    pub status: AssessmentStatus,
    pub checkpoint_a_outcome: PolicyOutcome,
    pub checkpoint_a_reason_codes: Vec<String>,
    pub checkpoint_a_snapshot_id: Option<String>,
    pub allows_execution: bool,
    pub cancelled_at: Option<String>,
    pub cancellation_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Strict deserialization of FastAPI `AssessmentListResponse`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendAssessmentListPayload {
    pub items: Vec<BackendAssessmentPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

/// Validate semantic and security invariants of a backend assessment response.
pub fn validate_assessment_payload(
    payload: BackendAssessmentPayload,
    expected_engagement_id: Option<&ValidatedUuid>,
) -> Result<BackendAssessmentPayload, BackendClientError> {
    if payload.allows_execution {
        return Err(BackendClientError::InvalidResponse(
            "backend returned allows_execution=true in Phase 3C".to_string(),
        ));
    }

    ValidatedUuid::parse(&payload.id).map_err(|_| {
        BackendClientError::InvalidResponse("invalid assessment id UUID".to_string())
    })?;
    let parsed_eng = ValidatedUuid::parse(&payload.engagement_id).map_err(|_| {
        BackendClientError::InvalidResponse("invalid assessment engagement_id UUID".to_string())
    })?;
    ValidatedUuid::parse(&payload.target_id).map_err(|_| {
        BackendClientError::InvalidResponse("invalid assessment target_id UUID".to_string())
    })?;

    if let Some(expected) = expected_engagement_id {
        if parsed_eng.as_str() != expected.as_str() {
            return Err(BackendClientError::InvalidResponse(
                "assessment engagement_id does not match requested engagement".to_string(),
            ));
        }
    }

    if let Some(ref snap_id) = payload.checkpoint_a_snapshot_id {
        ValidatedUuid::parse(snap_id).map_err(|_| {
            BackendClientError::InvalidResponse("invalid checkpoint_a_snapshot_id UUID".to_string())
        })?;
    }

    if payload.name.trim().is_empty()
        || payload.created_at.trim().is_empty()
        || payload.updated_at.trim().is_empty()
        || payload.checkpoint_a_reason_codes.is_empty()
        || payload
            .checkpoint_a_reason_codes
            .iter()
            .any(|code| code.trim().is_empty())
    {
        return Err(BackendClientError::InvalidResponse(
            "assessment payload contains blank required fields".to_string(),
        ));
    }

    Ok(payload)
}

/// Validate a paginated list of assessments scoped to an engagement.
pub fn validate_assessment_list_payload(
    payload: BackendAssessmentListPayload,
    expected_engagement_id: &ValidatedUuid,
) -> Result<BackendAssessmentListPayload, BackendClientError> {
    if payload.limit == 0 || payload.limit > MAX_ASSESSMENTS_LIMIT {
        return Err(BackendClientError::InvalidResponse(
            "assessment list limit out of bounds".to_string(),
        ));
    }
    let mut validated_items = Vec::with_capacity(payload.items.len());
    for item in payload.items {
        validated_items.push(validate_assessment_payload(
            item,
            Some(expected_engagement_id),
        )?);
    }
    Ok(BackendAssessmentListPayload {
        items: validated_items,
        total: payload.total,
        limit: payload.limit,
        offset: payload.offset,
    })
}
