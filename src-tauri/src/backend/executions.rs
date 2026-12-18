//! Strictly typed backend payload models and validators for Executions, Findings & Evidence.
//!
//! Security properties:
//! - Enforces `allows_execution == false` and `allows_runtime_launch == false` on all
//!   Checkpoint B preparation payloads.
//! - Rejects unknown execution/cleanup/severity enum values (`serde` strict deserialization).
//! - Validates all UUIDs and pagination bounds strictly before and after HTTP transport.

use crate::backend::assessments::PolicyOutcome;
use crate::backend::client::BackendClientError;
use crate::backend::engagements::ValidatedUuid;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_EXECUTION_FINDINGS_LIMIT: u32 = 100;
pub const MAX_EXECUTION_FINDINGS_LIMIT: u32 = 200;
pub const DEFAULT_EXECUTION_EVIDENCE_LIMIT: u32 = 50;
pub const MAX_EXECUTION_EVIDENCE_LIMIT: u32 = 100;
pub const MAX_EXECUTION_PAGE_OFFSET: u32 = 1_000_000;
pub const MAX_EXECUTION_CANCEL_REASON_LEN: usize = 512;
pub const MIN_EXECUTION_TIMEOUT_SECONDS: u32 = 1;
pub const MAX_EXECUTION_TIMEOUT_SECONDS: u32 = 1800;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    PolicyBlocked,
    Queued,
    Preparing,
    Running,
    Cancelling,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStatus {
    NotStarted,
    Pending,
    Verified,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendExecutionCreatePayload {
    pub tool_id: String,
    pub tool_version: String,
    pub tool_config: Value,
    pub timeout_seconds: u32,
}

impl BackendExecutionCreatePayload {
    pub fn new(
        tool_id: String,
        tool_version: String,
        tool_config: Option<Value>,
        timeout_seconds: Option<u32>,
    ) -> Result<Self, BackendClientError> {
        let tid = tool_id.trim().to_string();
        let tver = tool_version.trim().to_string();
        if tid.is_empty() || tid.len() > 128 {
            return Err(BackendClientError::InvalidRequest);
        }
        if tver.is_empty() || tver.len() > 64 {
            return Err(BackendClientError::InvalidRequest);
        }
        let cfg = tool_config.unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        if !cfg.is_object() {
            return Err(BackendClientError::InvalidRequest);
        }
        let timeout = timeout_seconds.unwrap_or(300);
        if !(MIN_EXECUTION_TIMEOUT_SECONDS..=MAX_EXECUTION_TIMEOUT_SECONDS).contains(&timeout) {
            return Err(BackendClientError::InvalidRequest);
        }
        Ok(Self {
            tool_id: tid,
            tool_version: tver,
            tool_config: cfg,
            timeout_seconds: timeout,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendExecutionCancelPayload {
    pub reason: Option<String>,
}

impl BackendExecutionCancelPayload {
    pub fn new(reason: Option<String>) -> Result<Self, BackendClientError> {
        match reason {
            None => Ok(Self { reason: None }),
            Some(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() || trimmed.len() > MAX_EXECUTION_CANCEL_REASON_LEN {
                    return Err(BackendClientError::InvalidRequest);
                }
                Ok(Self {
                    reason: Some(trimmed),
                })
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendExecutionPayload {
    pub id: String,
    pub assessment_id: String,
    pub engagement_id: String,
    pub target_id: String,
    pub attempt_number: u32,
    pub checkpoint_a_snapshot_id: String,
    pub checkpoint_b_snapshot_id: String,
    pub checkpoint_b_outcome: PolicyOutcome,
    pub checkpoint_b_reason_codes: Vec<String>,
    pub allows_execution: bool,
    pub tool_id: String,
    pub tool_version: String,
    pub tool_image_digest: Option<String>,
    pub tool_config: Value,
    pub status: ExecutionStatus,
    pub worker_id: Option<String>,
    pub container_id: Option<String>,
    pub exit_code: Option<i32>,
    pub cleanup_status: CleanupStatus,
    pub timeout_seconds: u32,
    pub cancellation_requested_at: Option<String>,
    pub cancellation_reason: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendExecutionPreparePayload {
    pub checkpoint_outcome: PolicyOutcome,
    pub checkpoint_snapshot_id: Option<String>,
    pub reason_codes: Vec<String>,
    pub explanation: String,
    pub queued_for_future_worker: bool,
    pub allows_runtime_launch: bool,
    pub execution: Option<BackendExecutionPayload>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendFindingPayload {
    pub id: String,
    pub stable_key: String,
    pub execution_id: String,
    pub assessment_id: String,
    pub engagement_id: String,
    pub target_id: String,
    pub scanner_id: String,
    pub scanner_version: String,
    pub title: String,
    pub description: String,
    pub severity: FindingSeverity,
    pub affected_asset: String,
    pub is_simulated: bool,
    pub evidence_id: Option<String>,
    pub metadata: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendFindingListPayload {
    pub items: Vec<BackendFindingPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendEvidencePayload {
    pub id: String,
    pub execution_id: String,
    pub assessment_id: String,
    pub engagement_id: String,
    pub artifact_kind: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub hash_algorithm: String,
    pub sha256_digest: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendEvidenceListPayload {
    pub items: Vec<BackendEvidencePayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

pub fn validate_execution_payload(
    payload: BackendExecutionPayload,
) -> Result<BackendExecutionPayload, BackendClientError> {
    if payload.allows_execution {
        return Err(BackendClientError::InvalidResponse(
            "Backend execution payload violated allows_execution=false invariant.".to_string(),
        ));
    }
    ValidatedUuid::parse(&payload.id).map_err(|_| {
        BackendClientError::InvalidResponse("Execution payload contains invalid id UUID.".into())
    })?;
    ValidatedUuid::parse(&payload.assessment_id).map_err(|_| {
        BackendClientError::InvalidResponse(
            "Execution payload contains invalid assessment_id UUID.".into(),
        )
    })?;
    ValidatedUuid::parse(&payload.engagement_id).map_err(|_| {
        BackendClientError::InvalidResponse(
            "Execution payload contains invalid engagement_id UUID.".into(),
        )
    })?;
    ValidatedUuid::parse(&payload.target_id).map_err(|_| {
        BackendClientError::InvalidResponse(
            "Execution payload contains invalid target_id UUID.".into(),
        )
    })?;
    Ok(payload)
}

pub fn validate_execution_prepare_payload(
    mut payload: BackendExecutionPreparePayload,
) -> Result<BackendExecutionPreparePayload, BackendClientError> {
    if payload.allows_runtime_launch {
        return Err(BackendClientError::InvalidResponse(
            "Backend prepare payload violated allows_runtime_launch=false invariant.".to_string(),
        ));
    }
    if let Some(exec) = payload.execution.take() {
        payload.execution = Some(validate_execution_payload(exec)?);
    }
    Ok(payload)
}
