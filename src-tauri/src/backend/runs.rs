//! Strictly typed backend payload models for multi-tool AssessmentRuns (Milestone 3).
//!
//! Security properties:
//! - Rejects unknown execution_mode or run status enum values.
//! - Bounds tool slots (1..=8), concurrency (1..=2, sequential=1), and pagination.
//! - Keeps all backend Bearer authentication strictly inside Rust.

use crate::backend::client::BackendClientError;
use crate::backend::engagements::ValidatedUuid;
use crate::backend::executions::{BackendExecutionPayload, BackendFindingPayload};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

pub const MAX_RUN_TOOL_SLOTS: usize = 8;
pub const MAX_RUN_CANCEL_REASON_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunExecutionMode {
    Sequential,
    ControlledParallel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Queued,
    Running,
    Cancelling,
    Completed,
    PartialSuccess,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendToolSlotCreatePayload {
    pub tool_id: String,
    pub tool_version: String,
    pub tool_config: Value,
    pub timeout_seconds: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_environment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_commit_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_model_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendRunCreatePayload {
    pub tool_slots: Vec<BackendToolSlotCreatePayload>,
    pub execution_mode: RunExecutionMode,
    pub max_concurrency: u32,
}

impl BackendRunCreatePayload {
    pub fn new(
        tool_slots: Vec<BackendToolSlotCreatePayload>,
        execution_mode: RunExecutionMode,
        max_concurrency: u32,
    ) -> Result<Self, BackendClientError> {
        if tool_slots.is_empty() || tool_slots.len() > MAX_RUN_TOOL_SLOTS {
            return Err(BackendClientError::InvalidRequest);
        }
        if max_concurrency < 1 || max_concurrency > 2 {
            return Err(BackendClientError::InvalidRequest);
        }
        if execution_mode == RunExecutionMode::Sequential && max_concurrency != 1 {
            return Err(BackendClientError::InvalidRequest);
        }
        for slot in &tool_slots {
            if slot.tool_id.trim().is_empty()
                || slot.tool_id.len() > 128
                || slot.tool_version.trim().is_empty()
                || slot.tool_version.len() > 64
                || slot.timeout_seconds < 1
                || slot.timeout_seconds > 1800
            {
                return Err(BackendClientError::InvalidRequest);
            }
            if !slot.tool_config.is_object() {
                return Err(BackendClientError::InvalidRequest);
            }
        }
        Ok(Self {
            tool_slots,
            execution_mode,
            max_concurrency,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendRunCancelPayload {
    pub reason: String,
}

impl BackendRunCancelPayload {
    pub fn new(reason: String) -> Result<Self, BackendClientError> {
        let trimmed = reason.trim().to_string();
        if trimmed.is_empty() || trimmed.len() > MAX_RUN_CANCEL_REASON_LEN {
            return Err(BackendClientError::InvalidRequest);
        }
        Ok(Self { reason: trimmed })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendRunPayload {
    pub id: String,
    pub assessment_id: String,
    pub engagement_id: String,
    pub target_id: String,
    pub execution_mode: RunExecutionMode,
    pub max_concurrency: u32,
    pub status: RunStatus,
    pub selected_tools: Vec<Value>,
    pub total_children: u32,
    pub completed_children: u32,
    pub failed_children: u32,
    pub cancelled_children: u32,
    pub blocked_children: u32,
    pub cancellation_requested_at: Option<String>,
    pub cancellation_reason: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackendRunDetailPayload {
    pub run: BackendRunPayload,
    pub children: Vec<BackendExecutionPayload>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackendRunListPayload {
    pub items: Vec<BackendRunPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackendRunFindingsPayload {
    pub run_id: String,
    pub items: Vec<BackendFindingPayload>,
    pub total: u64,
    pub overlap_groups: HashMap<String, Vec<String>>,
}

pub fn validate_run_payload(payload: &BackendRunPayload) -> Result<(), BackendClientError> {
    ValidatedUuid::parse(&payload.id)?;
    ValidatedUuid::parse(&payload.assessment_id)?;
    ValidatedUuid::parse(&payload.engagement_id)?;
    ValidatedUuid::parse(&payload.target_id)?;
    Ok(())
}
