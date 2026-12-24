//! Narrowly scoped Tauri IPC commands and typed DTOs for Assessments (Phase 3C.3).
//!
//! Security boundary:
//! - Every command delegates exclusively to `BackendApiClient` over the fixed
//!   loopback endpoint allowlist with Rust-internal Bearer authentication.
//! - Accepts strictly typed, `deny_unknown_fields` request structs.
//! - Never accepts arbitrary URLs, HTTP methods, policy outcomes, snapshots, or tokens.
//! - Preserves `allows_execution == false` and rejects unknown statuses/outcomes.

use crate::backend::assessments::{
    AssessmentStatus, AssessmentsListQuery, BackendAssessmentCancelPayload,
    BackendAssessmentCreatePayload, BackendAssessmentPayload, PolicyOutcome,
};
use crate::backend::client::BackendApiClient;
use crate::backend::engagements::ValidatedUuid;
use crate::ipc::commands::IpcError;
use serde::{Deserialize, Serialize};
use tauri::State;

// ---------------------------------------------------------------------------
// Assessment IPC Request DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAssessmentRequest {
    pub engagement_id: String,
    pub target_id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListAssessmentsRequest {
    pub engagement_id: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
    #[serde(default)]
    pub status: Option<AssessmentStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetAssessmentRequest {
    pub assessment_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelAssessmentRequest {
    pub assessment_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteAssessmentRequest {
    pub assessment_id: String,
}

// ---------------------------------------------------------------------------
// Assessment IPC Response DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentDto {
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

impl From<BackendAssessmentPayload> for AssessmentDto {
    fn from(value: BackendAssessmentPayload) -> Self {
        Self {
            id: value.id,
            engagement_id: value.engagement_id,
            target_id: value.target_id,
            name: value.name,
            description: value.description,
            status: value.status,
            checkpoint_a_outcome: value.checkpoint_a_outcome,
            checkpoint_a_reason_codes: value.checkpoint_a_reason_codes,
            checkpoint_a_snapshot_id: value.checkpoint_a_snapshot_id,
            allows_execution: value.allows_execution,
            cancelled_at: value.cancelled_at,
            cancellation_reason: value.cancellation_reason,
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentListResponse {
    pub items: Vec<AssessmentDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

// ---------------------------------------------------------------------------
// Core Testable Resolvers
// ---------------------------------------------------------------------------

pub async fn resolve_create_assessment(
    client: &BackendApiClient,
    request: CreateAssessmentRequest,
) -> Result<AssessmentDto, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let payload = BackendAssessmentCreatePayload::new(
        &request.target_id,
        &request.name,
        request.description.as_deref(),
    )
    .map_err(IpcError::from)?;
    let resp = client
        .create_assessment(engagement_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(AssessmentDto::from(resp))
}

pub async fn resolve_list_assessments(
    client: &BackendApiClient,
    request: ListAssessmentsRequest,
) -> Result<AssessmentListResponse, IpcError> {
    let engagement_id = ValidatedUuid::parse(&request.engagement_id).map_err(IpcError::from)?;
    let query = AssessmentsListQuery::validate(request.limit, request.offset, request.status)
        .map_err(IpcError::from)?;
    let resp = client
        .list_assessments(engagement_id, query)
        .await
        .map_err(IpcError::from)?;
    Ok(AssessmentListResponse {
        items: resp.items.into_iter().map(AssessmentDto::from).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_get_assessment(
    client: &BackendApiClient,
    request: GetAssessmentRequest,
) -> Result<AssessmentDto, IpcError> {
    let assessment_id = ValidatedUuid::parse(&request.assessment_id).map_err(IpcError::from)?;
    let resp = client
        .get_assessment(assessment_id)
        .await
        .map_err(IpcError::from)?;
    Ok(AssessmentDto::from(resp))
}

pub async fn resolve_cancel_assessment(
    client: &BackendApiClient,
    request: CancelAssessmentRequest,
) -> Result<AssessmentDto, IpcError> {
    let assessment_id = ValidatedUuid::parse(&request.assessment_id).map_err(IpcError::from)?;
    let payload = BackendAssessmentCancelPayload::new(&request.reason).map_err(IpcError::from)?;
    let resp = client
        .cancel_assessment(assessment_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(AssessmentDto::from(resp))
}

pub async fn resolve_delete_assessment(
    client: &BackendApiClient,
    request: DeleteAssessmentRequest,
) -> Result<(), IpcError> {
    let assessment_id = ValidatedUuid::parse(&request.assessment_id).map_err(IpcError::from)?;
    client
        .delete_assessment(assessment_id)
        .await
        .map_err(IpcError::from)
}

// ---------------------------------------------------------------------------
// Tauri IPC Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn create_assessment(
    request: CreateAssessmentRequest,
    client: State<'_, BackendApiClient>,
) -> Result<AssessmentDto, IpcError> {
    resolve_create_assessment(client.inner(), request).await
}

#[tauri::command]
pub async fn list_assessments(
    request: ListAssessmentsRequest,
    client: State<'_, BackendApiClient>,
) -> Result<AssessmentListResponse, IpcError> {
    resolve_list_assessments(client.inner(), request).await
}

#[tauri::command]
pub async fn get_assessment(
    request: GetAssessmentRequest,
    client: State<'_, BackendApiClient>,
) -> Result<AssessmentDto, IpcError> {
    resolve_get_assessment(client.inner(), request).await
}

#[tauri::command]
pub async fn cancel_assessment(
    request: CancelAssessmentRequest,
    client: State<'_, BackendApiClient>,
) -> Result<AssessmentDto, IpcError> {
    resolve_cancel_assessment(client.inner(), request).await
}

#[tauri::command]
pub async fn delete_assessment(
    request: DeleteAssessmentRequest,
    client: State<'_, BackendApiClient>,
) -> Result<(), IpcError> {
    resolve_delete_assessment(client.inner(), request).await
}
