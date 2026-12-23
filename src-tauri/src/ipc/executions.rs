//! Narrowly scoped Tauri IPC commands and typed DTOs for Executions, Findings & Evidence.
//!
//! Security boundary:
//! - Delegates exclusively to `BackendApiClient` over the closed loopback endpoint allowlist.
//! - Keeps `CYBERSENTINEL_API_TOKEN` strictly inside Rust.
//! - Rejects unknown request fields (`deny_unknown_fields`) and arbitrary URLs/methods/flags.

use crate::backend::assessments::PolicyOutcome;
use crate::backend::client::BackendApiClient;
use crate::backend::engagements::ValidatedUuid;
use crate::backend::executions::{
    BackendEvidencePayload, BackendExecutionAdapterListPayload,
    BackendExecutionAdapterReadinessPayload, BackendExecutionCancelPayload,
    BackendExecutionCreatePayload, BackendExecutionPayload, BackendExecutionPreparePayload,
    BackendFindingPayload, CleanupStatus, ExecutionStatus, FindingSeverity, RuntimeKind,
    DEFAULT_EXECUTION_EVIDENCE_LIMIT, DEFAULT_EXECUTION_FINDINGS_LIMIT,
    MAX_EXECUTION_EVIDENCE_LIMIT, MAX_EXECUTION_FINDINGS_LIMIT, MAX_EXECUTION_PAGE_OFFSET,
};
use crate::ipc::commands::{IpcError, IpcErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

// ---------------------------------------------------------------------------
// Request DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareExecutionRequest {
    pub assessment_id: String,
    pub tool_id: String,
    pub tool_version: String,
    #[serde(default)]
    pub tool_config: Option<Value>,
    #[serde(default)]
    pub timeout_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetExecutionRequest {
    pub execution_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListExecutionItemsRequest {
    pub execution_id: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelExecutionRequest {
    pub execution_id: String,
    #[serde(default)]
    pub reason: Option<String>,
}

// ---------------------------------------------------------------------------
// Response DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionDto {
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
    pub run_id: Option<String>,
    pub tool_slot_index: Option<u32>,
    pub runtime_kind: Option<RuntimeKind>,
    pub daemon_id: Option<String>,
}

impl From<BackendExecutionPayload> for ExecutionDto {
    fn from(v: BackendExecutionPayload) -> Self {
        Self {
            id: v.id,
            assessment_id: v.assessment_id,
            engagement_id: v.engagement_id,
            target_id: v.target_id,
            attempt_number: v.attempt_number,
            checkpoint_a_snapshot_id: v.checkpoint_a_snapshot_id,
            checkpoint_b_snapshot_id: v.checkpoint_b_snapshot_id,
            checkpoint_b_outcome: v.checkpoint_b_outcome,
            checkpoint_b_reason_codes: v.checkpoint_b_reason_codes,
            allows_execution: v.allows_execution,
            tool_id: v.tool_id,
            tool_version: v.tool_version,
            tool_image_digest: v.tool_image_digest,
            tool_config: v.tool_config,
            status: v.status,
            worker_id: v.worker_id,
            container_id: v.container_id,
            exit_code: v.exit_code,
            cleanup_status: v.cleanup_status,
            timeout_seconds: v.timeout_seconds,
            cancellation_requested_at: v.cancellation_requested_at,
            cancellation_reason: v.cancellation_reason,
            started_at: v.started_at,
            finished_at: v.finished_at,
            created_at: v.created_at,
            updated_at: v.updated_at,
            run_id: v.run_id,
            tool_slot_index: v.tool_slot_index,
            runtime_kind: v.runtime_kind,
            daemon_id: v.daemon_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareExecutionResponse {
    pub checkpoint_outcome: PolicyOutcome,
    pub checkpoint_snapshot_id: Option<String>,
    pub reason_codes: Vec<String>,
    pub explanation: String,
    pub queued_for_future_worker: bool,
    pub allows_runtime_launch: bool,
    pub execution: Option<ExecutionDto>,
}

impl From<BackendExecutionPreparePayload> for PrepareExecutionResponse {
    fn from(v: BackendExecutionPreparePayload) -> Self {
        Self {
            checkpoint_outcome: v.checkpoint_outcome,
            checkpoint_snapshot_id: v.checkpoint_snapshot_id,
            reason_codes: v.reason_codes,
            explanation: v.explanation,
            queued_for_future_worker: v.queued_for_future_worker,
            allows_runtime_launch: v.allows_runtime_launch,
            execution: v.execution.map(ExecutionDto::from),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingDto {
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

impl From<BackendFindingPayload> for FindingDto {
    fn from(v: BackendFindingPayload) -> Self {
        Self {
            id: v.id,
            stable_key: v.stable_key,
            execution_id: v.execution_id,
            assessment_id: v.assessment_id,
            engagement_id: v.engagement_id,
            target_id: v.target_id,
            scanner_id: v.scanner_id,
            scanner_version: v.scanner_version,
            title: v.title,
            description: v.description,
            severity: v.severity,
            affected_asset: v.affected_asset,
            is_simulated: v.is_simulated,
            evidence_id: v.evidence_id,
            metadata: v.metadata,
            created_at: v.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingListResponse {
    pub items: Vec<FindingDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceDto {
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

impl From<BackendEvidencePayload> for EvidenceDto {
    fn from(v: BackendEvidencePayload) -> Self {
        Self {
            id: v.id,
            execution_id: v.execution_id,
            assessment_id: v.assessment_id,
            engagement_id: v.engagement_id,
            artifact_kind: v.artifact_kind,
            content_type: v.content_type,
            size_bytes: v.size_bytes,
            hash_algorithm: v.hash_algorithm,
            sha256_digest: v.sha256_digest,
            created_at: v.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceListResponse {
    pub items: Vec<EvidenceDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

// ---------------------------------------------------------------------------
// Testable Resolvers & Tauri Commands
// ---------------------------------------------------------------------------

pub async fn resolve_prepare_execution(
    client: &BackendApiClient,
    request: PrepareExecutionRequest,
) -> Result<PrepareExecutionResponse, IpcError> {
    let assessment_id = ValidatedUuid::parse(&request.assessment_id).map_err(IpcError::from)?;
    let payload = BackendExecutionCreatePayload::new(
        request.tool_id,
        request.tool_version,
        request.tool_config,
        request.timeout_seconds,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .prepare_execution(assessment_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(PrepareExecutionResponse::from(resp))
}

pub async fn resolve_get_execution(
    client: &BackendApiClient,
    request: GetExecutionRequest,
) -> Result<ExecutionDto, IpcError> {
    let execution_id = ValidatedUuid::parse(&request.execution_id).map_err(IpcError::from)?;
    let resp = client
        .get_execution(execution_id)
        .await
        .map_err(IpcError::from)?;
    Ok(ExecutionDto::from(resp))
}

pub async fn resolve_list_execution_findings(
    client: &BackendApiClient,
    request: ListExecutionItemsRequest,
) -> Result<FindingListResponse, IpcError> {
    let execution_id = ValidatedUuid::parse(&request.execution_id).map_err(IpcError::from)?;
    let limit = request.limit.unwrap_or(DEFAULT_EXECUTION_FINDINGS_LIMIT);
    let offset = request.offset.unwrap_or(0);
    if !(1..=MAX_EXECUTION_FINDINGS_LIMIT).contains(&limit) || offset > MAX_EXECUTION_PAGE_OFFSET {
        return Err(IpcError {
            code: IpcErrorCode::InvalidRequest,
            message: "Invalid findings pagination parameters.".to_string(),
        });
    }
    let resp = client
        .list_execution_findings(execution_id, limit, offset)
        .await
        .map_err(IpcError::from)?;
    Ok(FindingListResponse {
        items: resp.items.into_iter().map(FindingDto::from).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_list_execution_evidence(
    client: &BackendApiClient,
    request: ListExecutionItemsRequest,
) -> Result<EvidenceListResponse, IpcError> {
    let execution_id = ValidatedUuid::parse(&request.execution_id).map_err(IpcError::from)?;
    let limit = request.limit.unwrap_or(DEFAULT_EXECUTION_EVIDENCE_LIMIT);
    let offset = request.offset.unwrap_or(0);
    if !(1..=MAX_EXECUTION_EVIDENCE_LIMIT).contains(&limit) || offset > MAX_EXECUTION_PAGE_OFFSET {
        return Err(IpcError {
            code: IpcErrorCode::InvalidRequest,
            message: "Invalid evidence pagination parameters.".to_string(),
        });
    }
    let resp = client
        .list_execution_evidence(execution_id, limit, offset)
        .await
        .map_err(IpcError::from)?;
    Ok(EvidenceListResponse {
        items: resp.items.into_iter().map(EvidenceDto::from).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_cancel_execution(
    client: &BackendApiClient,
    request: CancelExecutionRequest,
) -> Result<ExecutionDto, IpcError> {
    let execution_id = ValidatedUuid::parse(&request.execution_id).map_err(IpcError::from)?;
    let payload = BackendExecutionCancelPayload::new(request.reason).map_err(IpcError::from)?;
    let resp = client
        .cancel_execution(execution_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(ExecutionDto::from(resp))
}

#[tauri::command]
pub async fn prepare_execution(
    client: State<'_, BackendApiClient>,
    request: PrepareExecutionRequest,
) -> Result<PrepareExecutionResponse, IpcError> {
    resolve_prepare_execution(client.inner(), request).await
}

#[tauri::command]
pub async fn get_execution(
    client: State<'_, BackendApiClient>,
    request: GetExecutionRequest,
) -> Result<ExecutionDto, IpcError> {
    resolve_get_execution(client.inner(), request).await
}

#[tauri::command]
pub async fn list_execution_findings(
    client: State<'_, BackendApiClient>,
    request: ListExecutionItemsRequest,
) -> Result<FindingListResponse, IpcError> {
    resolve_list_execution_findings(client.inner(), request).await
}

#[tauri::command]
pub async fn list_execution_evidence(
    client: State<'_, BackendApiClient>,
    request: ListExecutionItemsRequest,
) -> Result<EvidenceListResponse, IpcError> {
    resolve_list_execution_evidence(client.inner(), request).await
}

#[tauri::command]
pub async fn cancel_execution(
    client: State<'_, BackendApiClient>,
    request: CancelExecutionRequest,
) -> Result<ExecutionDto, IpcError> {
    resolve_cancel_execution(client.inner(), request).await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionAdapterReadinessDto {
    pub tool_id: String,
    pub tool_version: String,
    pub display_name: String,
    pub pinned_commit_sha: Option<String>,
    pub supported_target_types: Vec<String>,
    pub requires_llm_broker: bool,
    pub requires_temporal_sidecar: bool,
    pub requires_source_mount_ro: bool,
    pub network_mode: String,
    pub output_formats: Vec<String>,
    pub is_simulated: bool,
    pub default_timeout_seconds: u32,
    pub max_timeout_seconds: u32,
    pub ready: bool,
    pub readiness_reason_code: String,
    pub readiness_detail: String,
}

impl From<BackendExecutionAdapterReadinessPayload> for ExecutionAdapterReadinessDto {
    fn from(v: BackendExecutionAdapterReadinessPayload) -> Self {
        Self {
            tool_id: v.tool_id,
            tool_version: v.tool_version,
            display_name: v.display_name,
            pinned_commit_sha: v.pinned_commit_sha,
            supported_target_types: v.supported_target_types,
            requires_llm_broker: v.requires_llm_broker,
            requires_temporal_sidecar: v.requires_temporal_sidecar,
            requires_source_mount_ro: v.requires_source_mount_ro,
            network_mode: v.network_mode,
            output_formats: v.output_formats,
            is_simulated: v.is_simulated,
            default_timeout_seconds: v.default_timeout_seconds,
            max_timeout_seconds: v.max_timeout_seconds,
            ready: v.ready,
            readiness_reason_code: v.readiness_reason_code,
            readiness_detail: v.readiness_detail,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionAdapterListResponse {
    pub items: Vec<ExecutionAdapterReadinessDto>,
    pub builder_isolation_mode: String,
    pub builder_isolation_note: String,
}

impl From<BackendExecutionAdapterListPayload> for ExecutionAdapterListResponse {
    fn from(v: BackendExecutionAdapterListPayload) -> Self {
        Self {
            items: v
                .items
                .into_iter()
                .map(ExecutionAdapterReadinessDto::from)
                .collect(),
            builder_isolation_mode: v.builder_isolation_mode,
            builder_isolation_note: v.builder_isolation_note,
        }
    }
}

#[tauri::command]
pub async fn list_execution_adapters(
    client: State<'_, BackendApiClient>,
) -> Result<ExecutionAdapterListResponse, IpcError> {
    let resp = client
        .list_execution_adapters()
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}
