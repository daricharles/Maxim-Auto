//! Narrowly scoped Tauri IPC commands and typed DTOs for Executions, Findings & Evidence.
//!
//! Security boundary:
//! - Delegates exclusively to `BackendApiClient` over the closed loopback endpoint allowlist.
//! - Keeps `CYBERSENTINEL_API_TOKEN` strictly inside Rust.
//! - Rejects unknown request fields (`deny_unknown_fields`) and arbitrary URLs/methods/flags.

use crate::backend::assessments::PolicyOutcome;
use crate::backend::client::{
    BackendApiClient, BackendClientError, BackendReportDestinationPayload,
    BackendReportExportPayload,
};
use crate::backend::engagements::ValidatedUuid;
use crate::backend::executions::{
    BackendEvidenceIntegrityPayload, BackendEvidencePayload, BackendExecutionAdapterListPayload,
    BackendExecutionAdapterReadinessPayload, BackendExecutionCancelPayload,
    BackendExecutionCreatePayload, BackendExecutionLogsPayload, BackendExecutionPayload,
    BackendExecutionPreparePayload, BackendFindingPayload, BackendLogStreamPayload, CleanupStatus,
    ExecutionStatus, FindingSeverity, RuntimeKind, DEFAULT_EXECUTION_EVIDENCE_LIMIT,
    DEFAULT_EXECUTION_FINDINGS_LIMIT, MAX_EXECUTION_EVIDENCE_LIMIT, MAX_EXECUTION_FINDINGS_LIMIT,
    MAX_EXECUTION_PAGE_OFFSET,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RealLaunchRequest {
    pub execution_id: String,
}

// ---------------------------------------------------------------------------
// Response DTOs
// ---------------------------------------------------------------------------

/// The execution the backend accepted for launch and the status it reported.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RealLaunchDto {
    pub execution_id: String,
    pub status: String,
}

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
    /// Recorded, backend-derived class (`simulation` / `real` / `unclassified`), if reported.
    pub execution_class: Option<String>,
    pub network_mode: Option<String>,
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
            execution_class: v.execution_class,
            network_mode: v.network_mode,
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

pub async fn resolve_request_real_launch(
    client: &BackendApiClient,
    request: RealLaunchRequest,
) -> Result<RealLaunchDto, IpcError> {
    let execution_id = ValidatedUuid::parse(&request.execution_id).map_err(IpcError::from)?;
    let resp = client
        .request_real_launch(execution_id)
        .await
        .map_err(IpcError::from)?;
    Ok(RealLaunchDto {
        execution_id: resp.execution_id,
        status: resp.status,
    })
}

#[tauri::command]
pub async fn request_real_launch(
    client: State<'_, BackendApiClient>,
    request: RealLaunchRequest,
) -> Result<RealLaunchDto, IpcError> {
    resolve_request_real_launch(client.inner(), request).await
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

// ---------------------------------------------------------------------------
// Results: executions by assessment, findings by assessment, logs, integrity, report
// ---------------------------------------------------------------------------

pub const DEFAULT_ASSESSMENT_EXECUTIONS_LIMIT: u32 = 50;
pub const MAX_ASSESSMENT_EXECUTIONS_LIMIT: u32 = 100;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssessmentResultsRequest {
    pub assessment_id: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssessmentIdRequest {
    pub assessment_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyEvidenceRequest {
    pub execution_id: String,
    pub evidence_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionListResponse {
    pub items: Vec<ExecutionDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogStreamDto {
    pub kind: String,
    pub evidence_id: String,
    pub size_bytes: u64,
    pub sha256_digest: String,
    pub integrity_verified: bool,
    pub truncated: bool,
    pub content: Option<String>,
}

impl From<BackendLogStreamPayload> for LogStreamDto {
    fn from(v: BackendLogStreamPayload) -> Self {
        Self {
            kind: v.kind,
            evidence_id: v.evidence_id,
            size_bytes: v.size_bytes,
            sha256_digest: v.sha256_digest,
            integrity_verified: v.integrity_verified,
            truncated: v.truncated,
            content: v.content,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionLogsResponse {
    pub execution_id: String,
    pub streams: Vec<LogStreamDto>,
}

impl From<BackendExecutionLogsPayload> for ExecutionLogsResponse {
    fn from(v: BackendExecutionLogsPayload) -> Self {
        Self {
            execution_id: v.execution_id,
            streams: v.streams.into_iter().map(LogStreamDto::from).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceIntegrityResponse {
    pub evidence_id: String,
    pub execution_id: String,
    pub sha256_digest: String,
    pub size_bytes: u64,
    pub verified: bool,
    pub detail: String,
}

impl From<BackendEvidenceIntegrityPayload> for EvidenceIntegrityResponse {
    fn from(v: BackendEvidenceIntegrityPayload) -> Self {
        Self {
            evidence_id: v.evidence_id,
            execution_id: v.execution_id,
            sha256_digest: v.sha256_digest,
            size_bytes: v.size_bytes,
            verified: v.verified,
            detail: v.detail,
        }
    }
}

/// The report is returned as backend-built JSON (snake_case keys preserved).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentReportResponse {
    pub report: Value,
}

fn checked_page(
    limit: Option<u32>,
    offset: Option<u32>,
    default: u32,
    max: u32,
) -> Result<(u32, u32), IpcError> {
    let limit = limit.unwrap_or(default);
    let offset = offset.unwrap_or(0);
    if !(1..=max).contains(&limit) || offset > MAX_EXECUTION_PAGE_OFFSET {
        return Err(IpcError {
            code: IpcErrorCode::InvalidRequest,
            message: "Invalid pagination parameters.".to_string(),
        });
    }
    Ok((limit, offset))
}

pub async fn resolve_list_assessment_executions(
    client: &BackendApiClient,
    request: AssessmentResultsRequest,
) -> Result<ExecutionListResponse, IpcError> {
    let id = ValidatedUuid::parse(&request.assessment_id).map_err(IpcError::from)?;
    let (limit, offset) = checked_page(
        request.limit,
        request.offset,
        DEFAULT_ASSESSMENT_EXECUTIONS_LIMIT,
        MAX_ASSESSMENT_EXECUTIONS_LIMIT,
    )?;
    let resp = client
        .list_assessment_executions(id, limit, offset)
        .await
        .map_err(IpcError::from)?;
    Ok(ExecutionListResponse {
        items: resp.items.into_iter().map(ExecutionDto::from).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_list_assessment_findings(
    client: &BackendApiClient,
    request: AssessmentResultsRequest,
) -> Result<FindingListResponse, IpcError> {
    let id = ValidatedUuid::parse(&request.assessment_id).map_err(IpcError::from)?;
    let (limit, offset) = checked_page(
        request.limit,
        request.offset,
        DEFAULT_EXECUTION_FINDINGS_LIMIT,
        MAX_EXECUTION_FINDINGS_LIMIT,
    )?;
    let resp = client
        .list_assessment_findings(id, limit, offset)
        .await
        .map_err(IpcError::from)?;
    Ok(FindingListResponse {
        items: resp.items.into_iter().map(FindingDto::from).collect(),
        total: resp.total,
        limit: resp.limit,
        offset: resp.offset,
    })
}

pub async fn resolve_get_execution_logs(
    client: &BackendApiClient,
    request: GetExecutionRequest,
) -> Result<ExecutionLogsResponse, IpcError> {
    let id = ValidatedUuid::parse(&request.execution_id).map_err(IpcError::from)?;
    let resp = client
        .get_execution_logs(id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_verify_execution_evidence(
    client: &BackendApiClient,
    request: VerifyEvidenceRequest,
) -> Result<EvidenceIntegrityResponse, IpcError> {
    let execution_id = ValidatedUuid::parse(&request.execution_id).map_err(IpcError::from)?;
    let evidence_id = ValidatedUuid::parse(&request.evidence_id).map_err(IpcError::from)?;
    let resp = client
        .verify_execution_evidence(execution_id, evidence_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_get_assessment_report(
    client: &BackendApiClient,
    request: AssessmentIdRequest,
) -> Result<AssessmentReportResponse, IpcError> {
    let id = ValidatedUuid::parse(&request.assessment_id).map_err(IpcError::from)?;
    let resp = client
        .get_assessment_report(id)
        .await
        .map_err(IpcError::from)?;
    Ok(AssessmentReportResponse {
        report: resp.report,
    })
}

#[tauri::command]
pub async fn list_assessment_executions(
    client: State<'_, BackendApiClient>,
    request: AssessmentResultsRequest,
) -> Result<ExecutionListResponse, IpcError> {
    resolve_list_assessment_executions(client.inner(), request).await
}

#[tauri::command]
pub async fn list_assessment_findings(
    client: State<'_, BackendApiClient>,
    request: AssessmentResultsRequest,
) -> Result<FindingListResponse, IpcError> {
    resolve_list_assessment_findings(client.inner(), request).await
}

#[tauri::command]
pub async fn get_execution_logs(
    client: State<'_, BackendApiClient>,
    request: GetExecutionRequest,
) -> Result<ExecutionLogsResponse, IpcError> {
    resolve_get_execution_logs(client.inner(), request).await
}

#[tauri::command]
pub async fn verify_execution_evidence(
    client: State<'_, BackendApiClient>,
    request: VerifyEvidenceRequest,
) -> Result<EvidenceIntegrityResponse, IpcError> {
    resolve_verify_execution_evidence(client.inner(), request).await
}

#[tauri::command]
pub async fn get_assessment_report(
    client: State<'_, BackendApiClient>,
    request: AssessmentIdRequest,
) -> Result<AssessmentReportResponse, IpcError> {
    resolve_get_assessment_report(client.inner(), request).await
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReportDestinationResponse {
    pub configured_directory: Option<String>,
    pub effective_directory: Option<String>,
    pub source: String,
    pub updated_at: Option<String>,
}

impl From<BackendReportDestinationPayload> for ReportDestinationResponse {
    fn from(p: BackendReportDestinationPayload) -> Self {
        Self {
            configured_directory: p.configured_directory,
            effective_directory: p.effective_directory,
            source: p.source,
            updated_at: p.updated_at,
        }
    }
}

/// `directory: None` clears the setting and returns to the Desktop default.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateReportDestinationRequest {
    pub directory: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReportExportResponse {
    pub filename: String,
    pub directory: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub exported_at: String,
    pub schema_version: String,
}

impl From<BackendReportExportPayload> for ReportExportResponse {
    fn from(p: BackendReportExportPayload) -> Self {
        Self {
            filename: p.filename,
            directory: p.directory,
            sha256: p.sha256,
            size_bytes: p.size_bytes,
            exported_at: p.exported_at,
            schema_version: p.schema_version,
        }
    }
}

pub async fn resolve_get_report_destination(
    client: &BackendApiClient,
) -> Result<ReportDestinationResponse, IpcError> {
    let resp = client
        .get_report_destination()
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_update_report_destination(
    client: &BackendApiClient,
    request: UpdateReportDestinationRequest,
) -> Result<ReportDestinationResponse, IpcError> {
    let directory = request
        .directory
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty());
    if directory
        .as_ref()
        .is_some_and(|d| d.len() > 4096 || d.contains('\0'))
    {
        return Err(IpcError::from(BackendClientError::InvalidRequest));
    }
    let resp = client
        .update_report_destination(directory)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_export_assessment_report(
    client: &BackendApiClient,
    request: AssessmentIdRequest,
) -> Result<ReportExportResponse, IpcError> {
    let id = ValidatedUuid::parse(&request.assessment_id).map_err(IpcError::from)?;
    let resp = client
        .export_assessment_report(id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn get_report_destination(
    client: State<'_, BackendApiClient>,
) -> Result<ReportDestinationResponse, IpcError> {
    resolve_get_report_destination(client.inner()).await
}

#[tauri::command]
pub async fn update_report_destination(
    client: State<'_, BackendApiClient>,
    request: UpdateReportDestinationRequest,
) -> Result<ReportDestinationResponse, IpcError> {
    resolve_update_report_destination(client.inner(), request).await
}

#[tauri::command]
pub async fn export_assessment_report(
    client: State<'_, BackendApiClient>,
    request: AssessmentIdRequest,
) -> Result<ReportExportResponse, IpcError> {
    resolve_export_assessment_report(client.inner(), request).await
}

#[cfg(test)]
mod report_export_ipc_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn update_request_rejects_unknown_fields_and_accepts_null() {
        assert!(serde_json::from_value::<UpdateReportDestinationRequest>(
            json!({"directory": "/a", "extra": 1})
        )
        .is_err());
        let r: UpdateReportDestinationRequest =
            serde_json::from_value(json!({"directory": null})).expect("null clears");
        assert_eq!(r.directory, None);
    }

    #[test]
    fn export_response_serializes_camel_case() {
        let r = ReportExportResponse {
            filename: "a.json".into(),
            directory: "/d".into(),
            sha256: "a".repeat(64),
            size_bytes: 3,
            exported_at: "t".into(),
            schema_version: "1.0".into(),
        };
        let v = serde_json::to_value(r).expect("serialize");
        assert!(v.get("sizeBytes").is_some() && v.get("exportedAt").is_some());
        assert!(v.get("size_bytes").is_none());
    }

    #[test]
    fn destination_errors_carry_distinct_codes() {
        let required = IpcError::from(BackendClientError::ReportDestinationRequired);
        let invalid = IpcError::from(BackendClientError::ReportDestinationInvalid);
        assert_eq!(required.code, IpcErrorCode::ReportDestinationRequired);
        assert_eq!(invalid.code, IpcErrorCode::ReportDestinationInvalid);
        let v = serde_json::to_value(required).expect("serialize");
        assert_eq!(v["code"], "report_destination_required");
    }
}

#[cfg(test)]
mod results_request_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn results_requests_reject_unknown_fields_and_use_camel_case() {
        assert!(serde_json::from_value::<AssessmentIdRequest>(
            json!({"assessmentId": "x", "url": "http://evil"})
        )
        .is_err());
        assert!(serde_json::from_value::<VerifyEvidenceRequest>(
            json!({"executionId": "a", "evidenceId": "b", "path": "/etc/passwd"})
        )
        .is_err());
        assert!(serde_json::from_value::<AssessmentResultsRequest>(
            json!({"assessmentId": "x", "limit": 5, "offset": 0})
        )
        .is_ok());
    }

    #[test]
    fn pagination_bounds_are_enforced() {
        assert!(checked_page(None, None, 50, 100).is_ok());
        assert!(checked_page(Some(0), None, 50, 100).is_err());
        assert!(checked_page(Some(101), None, 50, 100).is_err());
        assert!(checked_page(Some(10), Some(MAX_EXECUTION_PAGE_OFFSET + 1), 50, 100).is_err());
    }
}
