//! Narrowly scoped Tauri IPC commands for multi-tool AssessmentRuns (Milestone 3).

use crate::backend::client::BackendApiClient;
use crate::backend::engagements::ValidatedUuid;
use crate::backend::runs::{
    BackendRunCancelPayload, BackendRunCreatePayload, BackendRunDetailPayload,
    BackendRunFindingsPayload, BackendRunListPayload, BackendRunPayload,
    BackendToolSlotCreatePayload, RunExecutionMode, RunStatus,
};
use crate::ipc::commands::{IpcError, IpcErrorCode};
use crate::ipc::executions::{ExecutionDto, FindingDto};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use tauri::State;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolSlotInputDto {
    pub tool_id: String,
    pub tool_version: String,
    #[serde(default)]
    pub tool_config: Option<Value>,
    #[serde(default)]
    pub timeout_seconds: Option<u32>,
    #[serde(default)]
    pub tool_profile_id: Option<String>,
    #[serde(default)]
    pub tool_environment_id: Option<String>,
    #[serde(default)]
    pub tool_commit_sha: Option<String>,
    #[serde(default)]
    pub llm_provider_id: Option<String>,
    #[serde(default)]
    pub llm_model_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAssessmentRunRequest {
    pub assessment_id: String,
    pub tool_slots: Vec<ToolSlotInputDto>,
    #[serde(default)]
    pub execution_mode: Option<RunExecutionMode>,
    #[serde(default)]
    pub max_concurrency: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListAssessmentRunsRequest {
    pub assessment_id: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetAssessmentRunRequest {
    pub run_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelAssessmentRunRequest {
    pub run_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelRunChildExecutionRequest {
    pub run_id: String,
    pub execution_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentRunDto {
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

impl From<BackendRunPayload> for AssessmentRunDto {
    fn from(p: BackendRunPayload) -> Self {
        Self {
            id: p.id,
            assessment_id: p.assessment_id,
            engagement_id: p.engagement_id,
            target_id: p.target_id,
            execution_mode: p.execution_mode,
            max_concurrency: p.max_concurrency,
            status: p.status,
            selected_tools: p.selected_tools,
            total_children: p.total_children,
            completed_children: p.completed_children,
            failed_children: p.failed_children,
            cancelled_children: p.cancelled_children,
            blocked_children: p.blocked_children,
            cancellation_requested_at: p.cancellation_requested_at,
            cancellation_reason: p.cancellation_reason,
            started_at: p.started_at,
            finished_at: p.finished_at,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentRunDetailDto {
    pub run: AssessmentRunDto,
    pub children: Vec<ExecutionDto>,
}

impl From<BackendRunDetailPayload> for AssessmentRunDetailDto {
    fn from(p: BackendRunDetailPayload) -> Self {
        Self {
            run: p.run.into(),
            children: p.children.into_iter().map(ExecutionDto::from).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentRunListDto {
    pub items: Vec<AssessmentRunDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

impl From<BackendRunListPayload> for AssessmentRunListDto {
    fn from(p: BackendRunListPayload) -> Self {
        Self {
            items: p.items.into_iter().map(AssessmentRunDto::from).collect(),
            total: p.total,
            limit: p.limit,
            offset: p.offset,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunFindingsDto {
    pub run_id: String,
    pub items: Vec<FindingDto>,
    pub total: u64,
    pub overlap_groups: HashMap<String, Vec<String>>,
}

impl From<BackendRunFindingsPayload> for RunFindingsDto {
    fn from(p: BackendRunFindingsPayload) -> Self {
        Self {
            run_id: p.run_id,
            items: p.items.into_iter().map(FindingDto::from).collect(),
            total: p.total,
            overlap_groups: p.overlap_groups,
        }
    }
}

fn invalid_req(msg: &str) -> IpcError {
    IpcError {
        code: IpcErrorCode::InvalidRequest,
        message: msg.to_string(),
    }
}

#[tauri::command]
pub async fn create_assessment_run(
    request: CreateAssessmentRunRequest,
    api_client: State<'_, BackendApiClient>,
) -> Result<AssessmentRunDetailDto, IpcError> {
    let assessment_id = ValidatedUuid::parse(&request.assessment_id)
        .map_err(|_| invalid_req("Invalid assessment_id UUID."))?;
    let mut slots = Vec::with_capacity(request.tool_slots.len());
    for s in request.tool_slots {
        slots.push(BackendToolSlotCreatePayload {
            tool_id: s.tool_id.trim().to_string(),
            tool_version: s.tool_version.trim().to_string(),
            tool_config: s
                .tool_config
                .unwrap_or_else(|| Value::Object(serde_json::Map::new())),
            timeout_seconds: s.timeout_seconds.unwrap_or(60),
            tool_profile_id: s.tool_profile_id,
            tool_environment_id: s.tool_environment_id,
            tool_commit_sha: s.tool_commit_sha,
            llm_provider_id: s.llm_provider_id,
            llm_model_id: s.llm_model_id,
        });
    }
    let mode = request.execution_mode.unwrap_or(RunExecutionMode::Sequential);
    let max_conc = request.max_concurrency.unwrap_or(1);
    let payload = BackendRunCreatePayload::new(slots, mode, max_conc)
        .map_err(|_| invalid_req("Invalid multi-tool run configuration."))?;
    let result = api_client
        .create_assessment_run(&assessment_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(result.into())
}

#[tauri::command]
pub async fn list_assessment_runs(
    request: ListAssessmentRunsRequest,
    api_client: State<'_, BackendApiClient>,
) -> Result<AssessmentRunListDto, IpcError> {
    let assessment_id = ValidatedUuid::parse(&request.assessment_id)
        .map_err(|_| invalid_req("Invalid assessment_id UUID."))?;
    let limit = request.limit.unwrap_or(25).clamp(1, 100);
    let offset = request.offset.unwrap_or(0).min(1_000_000);
    let result = api_client
        .list_assessment_runs(&assessment_id, limit, offset)
        .await
        .map_err(IpcError::from)?;
    Ok(result.into())
}

#[tauri::command]
pub async fn get_assessment_run(
    request: GetAssessmentRunRequest,
    api_client: State<'_, BackendApiClient>,
) -> Result<AssessmentRunDetailDto, IpcError> {
    let run_id = ValidatedUuid::parse(&request.run_id)
        .map_err(|_| invalid_req("Invalid run_id UUID."))?;
    let result = api_client
        .get_assessment_run(&run_id)
        .await
        .map_err(IpcError::from)?;
    Ok(result.into())
}

#[tauri::command]
pub async fn cancel_assessment_run(
    request: CancelAssessmentRunRequest,
    api_client: State<'_, BackendApiClient>,
) -> Result<AssessmentRunDetailDto, IpcError> {
    let run_id = ValidatedUuid::parse(&request.run_id)
        .map_err(|_| invalid_req("Invalid run_id UUID."))?;
    let payload = BackendRunCancelPayload::new(request.reason)
        .map_err(|_| invalid_req("Cancellation reason must be non-empty (max 512 chars)."))?;
    let result = api_client
        .cancel_assessment_run(&run_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(result.into())
}

#[tauri::command]
pub async fn cancel_run_child_execution(
    request: CancelRunChildExecutionRequest,
    api_client: State<'_, BackendApiClient>,
) -> Result<AssessmentRunDetailDto, IpcError> {
    let run_id = ValidatedUuid::parse(&request.run_id)
        .map_err(|_| invalid_req("Invalid run_id UUID."))?;
    let execution_id = ValidatedUuid::parse(&request.execution_id)
        .map_err(|_| invalid_req("Invalid execution_id UUID."))?;
    let payload = BackendRunCancelPayload::new(request.reason)
        .map_err(|_| invalid_req("Cancellation reason must be non-empty (max 512 chars)."))?;
    let result = api_client
        .cancel_run_child_execution(&run_id, &execution_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(result.into())
}

#[tauri::command]
pub async fn list_run_findings(
    request: GetAssessmentRunRequest,
    api_client: State<'_, BackendApiClient>,
) -> Result<RunFindingsDto, IpcError> {
    let run_id = ValidatedUuid::parse(&request.run_id)
        .map_err(|_| invalid_req("Invalid run_id UUID."))?;
    let result = api_client
        .list_run_findings(&run_id)
        .await
        .map_err(IpcError::from)?;
    Ok(result.into())
}
