//! Authenticated Tauri IPC commands for Tool Library & Repository Management (Milestone 1).

use crate::backend::client::BackendApiClient;
use crate::backend::engagements::ValidatedUuid;
use crate::backend::tools::{
    BackendToolImportPayload, BackendToolManualOverridesPayload, BackendToolMetadataUpdatePayload,
    BackendToolProfileListPayload, BackendToolProfilePayload, DuplicateImportStrategy,
    ToolReadinessStatus, ToolsListQuery,
};
use crate::ipc::commands::IpcError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::State;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportToolRepositoryRequest {
    pub repository_url: String,
    #[serde(default)]
    pub requested_ref: Option<String>,
    #[serde(default)]
    pub duplicate_strategy: Option<DuplicateImportStrategy>,
    #[serde(default)]
    pub run_async: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListToolsRequest {
    #[serde(default)]
    pub status: Option<ToolReadinessStatus>,
    #[serde(default)]
    pub include_removed: Option<bool>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolIdRequest {
    pub tool_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateToolMetadataRequest {
    pub tool_id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub operator_notes: Option<String>,
    #[serde(default)]
    pub marked_for_manual_review: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ToolManualOverridesDto {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub operator_notes: Option<String>,
    pub marked_for_manual_review: bool,
    pub updated_at: Option<String>,
}

impl From<BackendToolManualOverridesPayload> for ToolManualOverridesDto {
    fn from(v: BackendToolManualOverridesPayload) -> Self {
        Self {
            display_name: v.display_name,
            description: v.description,
            operator_notes: v.operator_notes,
            marked_for_manual_review: v.marked_for_manual_review,
            updated_at: v.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ToolProfileDto {
    pub id: String,
    pub name: String,
    pub effective_name: String,
    pub description: Option<String>,
    pub effective_description: Option<String>,
    pub canonical_repo_url: String,
    pub original_repo_url: String,
    pub repo_host: String,
    pub repo_owner: String,
    pub repo_name: String,
    pub requested_ref: Option<String>,
    pub pinned_commit_sha: Option<String>,
    pub detected_version: Option<String>,
    pub license_spdx: Option<String>,
    pub status: ToolReadinessStatus,
    pub is_executable: bool,
    pub error_message: Option<String>,
    pub analysis: Value,
    pub manual_overrides: ToolManualOverridesDto,
    pub imported_at: Option<String>,
    pub analyzed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
    pub removed_at: Option<String>,
}

impl From<BackendToolProfilePayload> for ToolProfileDto {
    fn from(v: BackendToolProfilePayload) -> Self {
        Self {
            id: v.id,
            name: v.name,
            effective_name: v.effective_name,
            description: v.description,
            effective_description: v.effective_description,
            canonical_repo_url: v.canonical_repo_url,
            original_repo_url: v.original_repo_url,
            repo_host: v.repo_host,
            repo_owner: v.repo_owner,
            repo_name: v.repo_name,
            requested_ref: v.requested_ref,
            pinned_commit_sha: v.pinned_commit_sha,
            detected_version: v.detected_version,
            license_spdx: v.license_spdx,
            status: v.status,
            is_executable: v.is_executable,
            error_message: v.error_message,
            analysis: v.analysis,
            manual_overrides: v.manual_overrides.into(),
            imported_at: v.imported_at,
            analyzed_at: v.analyzed_at,
            created_at: v.created_at,
            updated_at: v.updated_at,
            disabled_at: v.disabled_at,
            removed_at: v.removed_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ToolProfileListResponse {
    pub items: Vec<ToolProfileDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

impl From<BackendToolProfileListPayload> for ToolProfileListResponse {
    fn from(v: BackendToolProfileListPayload) -> Self {
        Self {
            items: v.items.into_iter().map(Into::into).collect(),
            total: v.total,
            limit: v.limit,
            offset: v.offset,
        }
    }
}

pub async fn resolve_import_tool_repository(
    client: &BackendApiClient,
    request: ImportToolRepositoryRequest,
) -> Result<ToolProfileDto, IpcError> {
    let payload = BackendToolImportPayload::validate(
        request.repository_url,
        request.requested_ref,
        request.duplicate_strategy,
        request.run_async,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .import_tool_repository(&payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_list_tools(
    client: &BackendApiClient,
    request: ListToolsRequest,
) -> Result<ToolProfileListResponse, IpcError> {
    let query = ToolsListQuery::validate(
        request.status,
        request.include_removed,
        request.limit,
        request.offset,
    )
    .map_err(IpcError::from)?;
    let resp = client.list_tools(query).await.map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_get_tool(
    client: &BackendApiClient,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client.get_tool(tool_id).await.map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_update_tool_metadata(
    client: &BackendApiClient,
    request: UpdateToolMetadataRequest,
) -> Result<ToolProfileDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let payload = BackendToolMetadataUpdatePayload::validate(
        request.display_name,
        request.description,
        request.operator_notes,
        request.marked_for_manual_review,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .update_tool_metadata(tool_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_retry_tool_import(
    client: &BackendApiClient,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client
        .retry_tool_import(tool_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_cancel_tool_import(
    client: &BackendApiClient,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client
        .cancel_tool_import(tool_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_disable_tool(
    client: &BackendApiClient,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client
        .disable_tool(tool_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_enable_tool(
    client: &BackendApiClient,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client.enable_tool(tool_id).await.map_err(IpcError::from)?;
    Ok(resp.into())
}

pub async fn resolve_remove_tool(
    client: &BackendApiClient,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client.remove_tool(tool_id).await.map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn import_tool_repository(
    client: State<'_, BackendApiClient>,
    request: ImportToolRepositoryRequest,
) -> Result<ToolProfileDto, IpcError> {
    resolve_import_tool_repository(client.inner(), request).await
}

#[tauri::command]
pub async fn list_tools(
    client: State<'_, BackendApiClient>,
    request: ListToolsRequest,
) -> Result<ToolProfileListResponse, IpcError> {
    resolve_list_tools(client.inner(), request).await
}

#[tauri::command]
pub async fn get_tool(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    resolve_get_tool(client.inner(), request).await
}

#[tauri::command]
pub async fn update_tool_metadata(
    client: State<'_, BackendApiClient>,
    request: UpdateToolMetadataRequest,
) -> Result<ToolProfileDto, IpcError> {
    resolve_update_tool_metadata(client.inner(), request).await
}

#[tauri::command]
pub async fn retry_tool_import(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    resolve_retry_tool_import(client.inner(), request).await
}

#[tauri::command]
pub async fn cancel_tool_import(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    resolve_cancel_tool_import(client.inner(), request).await
}

#[tauri::command]
pub async fn disable_tool(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    resolve_disable_tool(client.inner(), request).await
}

#[tauri::command]
pub async fn enable_tool(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    resolve_enable_tool(client.inner(), request).await
}

#[tauri::command]
pub async fn remove_tool(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<ToolProfileDto, IpcError> {
    resolve_remove_tool(client.inner(), request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_fields_and_non_https_urls() {
        let bad_json = r#"{"repositoryUrl":"https://github.com/org/repo","extra":"nope"}"#;
        let parsed: Result<ImportToolRepositoryRequest, _> = serde_json::from_str(bad_json);
        assert!(parsed.is_err());

        let non_https = BackendToolImportPayload::validate(
            "file:///etc/passwd".to_string(),
            None,
            None,
            None,
        );
        assert!(non_https.is_err());

        let flag_ref = BackendToolImportPayload::validate(
            "https://github.com/org/repo".to_string(),
            Some("--upload-pack=evil".to_string()),
            None,
            None,
        );
        assert!(flag_ref.is_err());
    }

    #[test]
    fn rejects_empty_metadata_update() {
        let empty = BackendToolMetadataUpdatePayload::validate(None, None, None, None);
        assert!(empty.is_err());
    }
}
