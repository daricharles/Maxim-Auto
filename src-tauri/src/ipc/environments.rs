//! Authenticated Tauri IPC commands for LLM Providers & Tool Environment Prep (Milestone 2).

use crate::backend::client::BackendApiClient;
use crate::backend::engagements::ValidatedUuid;
use crate::backend::environments::{
    BackendLLMHealthCheckPayload, BackendLLMProviderCreatePayload, BackendLLMProviderListPayload,
    BackendLLMProviderPayload, BackendLLMProviderTestPayload, BackendPreparationPlanPayload,
    BackendToolConfigFieldSpecPayload, BackendToolConfigurationPayload,
    BackendToolConfigurationSavePayload, BackendToolEnvironmentListPayload,
    BackendToolEnvironmentPayload, BackendToolEnvironmentPreparePayload,
};
use crate::ipc::commands::IpcError;
use crate::ipc::tools::ToolIdRequest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tauri::State;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateLLMProviderRequest {
    pub name: String,
    pub provider_kind: String,
    pub base_url: String,
    pub default_model: String,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestLLMProviderRequest {
    pub provider_id: String,
    #[serde(default)]
    pub allow_external_probe: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderIdRequest {
    pub provider_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveToolConfigurationRequest {
    pub tool_id: String,
    #[serde(default)]
    pub non_secret_values: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_values: BTreeMap<String, String>,
    #[serde(default)]
    pub llm_provider_id: Option<String>,
    #[serde(default)]
    pub llm_model: Option<String>,
    #[serde(default)]
    pub operator_approved: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareToolEnvironmentRequest {
    pub tool_id: String,
    pub operator_approved: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LLMProviderDto {
    pub id: String,
    pub name: String,
    pub provider_kind: String,
    pub locality: String,
    pub base_url: String,
    pub default_model: String,
    pub credential_configured: bool,
    pub external_consent_required: bool,
    pub is_enabled: bool,
    pub last_health_status: String,
    pub last_health_error: Option<String>,
    pub last_checked_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl From<BackendLLMProviderPayload> for LLMProviderDto {
    fn from(v: BackendLLMProviderPayload) -> Self {
        Self {
            id: v.id,
            name: v.name,
            provider_kind: v.provider_kind,
            locality: v.locality,
            base_url: v.base_url,
            default_model: v.default_model,
            credential_configured: v.credential_configured,
            external_consent_required: v.external_consent_required,
            is_enabled: v.is_enabled,
            last_health_status: v.last_health_status,
            last_health_error: v.last_health_error,
            last_checked_at: v.last_checked_at,
            created_at: v.created_at,
            updated_at: v.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LLMProviderListResponse {
    pub items: Vec<LLMProviderDto>,
}

impl From<BackendLLMProviderListPayload> for LLMProviderListResponse {
    fn from(v: BackendLLMProviderListPayload) -> Self {
        Self {
            items: v.items.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LLMHealthCheckDto {
    pub provider_id: String,
    pub status: String,
    pub detail: String,
    pub available_models: Vec<String>,
    pub checked_at: String,
}

impl From<BackendLLMHealthCheckPayload> for LLMHealthCheckDto {
    fn from(v: BackendLLMHealthCheckPayload) -> Self {
        Self {
            provider_id: v.provider_id,
            status: v.status,
            detail: v.detail,
            available_models: v.available_models,
            checked_at: v.checked_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolConfigFieldSpecDto {
    pub name: String,
    pub required: bool,
    pub is_secret: bool,
    pub default_value: Option<String>,
    pub evidence_path: String,
    pub uncertain: bool,
    pub description: String,
}

impl From<BackendToolConfigFieldSpecPayload> for ToolConfigFieldSpecDto {
    fn from(v: BackendToolConfigFieldSpecPayload) -> Self {
        Self {
            name: v.name,
            required: v.required,
            is_secret: v.is_secret,
            default_value: v.default_value,
            evidence_path: v.evidence_path,
            uncertain: v.uncertain,
            description: v.description,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparationPlanDto {
    pub tool_profile_id: String,
    pub pinned_commit_sha: Option<String>,
    pub compatible: bool,
    pub compatibility_reason: String,
    pub build_method: String,
    pub dockerfile_path: Option<String>,
    pub base_images: Vec<String>,
    pub mutable_dependency_risks: Vec<String>,
    pub blocking_security_findings: Vec<String>,
    pub config_fields: Vec<ToolConfigFieldSpecDto>,
    pub llm_required: bool,
    pub llm_providers_detected: Vec<String>,
    pub builder_isolation_mode: String,
    pub builder_isolation_note: String,
    pub can_prepare: bool,
}

impl From<BackendPreparationPlanPayload> for PreparationPlanDto {
    fn from(v: BackendPreparationPlanPayload) -> Self {
        Self {
            tool_profile_id: v.tool_profile_id,
            pinned_commit_sha: v.pinned_commit_sha,
            compatible: v.compatible,
            compatibility_reason: v.compatibility_reason,
            build_method: v.build_method,
            dockerfile_path: v.dockerfile_path,
            base_images: v.base_images,
            mutable_dependency_risks: v.mutable_dependency_risks,
            blocking_security_findings: v.blocking_security_findings,
            config_fields: v.config_fields.into_iter().map(Into::into).collect(),
            llm_required: v.llm_required,
            llm_providers_detected: v.llm_providers_detected,
            builder_isolation_mode: v.builder_isolation_mode,
            builder_isolation_note: v.builder_isolation_note,
            can_prepare: v.can_prepare,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolConfigurationDto {
    pub id: String,
    pub tool_profile_id: String,
    pub non_secret_values: BTreeMap<String, String>,
    pub secret_fields_configured: Vec<String>,
    pub llm_provider_id: Option<String>,
    pub llm_model: Option<String>,
    pub operator_approved: bool,
    pub approved_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl From<BackendToolConfigurationPayload> for ToolConfigurationDto {
    fn from(v: BackendToolConfigurationPayload) -> Self {
        Self {
            id: v.id,
            tool_profile_id: v.tool_profile_id,
            non_secret_values: v.non_secret_values,
            secret_fields_configured: v.secret_fields_configured,
            llm_provider_id: v.llm_provider_id,
            llm_model: v.llm_model,
            operator_approved: v.operator_approved,
            approved_at: v.approved_at,
            created_at: v.created_at,
            updated_at: v.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolEnvironmentDto {
    pub id: String,
    pub tool_profile_id: String,
    pub pinned_commit_sha: String,
    pub build_method: String,
    pub builder_isolation_mode: String,
    pub status: String,
    pub operator_approved: bool,
    pub base_images: Vec<String>,
    pub mutable_dependency_risks: Vec<String>,
    pub image_ref: Option<String>,
    pub image_digest: Option<String>,
    pub health_check_passed: bool,
    pub health_check_detail: Option<String>,
    pub cleanup_verified: bool,
    pub build_logs_excerpt: Option<String>,
    pub troubleshooting_advice: Option<String>,
    pub error_message: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl From<BackendToolEnvironmentPayload> for ToolEnvironmentDto {
    fn from(v: BackendToolEnvironmentPayload) -> Self {
        Self {
            id: v.id,
            tool_profile_id: v.tool_profile_id,
            pinned_commit_sha: v.pinned_commit_sha,
            build_method: v.build_method,
            builder_isolation_mode: v.builder_isolation_mode,
            status: v.status,
            operator_approved: v.operator_approved,
            base_images: v.base_images,
            mutable_dependency_risks: v.mutable_dependency_risks,
            image_ref: v.image_ref,
            image_digest: v.image_digest,
            health_check_passed: v.health_check_passed,
            health_check_detail: v.health_check_detail,
            cleanup_verified: v.cleanup_verified,
            build_logs_excerpt: v.build_logs_excerpt,
            troubleshooting_advice: v.troubleshooting_advice,
            error_message: v.error_message,
            started_at: v.started_at,
            finished_at: v.finished_at,
            created_at: v.created_at,
            updated_at: v.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolEnvironmentListResponse {
    pub items: Vec<ToolEnvironmentDto>,
}

impl From<BackendToolEnvironmentListPayload> for ToolEnvironmentListResponse {
    fn from(v: BackendToolEnvironmentListPayload) -> Self {
        Self {
            items: v.items.into_iter().map(Into::into).collect(),
        }
    }
}

#[tauri::command]
pub async fn create_llm_provider(
    client: State<'_, BackendApiClient>,
    request: CreateLLMProviderRequest,
) -> Result<LLMProviderDto, IpcError> {
    let payload = BackendLLMProviderCreatePayload::validate(
        request.name,
        request.provider_kind,
        request.base_url,
        request.default_model,
        request.api_key,
    )
    .map_err(IpcError::from)?;
    let resp = client
        .create_llm_provider(&payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn list_llm_providers(
    client: State<'_, BackendApiClient>,
) -> Result<LLMProviderListResponse, IpcError> {
    let resp = client.list_llm_providers().await.map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn test_llm_provider(
    client: State<'_, BackendApiClient>,
    request: TestLLMProviderRequest,
) -> Result<LLMHealthCheckDto, IpcError> {
    let provider_id = ValidatedUuid::parse(&request.provider_id).map_err(IpcError::from)?;
    let payload = BackendLLMProviderTestPayload {
        allow_external_probe: request.allow_external_probe.unwrap_or(false),
    };
    let resp = client
        .test_llm_provider(provider_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn delete_llm_provider(
    client: State<'_, BackendApiClient>,
    request: ProviderIdRequest,
) -> Result<(), IpcError> {
    let provider_id = ValidatedUuid::parse(&request.provider_id).map_err(IpcError::from)?;
    client
        .delete_llm_provider(provider_id)
        .await
        .map_err(IpcError::from)
}

#[tauri::command]
pub async fn get_tool_preparation_plan(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<PreparationPlanDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client
        .get_tool_preparation_plan(tool_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn get_tool_configuration(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<Option<ToolConfigurationDto>, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client
        .get_tool_configuration(tool_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.map(Into::into))
}

#[tauri::command]
pub async fn save_tool_configuration(
    client: State<'_, BackendApiClient>,
    request: SaveToolConfigurationRequest,
) -> Result<ToolConfigurationDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let validated_provider = match request.llm_provider_id {
        Some(ref pid) if !pid.trim().is_empty() => {
            Some(ValidatedUuid::parse(pid).map_err(IpcError::from)?.to_string())
        }
        _ => None,
    };
    let payload = BackendToolConfigurationSavePayload {
        non_secret_values: request.non_secret_values,
        secret_values: request.secret_values,
        llm_provider_id: validated_provider,
        llm_model: request.llm_model,
        operator_approved: request.operator_approved,
    };
    let resp = client
        .save_tool_configuration(tool_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn prepare_tool_environment(
    client: State<'_, BackendApiClient>,
    request: PrepareToolEnvironmentRequest,
) -> Result<ToolEnvironmentDto, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let payload = BackendToolEnvironmentPreparePayload {
        operator_approved: request.operator_approved,
    };
    let resp = client
        .prepare_tool_environment(tool_id, &payload)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[tauri::command]
pub async fn list_tool_environments(
    client: State<'_, BackendApiClient>,
    request: ToolIdRequest,
) -> Result<ToolEnvironmentListResponse, IpcError> {
    let tool_id = ValidatedUuid::parse(&request.tool_id).map_err(IpcError::from)?;
    let resp = client
        .list_tool_environments(tool_id)
        .await
        .map_err(IpcError::from)?;
    Ok(resp.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_provider_kind_and_unknown_fields() {
        let bad_kind = BackendLLMProviderCreatePayload::validate(
            "LM Studio".to_string(),
            "arbitrary_shell".to_string(),
            "http://127.0.0.1:1234/v1".to_string(),
            "local-model".to_string(),
            None,
        );
        assert!(bad_kind.is_err());

        let unknown_json = r#"{"toolId":"11111111-1111-4111-8111-111111111111","operatorApproved":true,"extra":"bad"}"#;
        let parsed: Result<PrepareToolEnvironmentRequest, _> = serde_json::from_str(unknown_json);
        assert!(parsed.is_err());
    }
}
