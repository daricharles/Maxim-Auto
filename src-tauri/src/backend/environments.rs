//! Typed backend payloads for LLM Providers & Tool Environment Preparation (Milestone 2).

use crate::backend::client::BackendClientError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
pub struct BackendLLMProviderCreatePayload {
    pub name: String,
    pub provider_kind: String,
    pub base_url: String,
    pub default_model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
}

impl BackendLLMProviderCreatePayload {
    pub fn validate(
        name: String,
        provider_kind: String,
        base_url: String,
        default_model: String,
        api_key: Option<String>,
    ) -> Result<Self, BackendClientError> {
        let name_t = name.trim().to_string();
        let url_t = base_url.trim().to_string();
        let model_t = default_model.trim().to_string();
        if name_t.is_empty() || url_t.is_empty() || model_t.is_empty() {
            return Err(BackendClientError::InvalidRequest);
        }
        if !matches!(
            provider_kind.as_str(),
            "openai_compatible" | "gemini" | "claude_proxy"
        ) {
            return Err(BackendClientError::InvalidRequest);
        }
        if !(url_t.starts_with("http://") || url_t.starts_with("https://")) {
            return Err(BackendClientError::InvalidRequest);
        }
        Ok(Self {
            name: name_t,
            provider_kind,
            base_url: url_t,
            default_model: model_t,
            api_key: api_key.and_then(|k| {
                let t = k.trim().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            }),
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendLLMProviderTestPayload {
    pub allow_external_probe: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendToolConfigurationSavePayload {
    pub non_secret_values: BTreeMap<String, String>,
    pub secret_values: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_model: Option<String>,
    pub operator_approved: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendToolEnvironmentPreparePayload {
    pub operator_approved: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendLLMProviderPayload {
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

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendLLMProviderListPayload {
    pub items: Vec<BackendLLMProviderPayload>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendLLMHealthCheckPayload {
    pub provider_id: String,
    pub status: String,
    pub detail: String,
    pub available_models: Vec<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendToolConfigFieldSpecPayload {
    pub name: String,
    pub required: bool,
    pub is_secret: bool,
    pub default_value: Option<String>,
    pub evidence_path: String,
    pub uncertain: bool,
    pub description: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendPreparationPlanPayload {
    pub tool_profile_id: String,
    pub pinned_commit_sha: Option<String>,
    pub compatible: bool,
    pub compatibility_reason: String,
    pub build_method: String,
    pub dockerfile_path: Option<String>,
    pub base_images: Vec<String>,
    pub mutable_dependency_risks: Vec<String>,
    pub blocking_security_findings: Vec<String>,
    pub config_fields: Vec<BackendToolConfigFieldSpecPayload>,
    pub llm_required: bool,
    pub llm_providers_detected: Vec<String>,
    pub builder_isolation_mode: String,
    pub builder_isolation_note: String,
    pub can_prepare: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendToolConfigurationPayload {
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

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendToolEnvironmentPayload {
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

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BackendToolEnvironmentListPayload {
    pub items: Vec<BackendToolEnvironmentPayload>,
}

/// Sentinel for `DELETE /api/v1/llm/providers/{id}` (204 No Content).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EmptyAck(pub Value);
