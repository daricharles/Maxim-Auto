//! Typed backend payloads and validation for Tool Library IPC (Milestone 1).

use crate::backend::client::BackendClientError;
use crate::backend::engagements::ValidatedUuid;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_TOOL_REPO_URL_LEN: usize = 512;
pub const MAX_TOOL_REF_LEN: usize = 128;
pub const MAX_TOOL_NAME_LEN: usize = 160;
pub const MAX_TOOL_DESCRIPTION_LEN: usize = 2000;
pub const MAX_TOOL_NOTES_LEN: usize = 2000;
pub const MAX_TOOLS_PAGE_LIMIT: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolReadinessStatus {
    Imported,
    Analyzing,
    AnalysisCompleted,
    ConfigurationRequired,
    PreparingEnvironment,
    ValidatingEnvironment,
    Ready,
    NeedsAttention,
    Failed,
    Disabled,
    Removed,
}

impl ToolReadinessStatus {
    pub const fn as_query_value(self) -> &'static str {
        match self {
            Self::Imported => "imported",
            Self::Analyzing => "analyzing",
            Self::AnalysisCompleted => "analysis_completed",
            Self::ConfigurationRequired => "configuration_required",
            Self::PreparingEnvironment => "preparing_environment",
            Self::ValidatingEnvironment => "validating_environment",
            Self::Ready => "ready",
            Self::NeedsAttention => "needs_attention",
            Self::Failed => "failed",
            Self::Disabled => "disabled",
            Self::Removed => "removed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateImportStrategy {
    Reject,
    Reuse,
    NewVersion,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendToolImportPayload {
    pub repository_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_ref: Option<String>,
    pub duplicate_strategy: DuplicateImportStrategy,
    pub run_async: bool,
}

impl BackendToolImportPayload {
    pub fn validate(
        repository_url: String,
        requested_ref: Option<String>,
        duplicate_strategy: Option<DuplicateImportStrategy>,
        run_async: Option<bool>,
    ) -> Result<Self, BackendClientError> {
        let url = repository_url.trim().to_string();
        if url.is_empty() || url.len() > MAX_TOOL_REPO_URL_LEN || !url.starts_with("https://") {
            return Err(BackendClientError::InvalidRequest);
        }
        if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(BackendClientError::InvalidRequest);
        }
        let cleaned_ref = match requested_ref {
            Some(r) => {
                let t = r.trim().to_string();
                if t.is_empty() {
                    None
                } else if t.len() > MAX_TOOL_REF_LEN || t.starts_with('-') || t.contains("..") {
                    return Err(BackendClientError::InvalidRequest);
                } else {
                    Some(t)
                }
            }
            None => None,
        };
        Ok(Self {
            repository_url: url,
            requested_ref: cleaned_ref,
            duplicate_strategy: duplicate_strategy.unwrap_or(DuplicateImportStrategy::Reject),
            run_async: run_async.unwrap_or(true),
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendToolMetadataUpdatePayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marked_for_manual_review: Option<bool>,
}

impl BackendToolMetadataUpdatePayload {
    pub fn validate(
        display_name: Option<String>,
        description: Option<String>,
        operator_notes: Option<String>,
        marked_for_manual_review: Option<bool>,
    ) -> Result<Self, BackendClientError> {
        if display_name.is_none()
            && description.is_none()
            && operator_notes.is_none()
            && marked_for_manual_review.is_none()
        {
            return Err(BackendClientError::InvalidRequest);
        }
        let cleaned_name = match display_name {
            Some(v) => {
                let t = v.trim().to_string();
                if t.is_empty() || t.len() > MAX_TOOL_NAME_LEN {
                    return Err(BackendClientError::InvalidRequest);
                }
                Some(t)
            }
            None => None,
        };
        let cleaned_desc = match description {
            Some(v) => {
                let t = v.trim().to_string();
                if t.len() > MAX_TOOL_DESCRIPTION_LEN {
                    return Err(BackendClientError::InvalidRequest);
                }
                Some(t)
            }
            None => None,
        };
        let cleaned_notes = match operator_notes {
            Some(v) => {
                let t = v.trim().to_string();
                if t.len() > MAX_TOOL_NOTES_LEN {
                    return Err(BackendClientError::InvalidRequest);
                }
                Some(t)
            }
            None => None,
        };
        Ok(Self {
            display_name: cleaned_name,
            description: cleaned_desc,
            operator_notes: cleaned_notes,
            marked_for_manual_review,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolsListQuery {
    pub status: Option<ToolReadinessStatus>,
    pub include_removed: bool,
    pub limit: u32,
    pub offset: u32,
}

impl ToolsListQuery {
    pub fn validate(
        status: Option<ToolReadinessStatus>,
        include_removed: Option<bool>,
        limit: Option<u32>,
        offset: Option<u32>,
    ) -> Result<Self, BackendClientError> {
        let resolved_limit = limit.unwrap_or(50);
        if resolved_limit == 0 || resolved_limit > MAX_TOOLS_PAGE_LIMIT {
            return Err(BackendClientError::InvalidRequest);
        }
        Ok(Self {
            status,
            include_removed: include_removed.unwrap_or(false),
            limit: resolved_limit,
            offset: offset.unwrap_or(0),
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct BackendToolManualOverridesPayload {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub operator_notes: Option<String>,
    pub marked_for_manual_review: bool,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct BackendToolProfilePayload {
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
    pub manual_overrides: BackendToolManualOverridesPayload,
    pub imported_at: Option<String>,
    pub analyzed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub disabled_at: Option<String>,
    pub removed_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct BackendToolProfileListPayload {
    pub items: Vec<BackendToolProfilePayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

pub fn validate_tool_profile_payload(
    payload: BackendToolProfilePayload,
) -> Result<BackendToolProfilePayload, BackendClientError> {
    ValidatedUuid::parse(&payload.id)
        .map_err(|_| BackendClientError::InvalidResponse("invalid tool id".to_string()))?;
    if payload.is_executable {
        return Err(BackendClientError::InvalidResponse(
            "milestone 1 tool profile must not report is_executable=true".to_string(),
        ));
    }
    if !payload.canonical_repo_url.starts_with("https://") {
        return Err(BackendClientError::InvalidResponse(
            "tool canonical_repo_url must use https".to_string(),
        ));
    }
    Ok(payload)
}

pub fn validate_tool_profile_list_payload(
    payload: BackendToolProfileListPayload,
) -> Result<BackendToolProfileListPayload, BackendClientError> {
    let mut validated = Vec::with_capacity(payload.items.len());
    for item in payload.items {
        validated.push(validate_tool_profile_payload(item)?);
    }
    Ok(BackendToolProfileListPayload {
        items: validated,
        total: payload.total,
        limit: payload.limit,
        offset: payload.offset,
    })
}
