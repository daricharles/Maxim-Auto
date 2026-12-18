//! Typed, loopback-only asynchronous HTTP client for Rust-to-FastAPI communication.
//!
//! Security properties:
//! - Only targets fixed loopback endpoints (`http://127.0.0.1:<managed_port>/api/v1/...`)
//!   enumerated by the closed `BackendEndpoint` enum. Never accepts arbitrary URLs,
//!   hosts, ports, HTTP methods, or headers from callers.
//! - Atomically obtains `(port, optional_token)` from `BackendManager` under a single
//!   mutex acquisition (never holding the lock during HTTP I/O) and attaches
//!   `Authorization: Bearer <token>` strictly inside Rust when an endpoint requires auth.
//! - Disables proxies (`no_proxy`) and redirects (`Policy::none`) so credentials or
//!   loopback calls can never be redirected or forwarded outside `127.0.0.1`.
//! - Enforces bounded connect/request timeouts and bounded streaming response sizes.
//! - Returns sanitized, structured errors without leaking tokens or raw response bodies.

use crate::backend::assessments::{
    validate_assessment_list_payload, validate_assessment_payload, AssessmentsListQuery,
    BackendAssessmentCancelPayload, BackendAssessmentCreatePayload, BackendAssessmentListPayload,
    BackendAssessmentPayload,
};
use crate::backend::config::{ApiToken, LOOPBACK_HOST};
use crate::backend::engagements::{
    validate_authorization_list_payload, validate_authorization_payload,
    validate_engagement_list_payload, validate_engagement_payload,
    validate_policy_settings_payload, validate_target_list_payload, validate_target_payload,
    BackendAuthorizationCreatePayload, BackendAuthorizationListPayload,
    BackendAuthorizationPayload, BackendAuthorizationUpdatePayload, BackendEngagementCreatePayload,
    BackendEngagementListPayload, BackendEngagementPayload,
    BackendEngagementPolicySettingsPayload, BackendEngagementPolicySettingsUpdatePayload,
    BackendEngagementUpdatePayload, BackendTargetCreatePayload, BackendTargetListPayload,
    BackendTargetPayload, BackendTargetUpdatePayload, EngagementsListQuery, PaginationQuery,
    ValidatedUuid, MAX_LIST_RESPONSE_BYTES, MAX_MUTATION_REQUEST_BYTES,
};
use crate::backend::environments::{
    BackendLLMHealthCheckPayload, BackendLLMProviderCreatePayload, BackendLLMProviderListPayload,
    BackendLLMProviderPayload, BackendLLMProviderTestPayload, BackendPreparationPlanPayload,
    BackendToolConfigurationPayload, BackendToolConfigurationSavePayload,
    BackendToolEnvironmentListPayload, BackendToolEnvironmentPayload,
    BackendToolEnvironmentPreparePayload,
};
use crate::backend::executions::{
    validate_execution_payload, validate_execution_prepare_payload, BackendEvidenceListPayload,
    BackendExecutionCancelPayload, BackendExecutionCreatePayload, BackendExecutionPayload,
    BackendExecutionPreparePayload, BackendFindingListPayload,
};
use crate::backend::runs::{
    validate_run_payload, BackendRunCancelPayload, BackendRunCreatePayload,
    BackendRunDetailPayload, BackendRunFindingsPayload, BackendRunListPayload,
};
use crate::backend::tools::{
    validate_tool_profile_list_payload, validate_tool_profile_payload, BackendToolImportPayload,
    BackendToolMetadataUpdatePayload, BackendToolProfileListPayload, BackendToolProfilePayload,
    ToolsListQuery,
};
use crate::backend::log_lifecycle;
use crate::backend::manager::{ActiveBackendConnection, BackendManager, BackendState};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// Default maximum response size accepted from the local backend (256 KiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum serialized request body size sent by the Rust client (4 KiB).
pub const MAX_REQUEST_BYTES: usize = 4 * 1024;

/// Default page size for read-only Activity Log audit-event queries.
pub const DEFAULT_AUDIT_EVENTS_LIMIT: u32 = 25;

/// Upper bound on audit events returned in a single IPC call.
pub const MAX_AUDIT_EVENTS_LIMIT: u32 = 100;

/// Upper bound on audit-event pagination offset.
pub const MAX_AUDIT_EVENTS_OFFSET: u32 = 1_000_000;

/// Maximum length of an `event_type` filter matching FastAPI validation.
pub const MAX_AUDIT_EVENT_TYPE_LEN: usize = 128;

/// Configuration for `BackendApiClient` timeouts and response-size caps.
#[derive(Debug, Clone)]
pub struct BackendApiClientConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
}

impl Default for BackendApiClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(5),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

/// Closed set of backend endpoints reachable by the Rust API client.
///
/// Prevents generic proxying, arbitrary URL selection, or arbitrary HTTP methods.
/// Every dynamic path segment is restricted to a `ValidatedUuid`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BackendEndpoint {
    Health,
    Ready,
    AuditEventsProbe,
    AuditEvents,
    Preferences,
    Engagements,
    EngagementById {
        engagement_id: ValidatedUuid,
    },
    EngagementPolicySettings {
        engagement_id: ValidatedUuid,
    },
    EngagementTargets {
        engagement_id: ValidatedUuid,
    },
    EngagementTargetById {
        engagement_id: ValidatedUuid,
        target_id: ValidatedUuid,
    },
    EngagementAuthorizations {
        engagement_id: ValidatedUuid,
    },
    EngagementAuthorizationById {
        engagement_id: ValidatedUuid,
        authorization_id: ValidatedUuid,
    },
    EngagementAssessments {
        engagement_id: ValidatedUuid,
    },
    AssessmentById {
        assessment_id: ValidatedUuid,
    },
    AssessmentCancel {
        assessment_id: ValidatedUuid,
    },
    AssessmentExecutions {
        assessment_id: ValidatedUuid,
    },
    ExecutionById {
        execution_id: ValidatedUuid,
    },
    ExecutionFindings {
        execution_id: ValidatedUuid,
    },
    ExecutionEvidence {
        execution_id: ValidatedUuid,
    },
    ExecutionCancel {
        execution_id: ValidatedUuid,
    },
    Tools,
    ToolsImport,
    ToolById {
        tool_id: ValidatedUuid,
    },
    ToolMetadata {
        tool_id: ValidatedUuid,
    },
    ToolRetry {
        tool_id: ValidatedUuid,
    },
    ToolCancel {
        tool_id: ValidatedUuid,
    },
    ToolDisable {
        tool_id: ValidatedUuid,
    },
    ToolEnable {
        tool_id: ValidatedUuid,
    },
    LLMProviders,
    LLMProviderById {
        provider_id: ValidatedUuid,
    },
    LLMProviderTest {
        provider_id: ValidatedUuid,
    },
    ToolPreparationPlan {
        tool_id: ValidatedUuid,
    },
    ToolConfiguration {
        tool_id: ValidatedUuid,
    },
    ToolPrepare {
        tool_id: ValidatedUuid,
    },
    ToolEnvironments {
        tool_id: ValidatedUuid,
    },
    AssessmentRuns {
        assessment_id: ValidatedUuid,
    },
    RunById {
        run_id: ValidatedUuid,
    },
    RunCancel {
        run_id: ValidatedUuid,
    },
    RunChildCancel {
        run_id: ValidatedUuid,
        execution_id: ValidatedUuid,
    },
    RunFindings {
        run_id: ValidatedUuid,
    },
}

impl BackendEndpoint {
    fn path(&self) -> Cow<'static, str> {
        match self {
            Self::Health => Cow::Borrowed("/api/v1/health"),
            Self::Ready => Cow::Borrowed("/api/v1/ready"),
            Self::AuditEventsProbe => Cow::Borrowed("/api/v1/audit/events?limit=1&offset=0"),
            Self::AuditEvents => Cow::Borrowed("/api/v1/audit/events"),
            Self::Preferences => Cow::Borrowed("/api/v1/settings/preferences"),
            Self::Engagements => Cow::Borrowed("/api/v1/engagements"),
            Self::EngagementById { engagement_id } => {
                Cow::Owned(format!("/api/v1/engagements/{engagement_id}"))
            }
            Self::EngagementPolicySettings { engagement_id } => {
                Cow::Owned(format!("/api/v1/engagements/{engagement_id}/policy-settings"))
            }
            Self::EngagementTargets { engagement_id } => {
                Cow::Owned(format!("/api/v1/engagements/{engagement_id}/targets"))
            }
            Self::EngagementTargetById {
                engagement_id,
                target_id,
            } => Cow::Owned(format!(
                "/api/v1/engagements/{engagement_id}/targets/{target_id}"
            )),
            Self::EngagementAuthorizations { engagement_id } => Cow::Owned(format!(
                "/api/v1/engagements/{engagement_id}/authorizations"
            )),
            Self::EngagementAuthorizationById {
                engagement_id,
                authorization_id,
            } => Cow::Owned(format!(
                "/api/v1/engagements/{engagement_id}/authorizations/{authorization_id}"
            )),
            Self::EngagementAssessments { engagement_id } => {
                Cow::Owned(format!("/api/v1/engagements/{engagement_id}/assessments"))
            }
            Self::AssessmentById { assessment_id } => {
                Cow::Owned(format!("/api/v1/assessments/{assessment_id}"))
            }
            Self::AssessmentCancel { assessment_id } => {
                Cow::Owned(format!("/api/v1/assessments/{assessment_id}/cancel"))
            }
            Self::AssessmentExecutions { assessment_id } => {
                Cow::Owned(format!("/api/v1/assessments/{assessment_id}/executions"))
            }
            Self::ExecutionById { execution_id } => {
                Cow::Owned(format!("/api/v1/executions/{execution_id}"))
            }
            Self::ExecutionFindings { execution_id } => {
                Cow::Owned(format!("/api/v1/executions/{execution_id}/findings"))
            }
            Self::ExecutionEvidence { execution_id } => {
                Cow::Owned(format!("/api/v1/executions/{execution_id}/evidence"))
            }
            Self::ExecutionCancel { execution_id } => {
                Cow::Owned(format!("/api/v1/executions/{execution_id}/cancel"))
            }
            Self::Tools => Cow::Borrowed("/api/v1/tools"),
            Self::ToolsImport => Cow::Borrowed("/api/v1/tools/import"),
            Self::ToolById { tool_id } => Cow::Owned(format!("/api/v1/tools/{tool_id}")),
            Self::ToolMetadata { tool_id } => {
                Cow::Owned(format!("/api/v1/tools/{tool_id}/metadata"))
            }
            Self::ToolRetry { tool_id } => Cow::Owned(format!("/api/v1/tools/{tool_id}/retry")),
            Self::ToolCancel { tool_id } => Cow::Owned(format!("/api/v1/tools/{tool_id}/cancel")),
            Self::ToolDisable { tool_id } => Cow::Owned(format!("/api/v1/tools/{tool_id}/disable")),
            Self::ToolEnable { tool_id } => Cow::Owned(format!("/api/v1/tools/{tool_id}/enable")),
            Self::LLMProviders => Cow::Borrowed("/api/v1/llm/providers"),
            Self::LLMProviderById { provider_id } => {
                Cow::Owned(format!("/api/v1/llm/providers/{provider_id}"))
            }
            Self::LLMProviderTest { provider_id } => {
                Cow::Owned(format!("/api/v1/llm/providers/{provider_id}/test"))
            }
            Self::ToolPreparationPlan { tool_id } => {
                Cow::Owned(format!("/api/v1/tools/{tool_id}/preparation-plan"))
            }
            Self::ToolConfiguration { tool_id } => {
                Cow::Owned(format!("/api/v1/tools/{tool_id}/configuration"))
            }
            Self::ToolPrepare { tool_id } => Cow::Owned(format!("/api/v1/tools/{tool_id}/prepare")),
            Self::ToolEnvironments { tool_id } => {
                Cow::Owned(format!("/api/v1/tools/{tool_id}/environments"))
            }
            Self::AssessmentRuns { assessment_id } => {
                Cow::Owned(format!("/api/v1/assessments/{assessment_id}/runs"))
            }
            Self::RunById { run_id } => Cow::Owned(format!("/api/v1/runs/{run_id}")),
            Self::RunCancel { run_id } => Cow::Owned(format!("/api/v1/runs/{run_id}/cancel")),
            Self::RunChildCancel {
                run_id,
                execution_id,
            } => Cow::Owned(format!(
                "/api/v1/runs/{run_id}/executions/{execution_id}/cancel"
            )),
            Self::RunFindings { run_id } => Cow::Owned(format!("/api/v1/runs/{run_id}/findings")),
        }
    }

    /// Static route template used for sanitized lifecycle logging without exposing resource IDs.
    const fn log_route(&self) -> &'static str {
        match self {
            Self::Health => "/api/v1/health",
            Self::Ready => "/api/v1/ready",
            Self::AuditEventsProbe => "/api/v1/audit/events?limit=1&offset=0",
            Self::AuditEvents => "/api/v1/audit/events",
            Self::Preferences => "/api/v1/settings/preferences",
            Self::Engagements => "/api/v1/engagements",
            Self::EngagementById { .. } => "/api/v1/engagements/{engagement_id}",
            Self::EngagementPolicySettings { .. } => {
                "/api/v1/engagements/{engagement_id}/policy-settings"
            }
            Self::EngagementTargets { .. } => "/api/v1/engagements/{engagement_id}/targets",
            Self::EngagementTargetById { .. } => {
                "/api/v1/engagements/{engagement_id}/targets/{target_id}"
            }
            Self::EngagementAuthorizations { .. } => {
                "/api/v1/engagements/{engagement_id}/authorizations"
            }
            Self::EngagementAuthorizationById { .. } => {
                "/api/v1/engagements/{engagement_id}/authorizations/{authorization_id}"
            }
            Self::EngagementAssessments { .. } => "/api/v1/engagements/{engagement_id}/assessments",
            Self::AssessmentById { .. } => "/api/v1/assessments/{assessment_id}",
            Self::AssessmentCancel { .. } => "/api/v1/assessments/{assessment_id}/cancel",
            Self::AssessmentExecutions { .. } => "/api/v1/assessments/{assessment_id}/executions",
            Self::ExecutionById { .. } => "/api/v1/executions/{execution_id}",
            Self::ExecutionFindings { .. } => "/api/v1/executions/{execution_id}/findings",
            Self::ExecutionEvidence { .. } => "/api/v1/executions/{execution_id}/evidence",
            Self::ExecutionCancel { .. } => "/api/v1/executions/{execution_id}/cancel",
            Self::Tools => "/api/v1/tools",
            Self::ToolsImport => "/api/v1/tools/import",
            Self::ToolById { .. } => "/api/v1/tools/{tool_id}",
            Self::ToolMetadata { .. } => "/api/v1/tools/{tool_id}/metadata",
            Self::ToolRetry { .. } => "/api/v1/tools/{tool_id}/retry",
            Self::ToolCancel { .. } => "/api/v1/tools/{tool_id}/cancel",
            Self::ToolDisable { .. } => "/api/v1/tools/{tool_id}/disable",
            Self::ToolEnable { .. } => "/api/v1/tools/{tool_id}/enable",
            Self::LLMProviders => "/api/v1/llm/providers",
            Self::LLMProviderById { .. } => "/api/v1/llm/providers/{provider_id}",
            Self::LLMProviderTest { .. } => "/api/v1/llm/providers/{provider_id}/test",
            Self::ToolPreparationPlan { .. } => "/api/v1/tools/{tool_id}/preparation-plan",
            Self::ToolConfiguration { .. } => "/api/v1/tools/{tool_id}/configuration",
            Self::ToolPrepare { .. } => "/api/v1/tools/{tool_id}/prepare",
            Self::ToolEnvironments { .. } => "/api/v1/tools/{tool_id}/environments",
            Self::AssessmentRuns { .. } => "/api/v1/assessments/{assessment_id}/runs",
            Self::RunById { .. } => "/api/v1/runs/{run_id}",
            Self::RunCancel { .. } => "/api/v1/runs/{run_id}/cancel",
            Self::RunChildCancel { .. } => "/api/v1/runs/{run_id}/executions/{execution_id}/cancel",
            Self::RunFindings { .. } => "/api/v1/runs/{run_id}/findings",
        }
    }

    const fn requires_auth(&self) -> bool {
        match self {
            Self::Health | Self::Ready => false,
            Self::AuditEventsProbe
            | Self::AuditEvents
            | Self::Preferences
            | Self::Engagements
            | Self::EngagementById { .. }
            | Self::EngagementPolicySettings { .. }
            | Self::EngagementTargets { .. }
            | Self::EngagementTargetById { .. }
            | Self::EngagementAuthorizations { .. }
            | Self::EngagementAuthorizationById { .. }
            | Self::EngagementAssessments { .. }
            | Self::AssessmentById { .. }
            | Self::AssessmentCancel { .. }
            | Self::AssessmentExecutions { .. }
            | Self::ExecutionById { .. }
            | Self::ExecutionFindings { .. }
            | Self::ExecutionEvidence { .. }
            | Self::ExecutionCancel { .. }
            | Self::Tools
            | Self::ToolsImport
            | Self::ToolById { .. }
            | Self::ToolMetadata { .. }
            | Self::ToolRetry { .. }
            | Self::ToolCancel { .. }
            | Self::ToolDisable { .. }
            | Self::ToolEnable { .. }
            | Self::LLMProviders
            | Self::LLMProviderById { .. }
            | Self::LLMProviderTest { .. }
            | Self::ToolPreparationPlan { .. }
            | Self::ToolConfiguration { .. }
            | Self::ToolPrepare { .. }
            | Self::ToolEnvironments { .. }
            | Self::AssessmentRuns { .. }
            | Self::RunById { .. }
            | Self::RunCancel { .. }
            | Self::RunChildCancel { .. }
            | Self::RunFindings { .. } => true,
        }
    }

    const fn max_request_bytes(&self) -> usize {
        match self {
            Self::Preferences => MAX_REQUEST_BYTES,
            Self::Engagements
            | Self::EngagementById { .. }
            | Self::EngagementPolicySettings { .. }
            | Self::EngagementTargets { .. }
            | Self::EngagementTargetById { .. }
            | Self::EngagementAuthorizations { .. }
            | Self::EngagementAuthorizationById { .. }
            | Self::EngagementAssessments { .. }
            | Self::AssessmentCancel { .. }
            | Self::AssessmentExecutions { .. }
            | Self::ExecutionCancel { .. }
            | Self::ToolsImport
            | Self::ToolById { .. }
            | Self::ToolMetadata { .. }
            | Self::ToolRetry { .. }
            | Self::ToolCancel { .. }
            | Self::ToolDisable { .. }
            | Self::ToolEnable { .. }
            | Self::LLMProviders
            | Self::LLMProviderById { .. }
            | Self::LLMProviderTest { .. }
            | Self::ToolConfiguration { .. }
            | Self::ToolPrepare { .. }
            | Self::AssessmentRuns { .. }
            | Self::RunCancel { .. }
            | Self::RunChildCancel { .. } => MAX_MUTATION_REQUEST_BYTES,
            Self::Health
            | Self::Ready
            | Self::AuditEventsProbe
            | Self::AuditEvents
            | Self::AssessmentById { .. }
            | Self::ExecutionById { .. }
            | Self::ExecutionFindings { .. }
            | Self::ExecutionEvidence { .. }
            | Self::Tools
            | Self::ToolPreparationPlan { .. }
            | Self::ToolEnvironments { .. }
            | Self::RunById { .. }
            | Self::RunFindings { .. } => 0,
        }
    }

    const fn default_max_response_bytes(&self) -> usize {
        match self {
            Self::Engagements
            | Self::EngagementTargets { .. }
            | Self::EngagementAuthorizations { .. }
            | Self::EngagementAssessments { .. }
            | Self::ExecutionFindings { .. }
            | Self::ExecutionEvidence { .. }
            | Self::Tools
            | Self::ToolById { .. }
            | Self::LLMProviders
            | Self::ToolPreparationPlan { .. }
            | Self::ToolEnvironments { .. } => MAX_LIST_RESPONSE_BYTES,
            _ => DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

/// Normalized audit outcome matching FastAPI `AuditOutcome`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuditOutcome {
    Success,
    Denied,
    Failure,
    Info,
}

/// Typed read-only deserialization of an item from `GET /api/v1/audit/events`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendAuditEventPayload {
    pub id: String,
    pub schema_version: u32,
    pub event_type: String,
    pub actor: String,
    pub source: String,
    pub outcome: AuditOutcome,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub metadata: serde_json::Map<String, serde_json::Value>,
    pub occurred_at: String,
}

/// Typed read-only deserialization of `GET /api/v1/audit/events`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendAuditEventsListPayload {
    pub items: Vec<BackendAuditEventPayload>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

/// Validated query parameters for `GET /api/v1/audit/events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEventsQuery {
    pub limit: u32,
    pub offset: u32,
    pub event_type: Option<String>,
}

impl Default for AuditEventsQuery {
    fn default() -> Self {
        Self {
            limit: DEFAULT_AUDIT_EVENTS_LIMIT,
            offset: 0,
            event_type: None,
        }
    }
}

impl AuditEventsQuery {
    /// Validate pagination bounds and filter characters strictly before sending HTTP I/O.
    pub fn validate(
        limit: Option<u32>,
        offset: Option<u32>,
        event_type: Option<String>,
    ) -> Result<Self, BackendClientError> {
        let resolved_limit = limit.unwrap_or(DEFAULT_AUDIT_EVENTS_LIMIT);
        if resolved_limit == 0 || resolved_limit > MAX_AUDIT_EVENTS_LIMIT {
            return Err(BackendClientError::InvalidRequest);
        }

        let resolved_offset = offset.unwrap_or(0);
        if resolved_offset > MAX_AUDIT_EVENTS_OFFSET {
            return Err(BackendClientError::InvalidRequest);
        }

        let resolved_event_type = match event_type {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    if trimmed.len() > MAX_AUDIT_EVENT_TYPE_LEN
                        || !trimmed.chars().all(|ch| {
                            ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':')
                        })
                    {
                        return Err(BackendClientError::InvalidRequest);
                    }
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };

        Ok(Self {
            limit: resolved_limit,
            offset: resolved_offset,
            event_type: resolved_event_type,
        })
    }
}

/// Strictly validated desktop theme preference shared across Rust IPC and FastAPI.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference {
    System,
    Light,
    Dark,
}

/// Typed deserialization of FastAPI `GET/PUT /api/v1/settings/preferences`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendPreferencesPayload {
    pub theme: ThemePreference,
    pub updated_at: Option<String>,
}

/// Typed request payload for FastAPI `PUT /api/v1/settings/preferences`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BackendPreferencesUpdatePayload {
    theme: ThemePreference,
}

/// Typed deserialization of FastAPI `GET /api/v1/health`.
///
/// Note: `environment` is kept strictly internal to this deserialization struct
/// and is intentionally omitted from frontend-facing `BackendInfoResponse`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendHealthPayload {
    pub status: String,
    pub service: String,
    pub version: String,
    pub environment: String,
    pub timestamp: String,
}

/// Typed deserialization of `checks` inside FastAPI `GET /api/v1/ready`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendReadinessChecks {
    pub database: String,
}

/// Typed deserialization of FastAPI `GET /api/v1/ready`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendReadinessPayload {
    pub status: String,
    pub checks: BackendReadinessChecks,
    pub timestamp: String,
}

/// Internal typed probe for authenticated `GET /api/v1/audit/events?limit=1&offset=0`.
///
/// Used internally and in integration tests to verify authenticated Rust-to-FastAPI
/// Bearer communication without exposing Activity Log UI in Phase 2C.2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendAuditProbePayload {
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

/// Sanitized, structured error taxonomy for Rust-to-FastAPI communication.
///
/// Never includes raw API tokens, authorization headers, or arbitrary raw bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendClientError {
    BackendStarting,
    BackendShuttingDown,
    BackendExitedUnexpectedly { exit_code: Option<i32> },
    BackendUnavailable(String),
    BackendNotReady(BackendReadinessPayload),
    RequestTimeout,
    InvalidRequest,
    NotFound,
    Conflict,
    Unauthorized,
    UnexpectedStatus(u16),
    ResponseTooLarge { max_bytes: usize },
    InvalidResponse(String),
}

impl fmt::Display for BackendClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackendStarting => write!(f, "backend is currently starting"),
            Self::BackendShuttingDown => write!(f, "backend is shutting down"),
            Self::BackendExitedUnexpectedly { exit_code } => {
                write!(f, "backend exited unexpectedly (exit_code={exit_code:?})")
            }
            Self::BackendUnavailable(reason) => write!(f, "backend is unavailable: {reason}"),
            Self::BackendNotReady(payload) => write!(
                f,
                "backend reported not ready (status={}, database={})",
                payload.status, payload.checks.database
            ),
            Self::RequestTimeout => write!(f, "backend request timed out"),
            Self::InvalidRequest => write!(f, "backend rejected invalid request parameters"),
            Self::NotFound => write!(f, "requested backend resource was not found"),
            Self::Conflict => write!(f, "backend rejected conflicting resource state"),
            Self::Unauthorized => write!(f, "backend rejected internal authentication"),
            Self::UnexpectedStatus(status) => {
                write!(f, "backend returned unexpected HTTP status {status}")
            }
            Self::ResponseTooLarge { max_bytes } => {
                write!(
                    f,
                    "backend response exceeded maximum allowed size ({max_bytes} bytes)"
                )
            }
            Self::InvalidResponse(reason) => {
                write!(f, "backend returned an invalid response: {reason}")
            }
        }
    }
}

impl std::error::Error for BackendClientError {}

/// Asynchronous, loopback-only client bound to `BackendManager`.
#[derive(Clone)]
pub struct BackendApiClient {
    manager: Arc<BackendManager>,
    http: reqwest::Client,
    config: BackendApiClientConfig,
}

impl BackendApiClient {
    /// Construct a new `BackendApiClient` with default timeouts and response limits.
    pub fn new(manager: Arc<BackendManager>) -> Result<Self, BackendClientError> {
        Self::with_config(manager, BackendApiClientConfig::default())
    }

    /// Construct a `BackendApiClient` with custom timeout and response-size settings.
    pub fn with_config(
        manager: Arc<BackendManager>,
        config: BackendApiClientConfig,
    ) -> Result<Self, BackendClientError> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .build()
            .map_err(|err| {
                BackendClientError::BackendUnavailable(format!("HTTP client init failed: {err}"))
            })?;

        Ok(Self {
            manager,
            http,
            config,
        })
    }

    /// Inspect current lifecycle state from the underlying `BackendManager`.
    pub fn lifecycle_state(&self) -> BackendState {
        self.manager.snapshot().state
    }

    /// Query `GET /api/v1/health` (unauthenticated public liveness endpoint).
    pub async fn get_health(&self) -> Result<BackendHealthPayload, BackendClientError> {
        let payload: BackendHealthPayload =
            self.execute_get(&BackendEndpoint::Health, false).await?;
        if payload.status != "ok" {
            return Err(BackendClientError::InvalidResponse(
                "unexpected health status field".to_string(),
            ));
        }
        Ok(payload)
    }

    /// Query `GET /api/v1/ready` (unauthenticated public readiness endpoint).
    ///
    /// Strictly accepts only documented readiness status values (`ready` / `not_ready`)
    /// and database check states (`ok` / `unavailable`).
    pub async fn get_readiness(&self) -> Result<BackendReadinessPayload, BackendClientError> {
        let endpoint = BackendEndpoint::Ready;
        let (port, _) = self.resolve_running_target(false)?;
        let url = format!("http://{LOOPBACK_HOST}:{port}{}", endpoint.path());

        let resp = self
            .http
            .get(&url)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| {
                let mapped = self.map_transport_error_with_lifecycle(err);
                log_lifecycle(
                    "WARN",
                    "backend_client_transport_error",
                    serde_json::json!({
                        "endpoint": endpoint.log_route(),
                        "error": mapped.to_string(),
                    }),
                );
                mapped
            })?;

        let status = resp.status().as_u16();
        let bytes = self
            .read_bounded_body(resp, self.effective_max_response_bytes(&endpoint))
            .await?;

        match status {
            200 => {
                let payload = parse_json_payload::<BackendReadinessPayload>(&bytes)?;
                validate_readiness_payload(payload, false)
            }
            503 => {
                if let Ok(payload) = parse_json_payload::<BackendReadinessPayload>(&bytes) {
                    validate_readiness_payload(payload, true)
                } else {
                    log_lifecycle(
                        "WARN",
                        "backend_client_unexpected_status",
                        serde_json::json!({ "endpoint": endpoint.log_route(), "status": 503 }),
                    );
                    Err(BackendClientError::UnexpectedStatus(503))
                }
            }
            401 | 403 => {
                log_lifecycle(
                    "ERROR",
                    "backend_client_unauthorized",
                    serde_json::json!({ "endpoint": endpoint.log_route(), "status": status }),
                );
                Err(BackendClientError::Unauthorized)
            }
            other => {
                log_lifecycle(
                    "WARN",
                    "backend_client_unexpected_status",
                    serde_json::json!({ "endpoint": endpoint.log_route(), "status": other }),
                );
                Err(BackendClientError::UnexpectedStatus(other))
            }
        }
    }

    /// Authenticated internal probe against `GET /api/v1/audit/events?limit=1&offset=0`.
    ///
    /// Exercises Rust-side Bearer token injection using `BackendManager`'s launch token.
    /// Intentionally NOT exposed as a frontend Activity Log IPC command in Phase 2C.2.
    pub async fn probe_authenticated_audit(
        &self,
    ) -> Result<BackendAuditProbePayload, BackendClientError> {
        self.execute_get(&BackendEndpoint::AuditEventsProbe, true)
            .await
    }

    /// Query authenticated, read-only `GET /api/v1/audit/events` with validated pagination/filter.
    pub async fn list_audit_events(
        &self,
        query: AuditEventsQuery,
    ) -> Result<BackendAuditEventsListPayload, BackendClientError> {
        let mut query_pairs: Vec<(&'static str, String)> = vec![
            ("limit", query.limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        if let Some(event_type) = query.event_type {
            query_pairs.push(("event_type", event_type));
        }

        let payload: BackendAuditEventsListPayload = self
            .execute_get_with_query(&BackendEndpoint::AuditEvents, &query_pairs)
            .await?;

        validate_audit_events_payload(payload)
    }

    // -----------------------------------------------------------------------
    // Engagements, Targets, and Authorization Records (Phase 3A.2)
    // -----------------------------------------------------------------------

    /// Create an engagement via authenticated `POST /api/v1/engagements`.
    pub async fn create_engagement(
        &self,
        payload: &BackendEngagementCreatePayload,
    ) -> Result<BackendEngagementPayload, BackendClientError> {
        let endpoint = BackendEndpoint::Engagements;
        let resp: BackendEngagementPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 201)
            .await?;
        validate_engagement_payload(resp)
    }

    /// List engagements via authenticated `GET /api/v1/engagements`.
    pub async fn list_engagements(
        &self,
        query: EngagementsListQuery,
    ) -> Result<BackendEngagementListPayload, BackendClientError> {
        let mut query_pairs: Vec<(&'static str, String)> = vec![
            ("limit", query.limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        if let Some(status) = query.status {
            query_pairs.push(("status", status.as_str().to_string()));
        }
        let resp: BackendEngagementListPayload = self
            .execute_get_with_query(&BackendEndpoint::Engagements, &query_pairs)
            .await?;
        validate_engagement_list_payload(resp)
    }

    /// Fetch a single engagement via authenticated `GET /api/v1/engagements/{engagement_id}`.
    pub async fn get_engagement(
        &self,
        engagement_id: ValidatedUuid,
    ) -> Result<BackendEngagementPayload, BackendClientError> {
        let endpoint = BackendEndpoint::EngagementById { engagement_id };
        let resp: BackendEngagementPayload = self.execute_get(&endpoint, true).await?;
        validate_engagement_payload(resp)
    }

    /// Update an engagement via authenticated `PATCH /api/v1/engagements/{engagement_id}`.
    pub async fn update_engagement(
        &self,
        engagement_id: ValidatedUuid,
        payload: &BackendEngagementUpdatePayload,
    ) -> Result<BackendEngagementPayload, BackendClientError> {
        let endpoint = BackendEndpoint::EngagementById { engagement_id };
        let resp: BackendEngagementPayload = self
            .execute_json_mutation(Method::PATCH, &endpoint, payload, 200)
            .await?;
        validate_engagement_payload(resp)
    }

    /// Create a target under an engagement via authenticated `POST /api/v1/engagements/{engagement_id}/targets`.
    pub async fn create_target(
        &self,
        engagement_id: ValidatedUuid,
        payload: &BackendTargetCreatePayload,
    ) -> Result<BackendTargetPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementTargets { engagement_id };
        let resp: BackendTargetPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 201)
            .await?;
        validate_target_payload(resp, &expected_eng)
    }

    /// List targets owned by an engagement via authenticated `GET /api/v1/engagements/{engagement_id}/targets`.
    pub async fn list_targets(
        &self,
        engagement_id: ValidatedUuid,
        query: PaginationQuery,
    ) -> Result<BackendTargetListPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let query_pairs = [
            ("limit", query.limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        let endpoint = BackendEndpoint::EngagementTargets { engagement_id };
        let resp: BackendTargetListPayload =
            self.execute_get_with_query(&endpoint, &query_pairs).await?;
        validate_target_list_payload(resp, &expected_eng)
    }

    /// Fetch a target via authenticated `GET /api/v1/engagements/{engagement_id}/targets/{target_id}`.
    pub async fn get_target(
        &self,
        engagement_id: ValidatedUuid,
        target_id: ValidatedUuid,
    ) -> Result<BackendTargetPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementTargetById {
            engagement_id,
            target_id,
        };
        let resp: BackendTargetPayload = self.execute_get(&endpoint, true).await?;
        validate_target_payload(resp, &expected_eng)
    }

    /// Update a target via authenticated `PATCH /api/v1/engagements/{engagement_id}/targets/{target_id}`.
    pub async fn update_target(
        &self,
        engagement_id: ValidatedUuid,
        target_id: ValidatedUuid,
        payload: &BackendTargetUpdatePayload,
    ) -> Result<BackendTargetPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementTargetById {
            engagement_id,
            target_id,
        };
        let resp: BackendTargetPayload = self
            .execute_json_mutation(Method::PATCH, &endpoint, payload, 200)
            .await?;
        validate_target_payload(resp, &expected_eng)
    }

    /// Create an authorization record via authenticated `POST /api/v1/engagements/{engagement_id}/authorizations`.
    pub async fn create_authorization(
        &self,
        engagement_id: ValidatedUuid,
        payload: &BackendAuthorizationCreatePayload,
    ) -> Result<BackendAuthorizationPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementAuthorizations { engagement_id };
        let resp: BackendAuthorizationPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 201)
            .await?;
        validate_authorization_payload(resp, &expected_eng)
    }

    /// List authorization records via authenticated `GET /api/v1/engagements/{engagement_id}/authorizations`.
    pub async fn list_authorizations(
        &self,
        engagement_id: ValidatedUuid,
        query: PaginationQuery,
    ) -> Result<BackendAuthorizationListPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let query_pairs = [
            ("limit", query.limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        let endpoint = BackendEndpoint::EngagementAuthorizations { engagement_id };
        let resp: BackendAuthorizationListPayload =
            self.execute_get_with_query(&endpoint, &query_pairs).await?;
        validate_authorization_list_payload(resp, &expected_eng)
    }

    /// Update an authorization record via authenticated `PATCH /api/v1/engagements/{engagement_id}/authorizations/{authorization_id}`.
    pub async fn update_authorization(
        &self,
        engagement_id: ValidatedUuid,
        authorization_id: ValidatedUuid,
        payload: &BackendAuthorizationUpdatePayload,
    ) -> Result<BackendAuthorizationPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementAuthorizationById {
            engagement_id,
            authorization_id,
        };
        let resp: BackendAuthorizationPayload = self
            .execute_json_mutation(Method::PATCH, &endpoint, payload, 200)
            .await?;
        validate_authorization_payload(resp, &expected_eng)
    }

    /// Retrieve engagement policy settings via authenticated `GET /api/v1/engagements/{engagement_id}/policy-settings`.
    pub async fn get_engagement_policy_settings(
        &self,
        engagement_id: ValidatedUuid,
    ) -> Result<BackendEngagementPolicySettingsPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementPolicySettings { engagement_id };
        let resp: BackendEngagementPolicySettingsPayload = self.execute_get(&endpoint, true).await?;
        validate_policy_settings_payload(resp, &expected_eng)
    }

    /// Update engagement policy settings via authenticated `PATCH /api/v1/engagements/{engagement_id}/policy-settings`.
    pub async fn update_engagement_policy_settings(
        &self,
        engagement_id: ValidatedUuid,
        payload: &BackendEngagementPolicySettingsUpdatePayload,
    ) -> Result<BackendEngagementPolicySettingsPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementPolicySettings { engagement_id };
        let resp: BackendEngagementPolicySettingsPayload = self
            .execute_json_mutation(Method::PATCH, &endpoint, payload, 200)
            .await?;
        validate_policy_settings_payload(resp, &expected_eng)
    }

    /// Create a policy-gated assessment via authenticated `POST /api/v1/engagements/{engagement_id}/assessments`.
    pub async fn create_assessment(
        &self,
        engagement_id: ValidatedUuid,
        payload: &BackendAssessmentCreatePayload,
    ) -> Result<BackendAssessmentPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementAssessments { engagement_id };
        let resp: BackendAssessmentPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 201)
            .await?;
        validate_assessment_payload(resp, Some(&expected_eng))
    }

    /// List engagement-scoped assessments via authenticated `GET /api/v1/engagements/{engagement_id}/assessments`.
    pub async fn list_assessments(
        &self,
        engagement_id: ValidatedUuid,
        query: AssessmentsListQuery,
    ) -> Result<BackendAssessmentListPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let mut query_pairs = vec![
            ("limit", query.limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        if let Some(status) = query.status {
            query_pairs.push(("status", status.as_query_value().to_string()));
        }
        let endpoint = BackendEndpoint::EngagementAssessments { engagement_id };
        let resp: BackendAssessmentListPayload =
            self.execute_get_with_query(&endpoint, &query_pairs).await?;
        validate_assessment_list_payload(resp, &expected_eng)
    }

    /// Retrieve a single persisted assessment via authenticated `GET /api/v1/assessments/{assessment_id}`.
    pub async fn get_assessment(
        &self,
        assessment_id: ValidatedUuid,
    ) -> Result<BackendAssessmentPayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentById { assessment_id };
        let resp: BackendAssessmentPayload = self.execute_get(&endpoint, true).await?;
        validate_assessment_payload(resp, None)
    }

    /// Cancel an eligible `POLICY_VERIFIED` assessment via authenticated `POST /api/v1/assessments/{assessment_id}/cancel`.
    pub async fn cancel_assessment(
        &self,
        assessment_id: ValidatedUuid,
        payload: &BackendAssessmentCancelPayload,
    ) -> Result<BackendAssessmentPayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentCancel { assessment_id };
        let resp: BackendAssessmentPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 200)
            .await?;
        validate_assessment_payload(resp, None)
    }

    /// Prepare an approved scanner execution via authenticated `POST /api/v1/assessments/{assessment_id}/executions`.
    pub async fn prepare_execution(
        &self,
        assessment_id: ValidatedUuid,
        payload: &BackendExecutionCreatePayload,
    ) -> Result<BackendExecutionPreparePayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentExecutions { assessment_id };
        let resp: BackendExecutionPreparePayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 201)
            .await?;
        validate_execution_prepare_payload(resp)
    }

    /// Retrieve execution status via authenticated `GET /api/v1/executions/{execution_id}`.
    pub async fn get_execution(
        &self,
        execution_id: ValidatedUuid,
    ) -> Result<BackendExecutionPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ExecutionById { execution_id };
        let resp: BackendExecutionPayload = self.execute_get(&endpoint, true).await?;
        validate_execution_payload(resp)
    }

    /// List structured findings for an execution via authenticated `GET /api/v1/executions/{execution_id}/findings`.
    pub async fn list_execution_findings(
        &self,
        execution_id: ValidatedUuid,
        limit: u32,
        offset: u32,
    ) -> Result<BackendFindingListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ExecutionFindings { execution_id };
        let query_pairs = [
            ("limit", limit.to_string()),
            ("offset", offset.to_string()),
        ];
        self.execute_get_with_query(&endpoint, &query_pairs).await
    }

    /// List evidence metadata for an execution via authenticated `GET /api/v1/executions/{execution_id}/evidence`.
    pub async fn list_execution_evidence(
        &self,
        execution_id: ValidatedUuid,
        limit: u32,
        offset: u32,
    ) -> Result<BackendEvidenceListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ExecutionEvidence { execution_id };
        let query_pairs = [
            ("limit", limit.to_string()),
            ("offset", offset.to_string()),
        ];
        self.execute_get_with_query(&endpoint, &query_pairs).await
    }

    /// Request execution cancellation via authenticated `POST /api/v1/executions/{execution_id}/cancel`.
    pub async fn cancel_execution(
        &self,
        execution_id: ValidatedUuid,
        payload: &BackendExecutionCancelPayload,
    ) -> Result<BackendExecutionPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ExecutionCancel { execution_id };
        let resp: BackendExecutionPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 200)
            .await?;
        validate_execution_payload(resp)
    }

    /// Import a Git tool repository via authenticated `POST /api/v1/tools/import`.
    pub async fn import_tool_repository(
        &self,
        payload: &BackendToolImportPayload,
    ) -> Result<BackendToolProfilePayload, BackendClientError> {
        let resp: BackendToolProfilePayload = self
            .execute_json_mutation(Method::POST, &BackendEndpoint::ToolsImport, payload, 201)
            .await?;
        validate_tool_profile_payload(resp)
    }

    /// List tool profiles via authenticated `GET /api/v1/tools`.
    pub async fn list_tools(
        &self,
        query: ToolsListQuery,
    ) -> Result<BackendToolProfileListPayload, BackendClientError> {
        let mut query_pairs: Vec<(&'static str, String)> = vec![
            ("include_removed", query.include_removed.to_string()),
            ("limit", query.limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        if let Some(status) = query.status {
            query_pairs.push(("status", status.as_query_value().to_string()));
        }
        let resp: BackendToolProfileListPayload = self
            .execute_get_with_query(&BackendEndpoint::Tools, &query_pairs)
            .await?;
        validate_tool_profile_list_payload(resp)
    }

    /// Fetch a single tool profile via authenticated `GET /api/v1/tools/{tool_id}`.
    pub async fn get_tool(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendToolProfilePayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolById { tool_id };
        let resp: BackendToolProfilePayload = self.execute_get(&endpoint, true).await?;
        validate_tool_profile_payload(resp)
    }

    /// Update manual metadata overrides via authenticated `PATCH /api/v1/tools/{tool_id}/metadata`.
    pub async fn update_tool_metadata(
        &self,
        tool_id: ValidatedUuid,
        payload: &BackendToolMetadataUpdatePayload,
    ) -> Result<BackendToolProfilePayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolMetadata { tool_id };
        let resp: BackendToolProfilePayload = self
            .execute_json_mutation(Method::PATCH, &endpoint, payload, 200)
            .await?;
        validate_tool_profile_payload(resp)
    }

    /// Retry a failed tool import via authenticated `POST /api/v1/tools/{tool_id}/retry`.
    pub async fn retry_tool_import(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendToolProfilePayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolRetry { tool_id };
        let empty = serde_json::json!({});
        let resp: BackendToolProfilePayload = self
            .execute_json_mutation(Method::POST, &endpoint, &empty, 200)
            .await?;
        validate_tool_profile_payload(resp)
    }

    /// Cancel an active tool import via authenticated `POST /api/v1/tools/{tool_id}/cancel`.
    pub async fn cancel_tool_import(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendToolProfilePayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolCancel { tool_id };
        let empty = serde_json::json!({});
        let resp: BackendToolProfilePayload = self
            .execute_json_mutation(Method::POST, &endpoint, &empty, 200)
            .await?;
        validate_tool_profile_payload(resp)
    }

    /// Disable a tool via authenticated `POST /api/v1/tools/{tool_id}/disable`.
    pub async fn disable_tool(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendToolProfilePayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolDisable { tool_id };
        let empty = serde_json::json!({});
        let resp: BackendToolProfilePayload = self
            .execute_json_mutation(Method::POST, &endpoint, &empty, 200)
            .await?;
        validate_tool_profile_payload(resp)
    }

    /// Re-enable a disabled tool via authenticated `POST /api/v1/tools/{tool_id}/enable`.
    pub async fn enable_tool(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendToolProfilePayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolEnable { tool_id };
        let empty = serde_json::json!({});
        let resp: BackendToolProfilePayload = self
            .execute_json_mutation(Method::POST, &endpoint, &empty, 200)
            .await?;
        validate_tool_profile_payload(resp)
    }

    /// Soft-remove a tool via authenticated `DELETE /api/v1/tools/{tool_id}`.
    pub async fn remove_tool(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendToolProfilePayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolById { tool_id };
        let empty = serde_json::json!({});
        let resp: BackendToolProfilePayload = self
            .execute_json_mutation(Method::DELETE, &endpoint, &empty, 200)
            .await?;
        validate_tool_profile_payload(resp)
    }

    /// Create an LLM provider via authenticated `POST /api/v1/llm/providers`.
    pub async fn create_llm_provider(
        &self,
        payload: &BackendLLMProviderCreatePayload,
    ) -> Result<BackendLLMProviderPayload, BackendClientError> {
        self.execute_json_mutation(Method::POST, &BackendEndpoint::LLMProviders, payload, 201)
            .await
    }

    /// List LLM providers via authenticated `GET /api/v1/llm/providers`.
    pub async fn list_llm_providers(
        &self,
    ) -> Result<BackendLLMProviderListPayload, BackendClientError> {
        self.execute_get(&BackendEndpoint::LLMProviders, true).await
    }

    /// Test an LLM provider via authenticated `POST /api/v1/llm/providers/{provider_id}/test`.
    pub async fn test_llm_provider(
        &self,
        provider_id: ValidatedUuid,
        payload: &BackendLLMProviderTestPayload,
    ) -> Result<BackendLLMHealthCheckPayload, BackendClientError> {
        let endpoint = BackendEndpoint::LLMProviderTest { provider_id };
        self.execute_json_mutation(Method::POST, &endpoint, payload, 200)
            .await
    }

    /// Delete an LLM provider via authenticated `DELETE /api/v1/llm/providers/{provider_id}`.
    pub async fn delete_llm_provider(
        &self,
        provider_id: ValidatedUuid,
    ) -> Result<(), BackendClientError> {
        let endpoint = BackendEndpoint::LLMProviderById { provider_id };
        let (port, maybe_token) = self.resolve_running_target(endpoint.requires_auth())?;
        let url = format!("http://{LOOPBACK_HOST}:{port}{}", endpoint.path());
        let mut req = self.http.delete(&url).header(ACCEPT, "application/json");
        if let Some(token) = maybe_token {
            req = req.header(AUTHORIZATION, format!("Bearer {}", token.expose_secret()));
        }
        let resp = req
            .send()
            .await
            .map_err(|err| self.map_transport_error_with_lifecycle(err))?;
        let status = resp.status().as_u16();
        if status == 204 {
            return Ok(());
        }
        let bytes = self
            .read_bounded_body(resp, self.effective_max_response_bytes(&endpoint))
            .await?;
        let _: serde_json::Value = handle_json_status(&endpoint, status, 204, &bytes)?;
        Ok(())
    }

    /// Fetch preparation plan via `GET /api/v1/tools/{tool_id}/preparation-plan`.
    pub async fn get_tool_preparation_plan(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendPreparationPlanPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolPreparationPlan { tool_id };
        self.execute_get(&endpoint, true).await
    }

    /// Fetch saved tool configuration via `GET /api/v1/tools/{tool_id}/configuration`.
    pub async fn get_tool_configuration(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<Option<BackendToolConfigurationPayload>, BackendClientError> {
        let endpoint = BackendEndpoint::ToolConfiguration { tool_id };
        self.execute_get(&endpoint, true).await
    }

    /// Save tool configuration via `PUT /api/v1/tools/{tool_id}/configuration`.
    pub async fn save_tool_configuration(
        &self,
        tool_id: ValidatedUuid,
        payload: &BackendToolConfigurationSavePayload,
    ) -> Result<BackendToolConfigurationPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolConfiguration { tool_id };
        self.execute_json_mutation(Method::PUT, &endpoint, payload, 200)
            .await
    }

    /// Trigger approved environment preparation via `POST /api/v1/tools/{tool_id}/prepare`.
    pub async fn prepare_tool_environment(
        &self,
        tool_id: ValidatedUuid,
        payload: &BackendToolEnvironmentPreparePayload,
    ) -> Result<BackendToolEnvironmentPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolPrepare { tool_id };
        self.execute_json_mutation(Method::POST, &endpoint, payload, 201)
            .await
    }

    /// List tool environments via `GET /api/v1/tools/{tool_id}/environments`.
    pub async fn list_tool_environments(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendToolEnvironmentListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolEnvironments { tool_id };
        self.execute_get(&endpoint, true).await
    }

    /// Create and prepare a multi-tool AssessmentRun via `POST /api/v1/assessments/{assessment_id}/runs`.
    pub async fn create_assessment_run(
        &self,
        assessment_id: &ValidatedUuid,
        payload: &BackendRunCreatePayload,
    ) -> Result<BackendRunDetailPayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentRuns {
            assessment_id: assessment_id.clone(),
        };
        let detail: BackendRunDetailPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 201)
            .await?;
        validate_run_payload(&detail.run)?;
        for child in &detail.children {
            validate_execution_payload(child.clone())?;
        }
        Ok(detail)
    }

    /// List multi-tool runs via `GET /api/v1/assessments/{assessment_id}/runs`.
    pub async fn list_assessment_runs(
        &self,
        assessment_id: &ValidatedUuid,
        limit: u32,
        offset: u32,
    ) -> Result<BackendRunListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentRuns {
            assessment_id: assessment_id.clone(),
        };
        let query = vec![("limit", limit.to_string()), ("offset", offset.to_string())];
        let list: BackendRunListPayload = self.execute_get_with_query(&endpoint, &query).await?;
        for item in &list.items {
            validate_run_payload(item)?;
        }
        Ok(list)
    }

    /// Retrieve a multi-tool run and its child executions via `GET /api/v1/runs/{run_id}`.
    pub async fn get_assessment_run(
        &self,
        run_id: &ValidatedUuid,
    ) -> Result<BackendRunDetailPayload, BackendClientError> {
        let endpoint = BackendEndpoint::RunById {
            run_id: run_id.clone(),
        };
        let detail: BackendRunDetailPayload = self.execute_get(&endpoint, true).await?;
        validate_run_payload(&detail.run)?;
        for child in &detail.children {
            validate_execution_payload(child.clone())?;
        }
        Ok(detail)
    }

    /// Emergency Stop for a parent run via `POST /api/v1/runs/{run_id}/cancel`.
    pub async fn cancel_assessment_run(
        &self,
        run_id: &ValidatedUuid,
        payload: &BackendRunCancelPayload,
    ) -> Result<BackendRunDetailPayload, BackendClientError> {
        let endpoint = BackendEndpoint::RunCancel {
            run_id: run_id.clone(),
        };
        let detail: BackendRunDetailPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 200)
            .await?;
        validate_run_payload(&detail.run)?;
        Ok(detail)
    }

    /// Independently cancel one child execution via `POST /api/v1/runs/{run_id}/executions/{execution_id}/cancel`.
    pub async fn cancel_run_child_execution(
        &self,
        run_id: &ValidatedUuid,
        execution_id: &ValidatedUuid,
        payload: &BackendRunCancelPayload,
    ) -> Result<BackendRunDetailPayload, BackendClientError> {
        let endpoint = BackendEndpoint::RunChildCancel {
            run_id: run_id.clone(),
            execution_id: execution_id.clone(),
        };
        let detail: BackendRunDetailPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 200)
            .await?;
        validate_run_payload(&detail.run)?;
        Ok(detail)
    }

    /// List consolidated findings across a run via `GET /api/v1/runs/{run_id}/findings`.
    pub async fn list_run_findings(
        &self,
        run_id: &ValidatedUuid,
    ) -> Result<BackendRunFindingsPayload, BackendClientError> {
        let endpoint = BackendEndpoint::RunFindings {
            run_id: run_id.clone(),
        };
        self.execute_get(&endpoint, true).await
    }

    async fn execute_get_with_query<T: DeserializeOwned>(
        &self,
        endpoint: &BackendEndpoint,
        query_pairs: &[(&'static str, String)],
    ) -> Result<T, BackendClientError> {
        let (port, maybe_token) = self.resolve_running_target(endpoint.requires_auth())?;
        let base_url = format!("http://{LOOPBACK_HOST}:{port}{}", endpoint.path());
        let url = reqwest::Url::parse_with_params(&base_url, query_pairs)
            .map_err(|_| BackendClientError::InvalidRequest)?;

        let mut req = self.http.get(url).header(ACCEPT, "application/json");
        if let Some(token) = maybe_token {
            req = req.header(AUTHORIZATION, format!("Bearer {}", token.expose_secret()));
        }

        let resp = req.send().await.map_err(|err| {
            let mapped = self.map_transport_error_with_lifecycle(err);
            log_lifecycle(
                "WARN",
                "backend_client_transport_error",
                serde_json::json!({
                    "endpoint": endpoint.log_route(),
                    "error": mapped.to_string(),
                }),
            );
            mapped
        })?;

        let status = resp.status().as_u16();
        let bytes = self
            .read_bounded_body(resp, self.effective_max_response_bytes(endpoint))
            .await?;

        handle_json_status(endpoint, status, 200, &bytes)
    }

    /// Query authenticated `GET /api/v1/settings/preferences`.
    pub async fn get_preferences(&self) -> Result<BackendPreferencesPayload, BackendClientError> {
        self.execute_get(&BackendEndpoint::Preferences, true).await
    }

    /// Update authenticated `PUT /api/v1/settings/preferences` with a validated theme value.
    pub async fn update_preferences(
        &self,
        theme: ThemePreference,
    ) -> Result<BackendPreferencesPayload, BackendClientError> {
        let payload = BackendPreferencesUpdatePayload { theme };
        self.execute_json_mutation(Method::PUT, &BackendEndpoint::Preferences, &payload, 200)
            .await
    }

    async fn execute_json_mutation<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: Method,
        endpoint: &BackendEndpoint,
        body: &Req,
        expected_status: u16,
    ) -> Result<Resp, BackendClientError> {
        let serialized =
            serde_json::to_vec(body).map_err(|_| BackendClientError::InvalidRequest)?;
        let max_req = endpoint.max_request_bytes();
        if max_req == 0 || serialized.len() > max_req {
            return Err(BackendClientError::InvalidRequest);
        }

        let (port, maybe_token) = self.resolve_running_target(endpoint.requires_auth())?;
        let url = format!("http://{LOOPBACK_HOST}:{port}{}", endpoint.path());

        let mut req = self
            .http
            .request(method, &url)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .body(serialized);

        if let Some(token) = maybe_token {
            req = req.header(AUTHORIZATION, format!("Bearer {}", token.expose_secret()));
        }

        let resp = req.send().await.map_err(|err| {
            let mapped = self.map_transport_error_with_lifecycle(err);
            log_lifecycle(
                "WARN",
                "backend_client_transport_error",
                serde_json::json!({
                    "endpoint": endpoint.log_route(),
                    "error": mapped.to_string(),
                }),
            );
            mapped
        })?;

        let status = resp.status().as_u16();
        let bytes = self
            .read_bounded_body(resp, self.effective_max_response_bytes(endpoint))
            .await?;

        handle_json_status(endpoint, status, expected_status, &bytes)
    }

    async fn execute_get<T: DeserializeOwned>(
        &self,
        endpoint: &BackendEndpoint,
        include_auth: bool,
    ) -> Result<T, BackendClientError> {
        let needs_auth = include_auth || endpoint.requires_auth();
        let (port, maybe_token) = self.resolve_running_target(needs_auth)?;
        let url = format!("http://{LOOPBACK_HOST}:{port}{}", endpoint.path());

        let mut req = self.http.get(&url).header(ACCEPT, "application/json");
        if let Some(token) = maybe_token {
            req = req.header(AUTHORIZATION, format!("Bearer {}", token.expose_secret()));
        }

        let resp = req.send().await.map_err(|err| {
            let mapped = self.map_transport_error_with_lifecycle(err);
            log_lifecycle(
                "WARN",
                "backend_client_transport_error",
                serde_json::json!({
                    "endpoint": endpoint.log_route(),
                    "error": mapped.to_string(),
                }),
            );
            mapped
        })?;

        let status = resp.status().as_u16();
        let bytes = self
            .read_bounded_body(resp, self.effective_max_response_bytes(endpoint))
            .await?;

        handle_json_status(endpoint, status, 200, &bytes)
    }

    fn effective_max_response_bytes(&self, endpoint: &BackendEndpoint) -> usize {
        if self.config.max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES {
            endpoint.default_max_response_bytes()
        } else {
            self.config.max_response_bytes
        }
    }

    /// Atomically obtain `(port, optional_token)` under a single `BackendManager` lock.
    ///
    /// Guarantees no HTTP call is attempted when the backend is not running and that
    /// port and token always belong to the exact same backend lifecycle generation.
    fn resolve_running_target(
        &self,
        needs_auth: bool,
    ) -> Result<(u16, Option<ApiToken>), BackendClientError> {
        match self.manager.active_connection(needs_auth) {
            ActiveBackendConnection::Running { port, token } => Ok((port, token)),
            ActiveBackendConnection::NotRunning(state) => Err(map_non_running_state(state)),
        }
    }

    /// Map a `reqwest` transport error while rechecking `BackendManager` lifecycle state
    /// so in-flight requests interrupted by shutdown or crash report accurately.
    fn map_transport_error_with_lifecycle(&self, err: reqwest::Error) -> BackendClientError {
        match self.manager.snapshot().state {
            BackendState::Stopping => BackendClientError::BackendShuttingDown,
            BackendState::ExitedUnexpectedly { exit_code } => {
                BackendClientError::BackendExitedUnexpectedly { exit_code }
            }
            BackendState::Stopped => {
                BackendClientError::BackendUnavailable("backend is stopped".to_string())
            }
            _ => map_transport_error(err),
        }
    }

    async fn read_bounded_body(
        &self,
        mut response: reqwest::Response,
        max_bytes: usize,
    ) -> Result<Vec<u8>, BackendClientError> {
        if let Some(content_length) = response.content_length() {
            if content_length > max_bytes as u64 {
                return Err(BackendClientError::ResponseTooLarge { max_bytes });
            }
        }

        let mut buffer = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| self.map_transport_error_with_lifecycle(err))?
        {
            if buffer.len().saturating_add(chunk.len()) > max_bytes {
                return Err(BackendClientError::ResponseTooLarge { max_bytes });
            }
            buffer.extend_from_slice(&chunk);
        }

        Ok(buffer)
    }
}

fn map_non_running_state(state: BackendState) -> BackendClientError {
    match state {
        BackendState::Starting => BackendClientError::BackendStarting,
        BackendState::Stopping => BackendClientError::BackendShuttingDown,
        BackendState::ExitedUnexpectedly { exit_code } => {
            BackendClientError::BackendExitedUnexpectedly { exit_code }
        }
        BackendState::Stopped => {
            BackendClientError::BackendUnavailable("backend is stopped".to_string())
        }
        BackendState::Failed(_) => {
            BackendClientError::BackendUnavailable("backend failed to start".to_string())
        }
        BackendState::Running { .. } => {
            BackendClientError::BackendUnavailable("backend is not active".to_string())
        }
    }
}

fn validate_readiness_payload(
    payload: BackendReadinessPayload,
    from_503: bool,
) -> Result<BackendReadinessPayload, BackendClientError> {
    let valid_db = matches!(payload.checks.database.as_str(), "ok" | "unavailable");
    if !valid_db {
        return Err(BackendClientError::InvalidResponse(
            "unexpected readiness database check value".to_string(),
        ));
    }

    match payload.status.as_str() {
        "ready" if !from_503 && payload.checks.database == "ok" => Ok(payload),
        "ready" if !from_503 => Err(BackendClientError::BackendNotReady(payload)),
        "not_ready" => Err(BackendClientError::BackendNotReady(payload)),
        _ => Err(BackendClientError::InvalidResponse(
            "unexpected readiness status value".to_string(),
        )),
    }
}

fn map_transport_error(err: reqwest::Error) -> BackendClientError {
    if err.is_timeout() {
        BackendClientError::RequestTimeout
    } else if err.is_connect() {
        BackendClientError::BackendUnavailable("unable to connect to local backend".to_string())
    } else {
        BackendClientError::BackendUnavailable("local backend transport error".to_string())
    }
}

fn handle_json_status<T: DeserializeOwned>(
    endpoint: &BackendEndpoint,
    status: u16,
    expected_status: u16,
    bytes: &[u8],
) -> Result<T, BackendClientError> {
    if status == expected_status {
        return parse_json_payload(bytes);
    }
    match status {
        400 | 422 => {
            log_lifecycle(
                "WARN",
                "backend_client_invalid_request",
                serde_json::json!({ "endpoint": endpoint.log_route(), "status": status }),
            );
            Err(BackendClientError::InvalidRequest)
        }
        401 | 403 => {
            log_lifecycle(
                "ERROR",
                "backend_client_unauthorized",
                serde_json::json!({ "endpoint": endpoint.log_route(), "status": status }),
            );
            Err(BackendClientError::Unauthorized)
        }
        404 => {
            log_lifecycle(
                "WARN",
                "backend_client_not_found",
                serde_json::json!({ "endpoint": endpoint.log_route(), "status": status }),
            );
            Err(BackendClientError::NotFound)
        }
        409 => {
            log_lifecycle(
                "WARN",
                "backend_client_conflict",
                serde_json::json!({ "endpoint": endpoint.log_route(), "status": status }),
            );
            Err(BackendClientError::Conflict)
        }
        other => {
            log_lifecycle(
                "WARN",
                "backend_client_unexpected_status",
                serde_json::json!({ "endpoint": endpoint.log_route(), "status": other }),
            );
            Err(BackendClientError::UnexpectedStatus(other))
        }
    }
}

fn parse_json_payload<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, BackendClientError> {
    serde_json::from_slice::<T>(bytes)
        .map_err(|_| BackendClientError::InvalidResponse("malformed JSON payload".to_string()))
}

fn validate_audit_events_payload(
    payload: BackendAuditEventsListPayload,
) -> Result<BackendAuditEventsListPayload, BackendClientError> {
    if payload.limit == 0 || payload.limit > MAX_AUDIT_EVENTS_LIMIT {
        return Err(BackendClientError::InvalidResponse(
            "audit events limit out of bounds".to_string(),
        ));
    }
    if payload.items.len() > payload.limit as usize {
        return Err(BackendClientError::InvalidResponse(
            "audit events item count exceeded requested limit".to_string(),
        ));
    }
    for item in &payload.items {
        if item.id.trim().is_empty()
            || item.event_type.trim().is_empty()
            || item.actor.trim().is_empty()
            || item.source.trim().is_empty()
            || item.occurred_at.trim().is_empty()
        {
            return Err(BackendClientError::InvalidResponse(
                "audit event contained empty required field".to_string(),
            ));
        }
    }
    Ok(payload)
}
