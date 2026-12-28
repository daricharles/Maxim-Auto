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
use crate::backend::control::{BackendStopStatus, SessionCredentials, SharedSession};
use crate::backend::engagements::{
    validate_authorization_list_payload, validate_authorization_payload,
    validate_engagement_list_payload, validate_engagement_payload,
    validate_hostname_attestation_list_payload, validate_hostname_attestation_payload,
    validate_launch_decision_list_payload, validate_permitted_classes_payload,
    validate_policy_decision_payload, validate_policy_settings_payload,
    validate_scope_exclusion_list_payload, validate_target_list_payload, validate_target_payload,
    BackendAuthorizationCreatePayload, BackendAuthorizationListPayload,
    BackendAuthorizationPayload, BackendAuthorizationUpdatePayload, BackendEngagementCreatePayload,
    BackendEngagementListPayload, BackendEngagementPayload, BackendEngagementPolicySettingsPayload,
    BackendEngagementPolicySettingsUpdatePayload, BackendEngagementUpdatePayload,
    BackendHostnameAttestationCreatePayload, BackendHostnameAttestationListPayload,
    BackendHostnameAttestationPayload, BackendLaunchDecisionListPayload,
    BackendPermittedClassesPayload, BackendPermittedClassesUpdatePayload,
    BackendPolicyDecisionPayload, BackendPolicyEvaluationRequestPayload,
    BackendScopeExclusionListPayload, BackendTargetCreatePayload, BackendTargetListPayload,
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
    validate_assessment_report_payload, validate_evidence_integrity_payload,
    validate_execution_adapter_list_payload, validate_execution_list_payload,
    validate_execution_logs_payload, validate_execution_payload,
    validate_execution_prepare_payload, BackendAssessmentReportPayload,
    BackendEvidenceIntegrityPayload, BackendEvidenceListPayload,
    BackendExecutionAdapterListPayload, BackendExecutionCancelPayload,
    BackendExecutionCreatePayload, BackendExecutionListPayload, BackendExecutionLogsPayload,
    BackendExecutionPayload, BackendExecutionPreparePayload, BackendFindingListPayload,
    BackendRealLaunchPayload,
};
use crate::backend::log_lifecycle;
use crate::backend::manager::{ActiveBackendConnection, BackendManager, BackendState};
use crate::backend::runs::{
    validate_run_payload, BackendRunCancelPayload, BackendRunCreatePayload,
    BackendRunDetailPayload, BackendRunFindingsPayload, BackendRunListPayload,
};
use crate::backend::tools::{
    validate_tool_profile_list_payload, validate_tool_profile_payload, BackendToolImportPayload,
    BackendToolMetadataUpdatePayload, BackendToolProfileListPayload, BackendToolProfilePayload,
    ToolsListQuery,
};
use crate::backend::transport::{SocketProblem, SystemSocket, API_CONTRACT};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    ControlStatus,
    ControlEmergencyStop,
    ControlEmergencyStopReset,
    ControlSession,
    AuditEventsProbe,
    AuditEvents,
    Preferences,
    ReportDestination,
    AssessmentReportExport {
        assessment_id: ValidatedUuid,
    },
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
    EngagementHostnameAttestations {
        engagement_id: ValidatedUuid,
    },
    EngagementHostnameAttestationRevoke {
        engagement_id: ValidatedUuid,
        attestation_id: ValidatedUuid,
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
    AssessmentFindings {
        assessment_id: ValidatedUuid,
    },
    AssessmentReport {
        assessment_id: ValidatedUuid,
    },
    ExecutionLogs {
        execution_id: ValidatedUuid,
    },
    ExecutionLaunchDecisions {
        execution_id: ValidatedUuid,
    },
    EngagementPermittedClasses {
        engagement_id: ValidatedUuid,
    },
    ExecutionEvidenceVerify {
        execution_id: ValidatedUuid,
        evidence_id: ValidatedUuid,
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
    /// Hands a queued `real` execution to the backend's fenced launch path (ADR-020).
    ExecutionRealLaunch {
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
    EngagementExclusions {
        engagement_id: ValidatedUuid,
    },
    EngagementPolicyEvaluate {
        engagement_id: ValidatedUuid,
    },
    ExecutionAdapters,
}

impl BackendEndpoint {
    fn path(&self) -> Cow<'static, str> {
        match self {
            Self::Health => Cow::Borrowed("/api/v1/health"),
            Self::Ready => Cow::Borrowed("/api/v1/ready"),
            Self::ControlStatus => Cow::Borrowed("/api/v1/control/status"),
            Self::ControlEmergencyStop => Cow::Borrowed("/api/v1/control/emergency-stop"),
            Self::ControlEmergencyStopReset => {
                Cow::Borrowed("/api/v1/control/emergency-stop/reset")
            }
            Self::ControlSession => Cow::Borrowed("/api/v1/control/session"),
            Self::AuditEventsProbe => Cow::Borrowed("/api/v1/audit/events?limit=1&offset=0"),
            Self::AuditEvents => Cow::Borrowed("/api/v1/audit/events"),
            Self::Preferences => Cow::Borrowed("/api/v1/settings/preferences"),
            Self::ReportDestination => Cow::Borrowed("/api/v1/settings/report-destination"),
            Self::AssessmentReportExport { assessment_id } => {
                Cow::Owned(format!("/api/v1/assessments/{assessment_id}/report/export"))
            }
            Self::Engagements => Cow::Borrowed("/api/v1/engagements"),
            Self::EngagementById { engagement_id } => {
                Cow::Owned(format!("/api/v1/engagements/{engagement_id}"))
            }
            Self::EngagementPolicySettings { engagement_id } => Cow::Owned(format!(
                "/api/v1/engagements/{engagement_id}/policy-settings"
            )),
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
            Self::EngagementHostnameAttestations { engagement_id } => Cow::Owned(format!(
                "/api/v1/engagements/{engagement_id}/hostname-attestations"
            )),
            Self::EngagementHostnameAttestationRevoke {
                engagement_id,
                attestation_id,
            } => Cow::Owned(format!(
                "/api/v1/engagements/{engagement_id}/hostname-attestations/{attestation_id}/revoke"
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
            Self::AssessmentFindings { assessment_id } => {
                Cow::Owned(format!("/api/v1/assessments/{assessment_id}/findings"))
            }
            Self::AssessmentReport { assessment_id } => {
                Cow::Owned(format!("/api/v1/assessments/{assessment_id}/report"))
            }
            Self::ExecutionLogs { execution_id } => {
                Cow::Owned(format!("/api/v1/executions/{execution_id}/logs"))
            }
            Self::ExecutionLaunchDecisions { execution_id } => Cow::Owned(format!(
                "/api/v1/executions/{execution_id}/launch-decisions"
            )),
            Self::EngagementPermittedClasses { engagement_id } => Cow::Owned(format!(
                "/api/v1/engagements/{engagement_id}/permitted-execution-classes"
            )),
            Self::ExecutionEvidenceVerify {
                execution_id,
                evidence_id,
            } => Cow::Owned(format!(
                "/api/v1/executions/{execution_id}/evidence/{evidence_id}/verify"
            )),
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
            Self::ExecutionRealLaunch { execution_id } => {
                Cow::Owned(format!("/api/v1/executions/{execution_id}/real-launch"))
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
            Self::EngagementExclusions { engagement_id } => {
                Cow::Owned(format!("/api/v1/engagements/{engagement_id}/exclusions"))
            }
            Self::EngagementPolicyEvaluate { engagement_id } => Cow::Owned(format!(
                "/api/v1/engagements/{engagement_id}/policy/evaluate"
            )),
            Self::ExecutionAdapters => Cow::Borrowed("/api/v1/executions/adapters"),
        }
    }

    /// Static route template used for sanitized lifecycle logging without exposing resource IDs.
    const fn log_route(&self) -> &'static str {
        match self {
            Self::Health => "/api/v1/health",
            Self::Ready => "/api/v1/ready",
            Self::ControlStatus => "/api/v1/control/status",
            Self::ControlEmergencyStop => "/api/v1/control/emergency-stop",
            Self::ControlEmergencyStopReset => "/api/v1/control/emergency-stop/reset",
            Self::ControlSession => "/api/v1/control/session",
            Self::AuditEventsProbe => "/api/v1/audit/events?limit=1&offset=0",
            Self::AuditEvents => "/api/v1/audit/events",
            Self::Preferences => "/api/v1/settings/preferences",
            Self::ReportDestination => "/api/v1/settings/report-destination",
            Self::AssessmentReportExport { .. } => {
                "/api/v1/assessments/{assessment_id}/report/export"
            }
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
            Self::EngagementHostnameAttestations { .. } => {
                "/api/v1/engagements/{engagement_id}/hostname-attestations"
            }
            Self::EngagementHostnameAttestationRevoke { .. } => {
                "/api/v1/engagements/{engagement_id}/hostname-attestations/{attestation_id}/revoke"
            }
            Self::EngagementAssessments { .. } => "/api/v1/engagements/{engagement_id}/assessments",
            Self::AssessmentById { .. } => "/api/v1/assessments/{assessment_id}",
            Self::AssessmentCancel { .. } => "/api/v1/assessments/{assessment_id}/cancel",
            Self::AssessmentExecutions { .. } => "/api/v1/assessments/{assessment_id}/executions",
            Self::AssessmentFindings { .. } => "/api/v1/assessments/{assessment_id}/findings",
            Self::AssessmentReport { .. } => "/api/v1/assessments/{assessment_id}/report",
            Self::ExecutionLogs { .. } => "/api/v1/executions/{execution_id}/logs",
            Self::ExecutionLaunchDecisions { .. } => {
                "/api/v1/executions/{execution_id}/launch-decisions"
            }
            Self::EngagementPermittedClasses { .. } => {
                "/api/v1/engagements/{engagement_id}/permitted-execution-classes"
            }
            Self::ExecutionEvidenceVerify { .. } => {
                "/api/v1/executions/{execution_id}/evidence/{evidence_id}/verify"
            }
            Self::ExecutionById { .. } => "/api/v1/executions/{execution_id}",
            Self::ExecutionFindings { .. } => "/api/v1/executions/{execution_id}/findings",
            Self::ExecutionEvidence { .. } => "/api/v1/executions/{execution_id}/evidence",
            Self::ExecutionCancel { .. } => "/api/v1/executions/{execution_id}/cancel",
            Self::ExecutionRealLaunch { .. } => "/api/v1/executions/{execution_id}/real-launch",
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
            Self::EngagementExclusions { .. } => "/api/v1/engagements/{engagement_id}/exclusions",
            Self::EngagementPolicyEvaluate { .. } => {
                "/api/v1/engagements/{engagement_id}/policy/evaluate"
            }
            Self::ExecutionAdapters => "/api/v1/executions/adapters",
        }
    }

    const fn max_request_bytes(&self) -> usize {
        match self {
            Self::Preferences => MAX_REQUEST_BYTES,
            Self::ReportDestination | Self::AssessmentReportExport { .. } => {
                MAX_MUTATION_REQUEST_BYTES
            }
            Self::ControlEmergencyStop => MAX_REQUEST_BYTES,
            Self::Engagements
            | Self::EngagementById { .. }
            | Self::EngagementPolicySettings { .. }
            | Self::EngagementTargets { .. }
            | Self::EngagementTargetById { .. }
            | Self::EngagementAuthorizations { .. }
            | Self::EngagementAuthorizationById { .. }
            | Self::EngagementHostnameAttestations { .. }
            | Self::EngagementHostnameAttestationRevoke { .. }
            | Self::EngagementPermittedClasses { .. }
            | Self::EngagementAssessments { .. }
            | Self::AssessmentCancel { .. }
            | Self::AssessmentExecutions { .. }
            | Self::ExecutionCancel { .. }
            | Self::ExecutionRealLaunch { .. }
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
            | Self::RunChildCancel { .. }
            | Self::EngagementPolicyEvaluate { .. } => MAX_MUTATION_REQUEST_BYTES,
            Self::Health
            | Self::Ready
            | Self::ControlStatus
            | Self::ControlEmergencyStopReset
            | Self::ControlSession
            | Self::AuditEventsProbe
            | Self::AuditEvents
            | Self::AssessmentById { .. }
            | Self::ExecutionById { .. }
            | Self::AssessmentFindings { .. }
            | Self::AssessmentReport { .. }
            | Self::ExecutionLogs { .. }
            | Self::ExecutionLaunchDecisions { .. }
            | Self::ExecutionEvidenceVerify { .. }
            | Self::ExecutionFindings { .. }
            | Self::ExecutionEvidence { .. }
            | Self::Tools
            | Self::ToolPreparationPlan { .. }
            | Self::ToolEnvironments { .. }
            | Self::RunById { .. }
            | Self::RunFindings { .. }
            | Self::EngagementExclusions { .. }
            | Self::ExecutionAdapters => 0,
        }
    }

    const fn default_max_response_bytes(&self) -> usize {
        match self {
            Self::Engagements
            | Self::EngagementTargets { .. }
            | Self::EngagementAuthorizations { .. }
            | Self::EngagementHostnameAttestations { .. }
            | Self::EngagementAssessments { .. }
            | Self::ExecutionFindings { .. }
            | Self::ExecutionEvidence { .. }
            | Self::AssessmentFindings { .. }
            | Self::AssessmentReport { .. }
            | Self::ExecutionLogs { .. }
            | Self::Tools
            | Self::ToolById { .. }
            | Self::LLMProviders
            | Self::ToolPreparationPlan { .. }
            | Self::ToolEnvironments { .. }
            | Self::EngagementExclusions { .. }
            | Self::ExecutionAdapters => MAX_LIST_RESPONSE_BYTES,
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

/// Typed deserialization of the report-destination setting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendReportDestinationPayload {
    pub configured_directory: Option<String>,
    pub effective_directory: Option<String>,
    pub source: String,
    pub updated_at: Option<String>,
}

/// Typed request payload for `PUT /api/v1/settings/report-destination`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BackendReportDestinationUpdatePayload {
    directory: Option<String>,
}

/// Typed deserialization of `POST /api/v1/assessments/{id}/report/export`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackendReportExportPayload {
    pub filename: String,
    pub directory: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub exported_at: String,
    pub schema_version: String,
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
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub api_contract: Option<u32>,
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
    BackendExitedUnexpectedly {
        exit_code: Option<i32>,
    },
    BackendUnavailable(String),
    BackendNotReady(BackendReadinessPayload),
    RequestTimeout,
    InvalidRequest,
    NotFound,
    Conflict,
    Unauthorized,
    UnexpectedStatus(u16),
    /// The installed service's socket cannot be used.
    Socket(SocketProblem),
    /// The backend speaks a different desktop contract or transport.
    Incompatible,
    EmergencyStopActive,
    StopNotComplete,
    SessionHeld,
    SessionNotHeld,
    RequestExpired,
    /// No report directory is configured and no Desktop folder could be found.
    ReportDestinationRequired,
    /// The configured report directory was refused or is no longer usable.
    ReportDestinationInvalid,
    /// A change was sent and no answer arrived. It may or may not have happened.
    OutcomeUnknown {
        request_id: String,
    },
    ResponseTooLarge {
        max_bytes: usize,
    },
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
            Self::Socket(problem) => write!(f, "service socket unusable: {problem:?}"),
            Self::Incompatible => write!(f, "backend version is incompatible"),
            Self::EmergencyStopActive => write!(f, "emergency stop is active"),
            Self::StopNotComplete => write!(f, "emergency stop is not complete"),
            Self::SessionHeld => write!(f, "another instance controls the backend"),
            Self::SessionNotHeld => write!(f, "this instance does not control the backend"),
            Self::RequestExpired => write!(f, "request expired and was not performed"),
            Self::ReportDestinationRequired => write!(f, "no report directory is available"),
            Self::ReportDestinationInvalid => write!(f, "report directory was refused"),
            Self::OutcomeUnknown { request_id } => {
                write!(f, "outcome of request {request_id} is unknown")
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

/// Where requests go.
#[derive(Clone)]
enum Connection {
    Managed(Arc<BackendManager>),
    System(SystemSocket),
}

struct Target {
    base: String,
    token: Option<ApiToken>,
}

/// Asynchronous client for the managed loopback backend or the installed service.
#[derive(Clone)]
pub struct BackendApiClient {
    connection: Connection,
    http: reqwest::Client,
    config: BackendApiClientConfig,
    session: SharedSession,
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
        Self::build(Connection::Managed(manager), config)
    }

    /// Construct a client for the installed service. No token, no child process.
    pub fn system(socket: SystemSocket) -> Result<Self, BackendClientError> {
        Self::build(
            Connection::System(socket),
            BackendApiClientConfig::default(),
        )
    }

    fn build(
        connection: Connection,
        config: BackendApiClientConfig,
    ) -> Result<Self, BackendClientError> {
        let builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout);
        #[cfg(unix)]
        let builder = match &connection {
            // No pooling: each request re-checks the socket and dials it again.
            Connection::System(socket) => builder
                .unix_socket(socket.path.clone())
                .pool_max_idle_per_host(0),
            Connection::Managed(_) => builder,
        };
        let http = builder.build().map_err(|err| {
            BackendClientError::BackendUnavailable(format!("HTTP client init failed: {err}"))
        })?;

        Ok(Self {
            connection,
            http,
            config,
            session: SharedSession::default(),
        })
    }

    /// Lifecycle state of the managed child. The installed service has none.
    pub fn lifecycle_state(&self) -> BackendState {
        match &self.connection {
            Connection::Managed(manager) => manager.snapshot().state,
            Connection::System(_) => BackendState::Stopped,
        }
    }

    pub fn session_required(&self) -> bool {
        matches!(self.connection, Connection::System(_))
    }

    pub fn has_session(&self) -> bool {
        self.session
            .lock()
            .expect("session mutex poisoned")
            .is_some()
    }

    pub fn forget_session(&self) {
        *self.session.lock().expect("session mutex poisoned") = None;
    }

    pub async fn acquire_session(&self) -> Result<(), BackendClientError> {
        let endpoint = BackendEndpoint::ControlSession;
        let (status, bytes) = self.dispatch(Method::POST, &endpoint, &[], None).await?;
        let credentials: SessionCredentials = handle_json_status(&endpoint, status, 201, &bytes)?;
        *self.session.lock().expect("session mutex poisoned") = Some(credentials);
        Ok(())
    }

    pub async fn renew_session(&self) -> Result<(), BackendClientError> {
        self.expect_no_content(Method::PUT, &BackendEndpoint::ControlSession)
            .await
    }

    pub async fn release_session(&self) -> Result<(), BackendClientError> {
        self.expect_no_content(Method::DELETE, &BackendEndpoint::ControlSession)
            .await
    }

    pub async fn get_stop_status(&self) -> Result<BackendStopStatus, BackendClientError> {
        self.execute_get(&BackendEndpoint::ControlStatus).await
    }

    /// Latch the emergency stop. Needs no session and may be repeated.
    pub async fn emergency_stop(
        &self,
        reason: &str,
    ) -> Result<BackendStopStatus, BackendClientError> {
        let body = serde_json::json!({ "reason": reason });
        self.execute_json_mutation(
            Method::POST,
            &BackendEndpoint::ControlEmergencyStop,
            &body,
            200,
        )
        .await
    }

    pub async fn reset_emergency_stop(&self) -> Result<BackendStopStatus, BackendClientError> {
        let endpoint = BackendEndpoint::ControlEmergencyStopReset;
        let (status, bytes) = self.dispatch(Method::POST, &endpoint, &[], None).await?;
        handle_json_status(&endpoint, status, 200, &bytes)
    }

    /// Query `GET /api/v1/health`.
    ///
    /// The installed service must report a matching transport and contract.
    pub async fn get_health(&self) -> Result<BackendHealthPayload, BackendClientError> {
        let payload: BackendHealthPayload = self.execute_get(&BackendEndpoint::Health).await?;
        if payload.status != "ok" {
            return Err(BackendClientError::InvalidResponse(
                "unexpected health status field".to_string(),
            ));
        }
        let (mode, required) = match self.connection {
            Connection::Managed(_) => ("development_tcp", false),
            Connection::System(_) => ("system_unix", true),
        };
        let mode_ok = payload
            .transport
            .as_deref()
            .map_or(!required, |v| v == mode);
        let contract_ok = payload
            .api_contract
            .map_or(!required, |v| v == API_CONTRACT);
        if !(mode_ok && contract_ok) {
            return Err(BackendClientError::Incompatible);
        }
        Ok(payload)
    }

    /// Query `GET /api/v1/ready`.
    ///
    /// Strictly accepts only documented readiness status values (`ready` / `not_ready`)
    /// and database check states (`ok` / `unavailable`).
    pub async fn get_readiness(&self) -> Result<BackendReadinessPayload, BackendClientError> {
        if self.session_required() {
            self.get_health().await?;
        }
        let endpoint = BackendEndpoint::Ready;
        let (status, bytes) = self.dispatch(Method::GET, &endpoint, &[], None).await?;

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
        self.execute_get(&BackendEndpoint::AuditEventsProbe).await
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
        let resp: BackendEngagementPayload = self.execute_get(&endpoint).await?;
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
        let resp: BackendTargetPayload = self.execute_get(&endpoint).await?;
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

    /// Record an HTTPS hostname-scope attestation via `POST .../hostname-attestations` (ADR-020 section 26).
    pub async fn create_hostname_attestation(
        &self,
        engagement_id: ValidatedUuid,
        payload: &BackendHostnameAttestationCreatePayload,
    ) -> Result<BackendHostnameAttestationPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementHostnameAttestations { engagement_id };
        let resp: BackendHostnameAttestationPayload = self
            .execute_json_mutation(Method::POST, &endpoint, payload, 201)
            .await?;
        validate_hostname_attestation_payload(resp, &expected_eng)
    }

    /// List hostname-scope attestations via `GET .../hostname-attestations`.
    pub async fn list_hostname_attestations(
        &self,
        engagement_id: ValidatedUuid,
        query: PaginationQuery,
    ) -> Result<BackendHostnameAttestationListPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let query_pairs = [
            ("limit", query.limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        let endpoint = BackendEndpoint::EngagementHostnameAttestations { engagement_id };
        let resp: BackendHostnameAttestationListPayload =
            self.execute_get_with_query(&endpoint, &query_pairs).await?;
        validate_hostname_attestation_list_payload(resp, &expected_eng)
    }

    /// Revoke (finally) a hostname-scope attestation via `POST .../{attestation_id}/revoke`.
    pub async fn revoke_hostname_attestation(
        &self,
        engagement_id: ValidatedUuid,
        attestation_id: ValidatedUuid,
    ) -> Result<BackendHostnameAttestationPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementHostnameAttestationRevoke {
            engagement_id,
            attestation_id,
        };
        let resp: BackendHostnameAttestationPayload = self
            .execute_json_mutation(Method::POST, &endpoint, &serde_json::json!({}), 200)
            .await?;
        validate_hostname_attestation_payload(resp, &expected_eng)
    }

    /// Retrieve engagement policy settings via authenticated `GET /api/v1/engagements/{engagement_id}/policy-settings`.
    pub async fn get_engagement_policy_settings(
        &self,
        engagement_id: ValidatedUuid,
    ) -> Result<BackendEngagementPolicySettingsPayload, BackendClientError> {
        let expected_eng = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementPolicySettings { engagement_id };
        let resp: BackendEngagementPolicySettingsPayload = self.execute_get(&endpoint).await?;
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
        let resp: BackendAssessmentPayload = self.execute_get(&endpoint).await?;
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

    /// Soft-delete an assessment via authenticated `DELETE /api/v1/assessments/{assessment_id}`.
    pub async fn delete_assessment(
        &self,
        assessment_id: ValidatedUuid,
    ) -> Result<(), BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentById { assessment_id };
        self.expect_no_content(Method::DELETE, &endpoint).await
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
        let resp: BackendExecutionPayload = self.execute_get(&endpoint).await?;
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
        let query_pairs = [("limit", limit.to_string()), ("offset", offset.to_string())];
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
        let query_pairs = [("limit", limit.to_string()), ("offset", offset.to_string())];
        self.execute_get_with_query(&endpoint, &query_pairs).await
    }

    /// List execution attempts of an assessment via `GET /api/v1/assessments/{assessment_id}/executions`.
    pub async fn list_assessment_executions(
        &self,
        assessment_id: ValidatedUuid,
        limit: u32,
        offset: u32,
    ) -> Result<BackendExecutionListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentExecutions { assessment_id };
        let query_pairs = [("limit", limit.to_string()), ("offset", offset.to_string())];
        let resp: BackendExecutionListPayload =
            self.execute_get_with_query(&endpoint, &query_pairs).await?;
        validate_execution_list_payload(resp)
    }

    /// List findings across an assessment via `GET /api/v1/assessments/{assessment_id}/findings`.
    pub async fn list_assessment_findings(
        &self,
        assessment_id: ValidatedUuid,
        limit: u32,
        offset: u32,
    ) -> Result<BackendFindingListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentFindings { assessment_id };
        let query_pairs = [("limit", limit.to_string()), ("offset", offset.to_string())];
        self.execute_get_with_query(&endpoint, &query_pairs).await
    }

    /// The recorded prelaunch and fence decisions (reason codes only), read-only.
    pub async fn list_launch_decisions(
        &self,
        execution_id: ValidatedUuid,
    ) -> Result<BackendLaunchDecisionListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ExecutionLaunchDecisions { execution_id };
        let resp: BackendLaunchDecisionListPayload = self.execute_get(&endpoint).await?;
        validate_launch_decision_list_payload(resp)
    }

    /// The execution classes the engagement permits (ADR-020 section 28).
    pub async fn get_permitted_classes(
        &self,
        engagement_id: ValidatedUuid,
    ) -> Result<BackendPermittedClassesPayload, BackendClientError> {
        let expected = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementPermittedClasses { engagement_id };
        let resp: BackendPermittedClassesPayload = self.execute_get(&endpoint).await?;
        validate_permitted_classes_payload(resp, &expected)
    }

    /// Permit or withdraw `real` for the engagement: explicit, confirmed and audited by the backend.
    pub async fn set_permitted_classes(
        &self,
        engagement_id: ValidatedUuid,
        payload: &BackendPermittedClassesUpdatePayload,
    ) -> Result<BackendPermittedClassesPayload, BackendClientError> {
        let expected = engagement_id.clone();
        let endpoint = BackendEndpoint::EngagementPermittedClasses { engagement_id };
        let resp: BackendPermittedClassesPayload = self
            .execute_json_mutation(Method::PUT, &endpoint, payload, 200)
            .await?;
        validate_permitted_classes_payload(resp, &expected)
    }

    /// Hash-verified captured logs via `GET /api/v1/executions/{execution_id}/logs`.
    pub async fn get_execution_logs(
        &self,
        execution_id: ValidatedUuid,
    ) -> Result<BackendExecutionLogsPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ExecutionLogs { execution_id };
        let resp: BackendExecutionLogsPayload = self.execute_get(&endpoint).await?;
        validate_execution_logs_payload(resp)
    }

    /// Evidence integrity check via `GET /api/v1/executions/{id}/evidence/{evidence_id}/verify`.
    pub async fn verify_execution_evidence(
        &self,
        execution_id: ValidatedUuid,
        evidence_id: ValidatedUuid,
    ) -> Result<BackendEvidenceIntegrityPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ExecutionEvidenceVerify {
            execution_id,
            evidence_id,
        };
        let resp: BackendEvidenceIntegrityPayload = self.execute_get(&endpoint).await?;
        validate_evidence_integrity_payload(resp)
    }

    /// Structured report via `GET /api/v1/assessments/{assessment_id}/report`.
    pub async fn get_assessment_report(
        &self,
        assessment_id: ValidatedUuid,
    ) -> Result<BackendAssessmentReportPayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentReport { assessment_id };
        let resp: BackendAssessmentReportPayload = self.execute_get(&endpoint).await?;
        validate_assessment_report_payload(resp)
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

    /// Ask the backend to launch a queued `real` execution via authenticated
    /// `POST /api/v1/executions/{execution_id}/real-launch`. The backend decides (fail closed);
    /// this only forwards the request and reports the answer.
    pub async fn request_real_launch(
        &self,
        execution_id: ValidatedUuid,
    ) -> Result<BackendRealLaunchPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ExecutionRealLaunch { execution_id };
        self.execute_json_mutation(Method::POST, &endpoint, &serde_json::json!({}), 202)
            .await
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
        let resp: BackendToolProfilePayload = self.execute_get(&endpoint).await?;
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
        self.execute_get(&BackendEndpoint::LLMProviders).await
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
        self.expect_no_content(Method::DELETE, &endpoint).await
    }

    /// Fetch preparation plan via `GET /api/v1/tools/{tool_id}/preparation-plan`.
    pub async fn get_tool_preparation_plan(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendPreparationPlanPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolPreparationPlan { tool_id };
        self.execute_get(&endpoint).await
    }

    /// Fetch saved tool configuration via `GET /api/v1/tools/{tool_id}/configuration`.
    pub async fn get_tool_configuration(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<Option<BackendToolConfigurationPayload>, BackendClientError> {
        let endpoint = BackendEndpoint::ToolConfiguration { tool_id };
        self.execute_get(&endpoint).await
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
        self.execute_json_mutation(Method::POST, &endpoint, payload, 202)
            .await
    }

    /// List tool environments via `GET /api/v1/tools/{tool_id}/environments`.
    pub async fn list_tool_environments(
        &self,
        tool_id: ValidatedUuid,
    ) -> Result<BackendToolEnvironmentListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::ToolEnvironments { tool_id };
        self.execute_get(&endpoint).await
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
        let detail: BackendRunDetailPayload = self.execute_get(&endpoint).await?;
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
        self.execute_get(&endpoint).await
    }

    /// List scope exclusions via `GET /api/v1/engagements/{engagement_id}/exclusions`.
    pub async fn list_scope_exclusions(
        &self,
        engagement_id: ValidatedUuid,
        query: PaginationQuery,
    ) -> Result<BackendScopeExclusionListPayload, BackendClientError> {
        let endpoint = BackendEndpoint::EngagementExclusions {
            engagement_id: engagement_id.clone(),
        };
        let params = [
            ("limit", query.limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        let payload: BackendScopeExclusionListPayload =
            self.execute_get_with_query(&endpoint, &params).await?;
        validate_scope_exclusion_list_payload(payload, &engagement_id)
    }

    /// Evaluate deterministic offline policy via `POST /api/v1/engagements/{engagement_id}/policy/evaluate`.
    pub async fn evaluate_engagement_policy(
        &self,
        engagement_id: ValidatedUuid,
        body: &BackendPolicyEvaluationRequestPayload,
    ) -> Result<BackendPolicyDecisionPayload, BackendClientError> {
        let expected_target_id = match body.target_id.as_deref() {
            Some(raw) => {
                Some(ValidatedUuid::parse(raw).map_err(|_| BackendClientError::InvalidRequest)?)
            }
            None => None,
        };
        let endpoint = BackendEndpoint::EngagementPolicyEvaluate {
            engagement_id: engagement_id.clone(),
        };
        let payload: BackendPolicyDecisionPayload = self
            .execute_json_mutation(Method::POST, &endpoint, body, 200)
            .await?;
        validate_policy_decision_payload(
            payload,
            &engagement_id,
            expected_target_id.as_ref(),
            body.checkpoint,
        )
    }

    /// List registered execution adapters with live readiness via `GET /api/v1/executions/adapters`.
    pub async fn list_execution_adapters(
        &self,
    ) -> Result<BackendExecutionAdapterListPayload, BackendClientError> {
        let payload: BackendExecutionAdapterListPayload = self
            .execute_get(&BackendEndpoint::ExecutionAdapters)
            .await?;
        validate_execution_adapter_list_payload(payload)
    }

    async fn execute_get_with_query<T: DeserializeOwned>(
        &self,
        endpoint: &BackendEndpoint,
        query_pairs: &[(&'static str, String)],
    ) -> Result<T, BackendClientError> {
        let (status, bytes) = self
            .dispatch(Method::GET, endpoint, query_pairs, None)
            .await?;
        handle_json_status(endpoint, status, 200, &bytes)
    }

    /// Query authenticated `GET /api/v1/settings/preferences`.
    pub async fn get_preferences(&self) -> Result<BackendPreferencesPayload, BackendClientError> {
        self.execute_get(&BackendEndpoint::Preferences).await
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

    /// Read `GET /api/v1/settings/report-destination`.
    pub async fn get_report_destination(
        &self,
    ) -> Result<BackendReportDestinationPayload, BackendClientError> {
        let resp: BackendReportDestinationPayload = self
            .execute_get(&BackendEndpoint::ReportDestination)
            .await?;
        validate_report_destination_payload(resp)
    }

    /// Update `PUT /api/v1/settings/report-destination`; `None` clears the setting.
    pub async fn update_report_destination(
        &self,
        directory: Option<String>,
    ) -> Result<BackendReportDestinationPayload, BackendClientError> {
        let payload = BackendReportDestinationUpdatePayload { directory };
        let resp: BackendReportDestinationPayload = self
            .execute_json_mutation(
                Method::PUT,
                &BackendEndpoint::ReportDestination,
                &payload,
                200,
            )
            .await?;
        validate_report_destination_payload(resp)
    }

    /// Write a new report file via `POST /api/v1/assessments/{id}/report/export`.
    pub async fn export_assessment_report(
        &self,
        assessment_id: ValidatedUuid,
    ) -> Result<BackendReportExportPayload, BackendClientError> {
        let endpoint = BackendEndpoint::AssessmentReportExport { assessment_id };
        let resp: BackendReportExportPayload = self
            .execute_json_mutation(Method::POST, &endpoint, &serde_json::json!({}), 201)
            .await?;
        validate_report_export_payload(resp)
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

        let (status, bytes) = self
            .dispatch(method, endpoint, &[], Some(serialized))
            .await?;
        handle_json_status(endpoint, status, expected_status, &bytes)
    }

    async fn execute_get<T: DeserializeOwned>(
        &self,
        endpoint: &BackendEndpoint,
    ) -> Result<T, BackendClientError> {
        let (status, bytes) = self.dispatch(Method::GET, endpoint, &[], None).await?;
        handle_json_status(endpoint, status, 200, &bytes)
    }

    async fn expect_no_content(
        &self,
        method: Method,
        endpoint: &BackendEndpoint,
    ) -> Result<(), BackendClientError> {
        let (status, bytes) = self.dispatch(method, endpoint, &[], None).await?;
        if status == 204 {
            return Ok(());
        }
        handle_json_status::<serde_json::Value>(endpoint, status, 204, &bytes).map(|_| ())
    }

    /// The single send path for every request.
    ///
    /// Changes carry a request ID, an expiry and the session, are never retried
    /// here, and report `OutcomeUnknown` when sent without a readable answer.
    async fn dispatch(
        &self,
        method: Method,
        endpoint: &BackendEndpoint,
        query_pairs: &[(&'static str, String)],
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), BackendClientError> {
        let target = self.target()?;
        let base = format!("{}{}", target.base, endpoint.path());
        let url = if query_pairs.is_empty() {
            reqwest::Url::parse(&base)
        } else {
            reqwest::Url::parse_with_params(&base, query_pairs)
        }
        .map_err(|_| BackendClientError::InvalidRequest)?;

        let change = method != Method::GET;
        let timeout = if change {
            self.config.request_timeout * 3
        } else {
            self.config.request_timeout
        };
        let mut req = self
            .http
            .request(method, url)
            .timeout(timeout)
            .header(ACCEPT, "application/json");
        if let Some(token) = &target.token {
            req = req.header(AUTHORIZATION, format!("Bearer {}", token.expose_secret()));
        }
        let mut request_id = None;
        if change {
            let id = new_request_id()?;
            let expires = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| BackendClientError::InvalidRequest)?
                + timeout;
            req = req
                .header("Idempotency-Key", &id)
                .header("X-Request-Expires-At", expires.as_millis().to_string());
            let session = self.session.lock().expect("session mutex poisoned").clone();
            if let Some(session) = session {
                req = req
                    .header("X-CS-Session-Id", session.session_id)
                    .header("X-CS-Session-Epoch", session.epoch.to_string())
                    .header("X-CS-Session-Secret", session.secret);
            }
            request_id = Some(id);
        }
        if let Some(body) = body {
            req = req.header(CONTENT_TYPE, "application/json").body(body);
        }

        let log_failure = |mapped: &BackendClientError| {
            log_lifecycle(
                "WARN",
                "backend_client_transport_error",
                serde_json::json!({
                    "endpoint": endpoint.log_route(),
                    "error": mapped.to_string(),
                }),
            );
        };
        let resp = req.send().await.map_err(|err| {
            let mapped = match &request_id {
                Some(id) if !err.is_connect() => BackendClientError::OutcomeUnknown {
                    request_id: id.clone(),
                },
                _ => self.map_transport_error_with_lifecycle(err),
            };
            log_failure(&mapped);
            mapped
        })?;

        let status = resp.status().as_u16();
        let bytes = self
            .read_bounded_body(resp, self.effective_max_response_bytes(endpoint))
            .await
            .map_err(|err| match (&request_id, err) {
                (_, err @ BackendClientError::ResponseTooLarge { .. }) => err,
                (Some(id), _) => BackendClientError::OutcomeUnknown {
                    request_id: id.clone(),
                },
                (None, err) => err,
            })?;
        Ok((status, bytes))
    }

    fn effective_max_response_bytes(&self, endpoint: &BackendEndpoint) -> usize {
        if self.config.max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES {
            endpoint.default_max_response_bytes()
        } else {
            self.config.max_response_bytes
        }
    }

    /// Resolve where to send, never attempting a call that cannot be safe.
    ///
    /// For the managed child, port and token are read under one lock so they belong
    /// to the same lifecycle generation. For the service, the socket is re-checked.
    fn target(&self) -> Result<Target, BackendClientError> {
        match &self.connection {
            Connection::Managed(manager) => match manager.active_connection(true) {
                ActiveBackendConnection::Running { port, token } => Ok(Target {
                    base: format!("http://{LOOPBACK_HOST}:{port}"),
                    token,
                }),
                ActiveBackendConnection::NotRunning(state) => Err(map_non_running_state(state)),
            },
            Connection::System(socket) => {
                socket.verify().map_err(BackendClientError::Socket)?;
                Ok(Target {
                    base: "http://localhost".to_string(),
                    token: None,
                })
            }
        }
    }

    /// Map a `reqwest` transport error while rechecking lifecycle state so in-flight
    /// requests interrupted by shutdown or crash report accurately.
    fn map_transport_error_with_lifecycle(&self, err: reqwest::Error) -> BackendClientError {
        let Connection::Managed(manager) = &self.connection else {
            return if err.is_connect() {
                BackendClientError::Socket(SocketProblem::NotListening)
            } else {
                map_transport_error(err)
            };
        };
        match manager.snapshot().state {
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
    let refusal = match error_code(bytes).as_deref() {
        Some("emergency_stop_active") => Some(BackendClientError::EmergencyStopActive),
        Some("stop_not_complete") => Some(BackendClientError::StopNotComplete),
        Some("session_held") => Some(BackendClientError::SessionHeld),
        Some("session_invalid") => Some(BackendClientError::SessionNotHeld),
        Some("request_expired") => Some(BackendClientError::RequestExpired),
        _ => None,
    };
    if let Some(refusal) = refusal {
        log_lifecycle(
            "WARN",
            "backend_client_refused",
            serde_json::json!({ "endpoint": endpoint.log_route(), "status": status }),
        );
        return Err(refusal);
    }
    if status == 422 {
        match error_reason(bytes).as_deref() {
            Some("report_destination_required") => {
                return Err(BackendClientError::ReportDestinationRequired);
            }
            Some("report_destination_invalid") => {
                return Err(BackendClientError::ReportDestinationInvalid);
            }
            _ => {}
        }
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

fn error_code(bytes: &[u8]) -> Option<String> {
    let body: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    body.get("error")?.get("code")?.as_str().map(str::to_string)
}

fn validate_report_destination_payload(
    payload: BackendReportDestinationPayload,
) -> Result<BackendReportDestinationPayload, BackendClientError> {
    let bad = |m: &str| Err(BackendClientError::InvalidResponse(m.to_string()));
    if !matches!(
        payload.source.as_str(),
        "configured" | "desktop_default" | "unavailable"
    ) {
        return bad("report destination source is not recognised");
    }
    if payload.source == "configured" && payload.effective_directory.is_none() {
        return bad("configured report destination has no effective directory");
    }
    Ok(payload)
}

fn validate_report_export_payload(
    payload: BackendReportExportPayload,
) -> Result<BackendReportExportPayload, BackendClientError> {
    let bad = |m: &str| Err(BackendClientError::InvalidResponse(m.to_string()));
    let hex_ok = payload.sha256.len() == 64
        && payload
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
    if !hex_ok {
        return bad("report export checksum is malformed");
    }
    let name = &payload.filename;
    if name.is_empty()
        || name.len() > 255
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name == "."
        || name == ".."
    {
        return bad("report export file name is unsafe");
    }
    if payload.directory.is_empty() {
        return bad("report export directory is missing");
    }
    Ok(payload)
}

fn error_reason(bytes: &[u8]) -> Option<String> {
    let body: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    body.get("error")?
        .get("details")?
        .get("reason")?
        .as_str()
        .map(str::to_string)
}

/// A random version 4 UUID identifying one change.
fn new_request_id() -> Result<String, BackendClientError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| BackendClientError::InvalidRequest)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|v| format!("{v:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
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

#[cfg(test)]
mod report_export_client_tests {
    use super::*;

    fn export(sha: &str, name: &str) -> BackendReportExportPayload {
        BackendReportExportPayload {
            filename: name.to_string(),
            directory: "/home/u/Desktop".to_string(),
            sha256: sha.to_string(),
            size_bytes: 10,
            exported_at: "2026-12-24T00:00:00Z".to_string(),
            schema_version: "1.0".to_string(),
        }
    }

    #[test]
    fn export_payload_accepts_well_formed() {
        assert!(validate_report_export_payload(export(&"a".repeat(64), "r.json")).is_ok());
    }

    #[test]
    fn export_payload_rejects_bad_checksum_and_unsafe_names() {
        assert!(validate_report_export_payload(export("xyz", "r.json")).is_err());
        assert!(validate_report_export_payload(export(&"A".repeat(64), "r.json")).is_err());
        for name in ["", "..", "a/b.json", "a\\b.json", "a\0b"] {
            assert!(validate_report_export_payload(export(&"a".repeat(64), name)).is_err());
        }
    }

    #[test]
    fn destination_payload_checks_source() {
        let mk = |source: &str, eff: Option<&str>| BackendReportDestinationPayload {
            configured_directory: None,
            effective_directory: eff.map(str::to_string),
            source: source.to_string(),
            updated_at: None,
        };
        assert!(validate_report_destination_payload(mk("desktop_default", Some("/d"))).is_ok());
        assert!(validate_report_destination_payload(mk("unavailable", None)).is_ok());
        assert!(validate_report_destination_payload(mk("configured", None)).is_err());
        assert!(validate_report_destination_payload(mk("other", None)).is_err());
    }

    #[test]
    fn reason_is_read_only_from_details() {
        let body = br#"{"error":{"code":"validation_error","details":{"reason":"report_destination_required"}}}"#;
        assert_eq!(
            error_reason(body).as_deref(),
            Some("report_destination_required")
        );
        assert_eq!(error_reason(b"not json"), None);
        assert_eq!(error_reason(br#"{"error":{"code":"x"}}"#), None);
    }

    #[test]
    fn unprocessable_reasons_map_to_typed_errors() {
        let endpoint = BackendEndpoint::ReportDestination;
        let required = br#"{"error":{"code":"validation_error","details":{"reason":"report_destination_required"}}}"#;
        let invalid = br#"{"error":{"code":"validation_error","details":{"reason":"report_destination_invalid"}}}"#;
        let other = br#"{"error":{"code":"validation_error"}}"#;
        let run = |b: &[u8]| handle_json_status::<serde_json::Value>(&endpoint, 422, 200, b);
        assert!(matches!(
            run(required),
            Err(BackendClientError::ReportDestinationRequired)
        ));
        assert!(matches!(
            run(invalid),
            Err(BackendClientError::ReportDestinationInvalid)
        ));
        assert!(matches!(
            run(other),
            Err(BackendClientError::InvalidRequest)
        ));
    }
}
