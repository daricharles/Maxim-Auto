//! Secure Tauri-managed lifecycle for the local CyberSentinelAI FastAPI backend.
//!
//! Responsibilities:
//! - Loopback-only (`127.0.0.1`) ephemeral port allocation with bounded retries.
//! - Cryptographically random 256-bit launch token isolated to Rust and the child
//!   process environment (never CLI args, never logs, never exposed to React/IPC).
//! - Deterministic SQLite storage inside Tauri's application data directory with
//!   Alembic migrations executed before readiness is declared.
//! - Real HTTP readiness verification against `/api/v1/ready`.
//! - Background unexpected-exit monitoring and graceful-then-forced shutdown.

pub mod assessments;
pub mod client;
pub mod config;
pub mod control;
pub mod engagements;
pub mod environments;
pub mod executions;
pub mod health;
pub mod manager;
pub mod process;
pub mod runs;
pub mod tools;
pub mod transport;

use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

pub use assessments::{
    AssessmentStatus, AssessmentsListQuery, BackendAssessmentCancelPayload,
    BackendAssessmentCreatePayload, BackendAssessmentListPayload, BackendAssessmentPayload,
    PolicyOutcome,
};
pub use client::{
    BackendApiClient, BackendApiClientConfig, BackendAuditProbePayload, BackendClientError,
    BackendHealthPayload, BackendReadinessChecks, BackendReadinessPayload,
};
pub use config::{
    ApiToken, BackendError, BackendExecutable, BackendExecutionMode, BackendRuntimeConfig,
    LOOPBACK_HOST,
};
pub use engagements::{
    BackendAuthorizationCreatePayload, BackendAuthorizationListPayload,
    BackendAuthorizationPayload, BackendAuthorizationUpdatePayload, BackendEngagementCreatePayload,
    BackendEngagementListPayload, BackendEngagementPayload, BackendEngagementUpdatePayload,
    BackendHostnameAttestationCreatePayload, BackendHostnameAttestationListPayload,
    BackendHostnameAttestationPayload, BackendLaunchDecisionListPayload,
    BackendLaunchDecisionPayload, BackendPermittedClassesPayload,
    BackendPermittedClassesUpdatePayload, BackendTargetCreatePayload, BackendTargetListPayload,
    BackendTargetPayload, BackendTargetUpdatePayload, EngagementStatus, EngagementsListQuery,
    PaginationQuery, TargetType, ValidatedUuid,
};
pub use manager::{BackendLifecycleSnapshot, BackendManager, BackendState};

/// Emit a single-line structured JSON lifecycle log to stderr.
///
/// Callers must never pass raw secrets, API tokens, full child environments,
/// or database credentials in `fields`.
pub(crate) fn log_lifecycle(level: &str, event: &str, fields: Value) {
    let ts_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let record = serde_json::json!({
        "timestamp_unix": ts_secs,
        "level": level,
        "component": "tauri.backend_lifecycle",
        "event": event,
        "details": fields,
    });
    eprintln!("{record}");
}
