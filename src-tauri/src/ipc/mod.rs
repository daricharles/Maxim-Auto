//! Narrowly scoped Tauri IPC commands and typed serialization contracts.
//!
//! Security boundary:
//! - Never exposes `CYBERSENTINEL_API_TOKEN`, environment variables, or arbitrary
//!   HTTP proxying to the React frontend.
//! - Every command accepts strictly validated inputs (zero arbitrary URLs,
//!   methods, headers, or shell commands) and returns sanitized typed structs.

pub mod assessments;
pub mod commands;
pub mod control;
pub mod engagements;
pub mod environments;
pub mod executions;
pub mod runs;
pub mod tools;

pub use assessments::{
    AssessmentDto, AssessmentListResponse, CancelAssessmentRequest, CreateAssessmentRequest,
    GetAssessmentRequest, ListAssessmentsRequest,
};

pub use commands::{
    AuditEventDto, AuditEventsResponse, BackendInfoResponse, BackendStatusKind,
    BackendStatusResponse, DatabaseStatusKind, IpcError, IpcErrorCode, ListAuditEventsRequest,
    PreferencesResponse, UpdatePreferencesRequest,
};
pub use engagements::{
    AuthorizationDto, AuthorizationListResponse, CreateAuthorizationRequest,
    CreateEngagementRequest, CreateTargetRequest, EngagementDto, EngagementListResponse,
    GetEngagementRequest, GetTargetRequest, ListAuthorizationsRequest, ListEngagementsRequest,
    ListTargetsRequest, TargetDto, TargetListResponse, UpdateAuthorizationRequest,
    UpdateEngagementRequest, UpdateTargetRequest,
};
