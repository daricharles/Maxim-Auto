//! Narrowly scoped Tauri IPC commands for CyberSentinelAI desktop communication.
//!
//! Exposed commands:
//! - `get_backend_status`: Lifecycle-aware readiness check against `/api/v1/ready`.
//! - `get_backend_info`: Typed backend service metadata from `/api/v1/health`.
//! - `get_preferences`: Authenticated read of durable local preferences (`/api/v1/settings/preferences`).
//! - `update_preferences`: Authenticated, validated update of local theme preference.
//! - `list_audit_events`: Authenticated, read-only paginated listing of `/api/v1/audit/events`.

use crate::backend::client::{
    AuditEventsQuery, AuditOutcome, BackendApiClient, BackendClientError, ThemePreference,
};
use crate::backend::transport::SocketProblem;
use serde::{Deserialize, Serialize};
use tauri::State;

/// Normalized backend status reported to the frontend over Tauri IPC.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum BackendStatusKind {
    Ready,
    Starting,
    ShuttingDown,
    ExitedUnexpectedly,
    Unavailable,
}

/// Normalized database health indicator reported inside `BackendStatusResponse`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseStatusKind {
    Ok,
    Unavailable,
}

/// Predictable, sanitized IPC error codes shared with TypeScript consumers.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    BackendUnavailable,
    BackendStarting,
    BackendShuttingDown,
    BackendExitedUnexpectedly,
    BackendNotReady,
    RequestTimeout,
    InvalidRequest,
    NotFound,
    Conflict,
    InvalidBackendResponse,
    ResponseTooLarge,
    Unauthorized,
    UnexpectedStatus,
    ServiceNotInstalled,
    ServicePermissionDenied,
    ServiceNotListening,
    ServiceSocketInsecure,
    BackendIncompatible,
    EmergencyStopActive,
    StopNotComplete,
    SessionHeld,
    SessionNotHeld,
    RequestExpired,
    ReportDestinationRequired,
    ReportDestinationInvalid,
    OutcomeUnknown,
}

/// Sanitized IPC error payload (never contains tokens, raw env, or stack traces).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IpcError {
    pub code: IpcErrorCode,
    pub message: String,
}

impl IpcError {
    fn new(code: IpcErrorCode, message: &str) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }
}

impl From<BackendClientError> for IpcError {
    fn from(err: BackendClientError) -> Self {
        match err {
            BackendClientError::BackendStarting => Self {
                code: IpcErrorCode::BackendStarting,
                message: "Local backend is starting.".to_string(),
            },
            BackendClientError::BackendShuttingDown => Self {
                code: IpcErrorCode::BackendShuttingDown,
                message: "Local backend is shutting down.".to_string(),
            },
            BackendClientError::BackendExitedUnexpectedly { .. } => Self {
                code: IpcErrorCode::BackendExitedUnexpectedly,
                message: "Local backend exited unexpectedly.".to_string(),
            },
            BackendClientError::BackendUnavailable(_) => Self {
                code: IpcErrorCode::BackendUnavailable,
                message: "Local backend is currently unavailable.".to_string(),
            },
            BackendClientError::BackendNotReady(_) => Self {
                code: IpcErrorCode::BackendNotReady,
                message: "Local backend is reachable but not ready.".to_string(),
            },
            BackendClientError::RequestTimeout => Self {
                code: IpcErrorCode::RequestTimeout,
                message: "Timed out waiting for local backend response.".to_string(),
            },
            BackendClientError::InvalidRequest => Self {
                code: IpcErrorCode::InvalidRequest,
                message: "The submitted request parameters are invalid.".to_string(),
            },
            BackendClientError::NotFound => Self {
                code: IpcErrorCode::NotFound,
                message: "The requested resource was not found.".to_string(),
            },
            BackendClientError::Conflict => Self {
                code: IpcErrorCode::Conflict,
                message: "The request conflicts with an existing resource.".to_string(),
            },
            BackendClientError::InvalidResponse(_) => Self {
                code: IpcErrorCode::InvalidBackendResponse,
                message: "Received an invalid response from the local backend.".to_string(),
            },
            BackendClientError::ResponseTooLarge { .. } => Self {
                code: IpcErrorCode::ResponseTooLarge,
                message: "Local backend response exceeded the allowed size limit.".to_string(),
            },
            BackendClientError::Unauthorized => Self {
                code: IpcErrorCode::Unauthorized,
                message: "Internal backend authentication failed.".to_string(),
            },
            BackendClientError::UnexpectedStatus(status) => Self {
                code: IpcErrorCode::UnexpectedStatus,
                message: format!("Local backend returned unexpected HTTP status {status}."),
            },
            BackendClientError::Socket(problem) => {
                let (code, message) = match problem {
                    SocketProblem::NotInstalled => (
                        IpcErrorCode::ServiceNotInstalled,
                        "The backend service is not installed or its socket is not enabled.",
                    ),
                    SocketProblem::PermissionDenied => (
                        IpcErrorCode::ServicePermissionDenied,
                        "This user is not allowed to use the backend service.",
                    ),
                    SocketProblem::NotListening => (
                        IpcErrorCode::ServiceNotListening,
                        "The backend service socket is not accepting connections.",
                    ),
                    SocketProblem::Insecure => (
                        IpcErrorCode::ServiceSocketInsecure,
                        "The backend socket has unsafe ownership or permissions and was not used.",
                    ),
                };
                Self::new(code, message)
            }
            BackendClientError::Incompatible => Self::new(
                IpcErrorCode::BackendIncompatible,
                "The backend service version does not match this application.",
            ),
            BackendClientError::EmergencyStopActive => Self::new(
                IpcErrorCode::EmergencyStopActive,
                "Emergency stop is active. Reset it before starting new work.",
            ),
            BackendClientError::StopNotComplete => Self::new(
                IpcErrorCode::StopNotComplete,
                "Emergency stop can only be reset after everything is confirmed stopped.",
            ),
            BackendClientError::SessionHeld => Self::new(
                IpcErrorCode::SessionHeld,
                "Another instance controls the backend.",
            ),
            BackendClientError::SessionNotHeld => Self::new(
                IpcErrorCode::SessionNotHeld,
                "This window does not control the backend yet.",
            ),
            BackendClientError::RequestExpired => Self::new(
                IpcErrorCode::RequestExpired,
                "The request expired and was not performed.",
            ),
            BackendClientError::ReportDestinationRequired => Self::new(
                IpcErrorCode::ReportDestinationRequired,
                "No report folder is set and the Desktop could not be found. Choose one in Settings.",
            ),
            BackendClientError::ReportDestinationInvalid => Self::new(
                IpcErrorCode::ReportDestinationInvalid,
                "The report folder was refused or is no longer usable. Choose another in Settings.",
            ),
            BackendClientError::OutcomeUnknown { request_id } => Self::new(
                IpcErrorCode::OutcomeUnknown,
                &format!(
                    "No answer arrived. The change may or may not have happened; check before retrying. Request {request_id}."
                ),
            ),
        }
    }
}

/// Typed IPC response returned by `get_backend_status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackendStatusResponse {
    pub state: BackendStatusKind,
    pub ready: bool,
    pub database: Option<DatabaseStatusKind>,
    pub checked_at: Option<String>,
    pub error: Option<IpcError>,
}

/// Typed IPC response returned by `get_backend_info`.
///
/// Intentionally omits backend runtime environment details to minimize disclosure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackendInfoResponse {
    pub service: String,
    pub version: String,
    pub timestamp: String,
}

/// Typed IPC response returned by `get_preferences` and `update_preferences`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PreferencesResponse {
    pub theme: ThemePreference,
    pub updated_at: Option<String>,
}

/// Strictly validated IPC request accepted by `update_preferences`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdatePreferencesRequest {
    pub theme: ThemePreference,
}

/// Strictly validated IPC request accepted by `list_audit_events`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListAuditEventsRequest {
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    pub event_type: Option<String>,
}

/// Typed read-only audit event DTO returned to the frontend over Tauri IPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventDto {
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

/// Typed paginated read-only audit events list returned by `list_audit_events`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventsResponse {
    pub items: Vec<AuditEventDto>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

/// Core testable implementation of `get_backend_status`.
pub async fn resolve_backend_status(client: &BackendApiClient) -> BackendStatusResponse {
    match client.get_readiness().await {
        Ok(payload) => BackendStatusResponse {
            state: BackendStatusKind::Ready,
            ready: true,
            database: Some(DatabaseStatusKind::Ok),
            checked_at: Some(payload.timestamp),
            error: None,
        },
        Err(BackendClientError::BackendStarting) => BackendStatusResponse {
            state: BackendStatusKind::Starting,
            ready: false,
            database: None,
            checked_at: None,
            error: Some(IpcError::from(BackendClientError::BackendStarting)),
        },
        Err(BackendClientError::BackendShuttingDown) => BackendStatusResponse {
            state: BackendStatusKind::ShuttingDown,
            ready: false,
            database: None,
            checked_at: None,
            error: Some(IpcError::from(BackendClientError::BackendShuttingDown)),
        },
        Err(err @ BackendClientError::BackendExitedUnexpectedly { .. }) => BackendStatusResponse {
            state: BackendStatusKind::ExitedUnexpectedly,
            ready: false,
            database: None,
            checked_at: None,
            error: Some(IpcError::from(err)),
        },
        Err(BackendClientError::BackendNotReady(payload)) => {
            let db_state = if payload.checks.database == "ok" {
                DatabaseStatusKind::Ok
            } else {
                DatabaseStatusKind::Unavailable
            };
            BackendStatusResponse {
                state: BackendStatusKind::Unavailable,
                ready: false,
                database: Some(db_state),
                checked_at: Some(payload.timestamp),
                error: Some(IpcError {
                    code: IpcErrorCode::BackendNotReady,
                    message: "Local backend is reachable but not ready.".to_string(),
                }),
            }
        }
        Err(err) => BackendStatusResponse {
            state: BackendStatusKind::Unavailable,
            ready: false,
            database: None,
            checked_at: None,
            error: Some(IpcError::from(err)),
        },
    }
}

/// Core testable implementation of `get_backend_info`.
pub async fn resolve_backend_info(
    client: &BackendApiClient,
) -> Result<BackendInfoResponse, IpcError> {
    let payload = client.get_health().await.map_err(IpcError::from)?;
    Ok(BackendInfoResponse {
        service: payload.service,
        version: payload.version,
        timestamp: payload.timestamp,
    })
}

/// Core testable implementation of `get_preferences`.
pub async fn resolve_get_preferences(
    client: &BackendApiClient,
) -> Result<PreferencesResponse, IpcError> {
    let payload = client.get_preferences().await.map_err(IpcError::from)?;
    Ok(PreferencesResponse {
        theme: payload.theme,
        updated_at: payload.updated_at,
    })
}

/// Core testable implementation of `update_preferences`.
pub async fn resolve_update_preferences(
    client: &BackendApiClient,
    request: UpdatePreferencesRequest,
) -> Result<PreferencesResponse, IpcError> {
    let payload = client
        .update_preferences(request.theme)
        .await
        .map_err(IpcError::from)?;
    Ok(PreferencesResponse {
        theme: payload.theme,
        updated_at: payload.updated_at,
    })
}

/// Core testable implementation of `list_audit_events`.
pub async fn resolve_list_audit_events(
    client: &BackendApiClient,
    request: ListAuditEventsRequest,
) -> Result<AuditEventsResponse, IpcError> {
    let query = AuditEventsQuery::validate(request.limit, request.offset, request.event_type)
        .map_err(IpcError::from)?;
    let payload = client
        .list_audit_events(query)
        .await
        .map_err(IpcError::from)?;
    Ok(AuditEventsResponse {
        items: payload
            .items
            .into_iter()
            .map(|item| AuditEventDto {
                id: item.id,
                schema_version: item.schema_version,
                event_type: item.event_type,
                actor: item.actor,
                source: item.source,
                outcome: item.outcome,
                resource_type: item.resource_type,
                resource_id: item.resource_id,
                metadata: item.metadata,
                occurred_at: item.occurred_at,
            })
            .collect(),
        total: payload.total,
        limit: payload.limit,
        offset: payload.offset,
    })
}

/// Narrowly scoped Tauri IPC command returning live backend readiness and lifecycle status.
///
/// Uses the public `/api/v1/ready` endpoint over loopback; accepts no arbitrary inputs
/// and never returns backend credentials or environment data.
#[tauri::command]
pub async fn get_backend_status(
    client: State<'_, BackendApiClient>,
) -> Result<BackendStatusResponse, IpcError> {
    Ok(resolve_backend_status(client.inner()).await)
}

/// Narrowly scoped Tauri IPC command returning typed backend service metadata.
///
/// Uses the public `/api/v1/health` endpoint over loopback; accepts no arbitrary inputs
/// and never returns backend credentials or environment data.
#[tauri::command]
pub async fn get_backend_info(
    client: State<'_, BackendApiClient>,
) -> Result<BackendInfoResponse, IpcError> {
    resolve_backend_info(client.inner()).await
}

/// Narrowly scoped Tauri IPC command reading durable local application preferences.
///
/// Authenticates internally via Rust-managed Bearer token without exposing credentials to React.
#[tauri::command]
pub async fn get_preferences(
    client: State<'_, BackendApiClient>,
) -> Result<PreferencesResponse, IpcError> {
    resolve_get_preferences(client.inner()).await
}

/// Narrowly scoped Tauri IPC command updating validated local application preferences.
///
/// Authenticates internally via Rust-managed Bearer token without exposing credentials to React.
#[tauri::command]
pub async fn update_preferences(
    request: UpdatePreferencesRequest,
    client: State<'_, BackendApiClient>,
) -> Result<PreferencesResponse, IpcError> {
    resolve_update_preferences(client.inner(), request).await
}

/// Narrowly scoped, read-only Tauri IPC command listing persisted audit events.
///
/// Authenticates internally via Rust-managed Bearer token without exposing credentials to React.
#[tauri::command]
pub async fn list_audit_events(
    request: Option<ListAuditEventsRequest>,
    client: State<'_, BackendApiClient>,
) -> Result<AuditEventsResponse, IpcError> {
    resolve_list_audit_events(client.inner(), request.unwrap_or_default()).await
}
