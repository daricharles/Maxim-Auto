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

use crate::backend::config::{ApiToken, LOOPBACK_HOST};
use crate::backend::log_lifecycle;
use crate::backend::manager::{ActiveBackendConnection, BackendManager, BackendState};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::redirect::Policy;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// Default maximum response size accepted from the local backend (256 KiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum serialized request body size sent by the Rust client (4 KiB).
pub const MAX_REQUEST_BYTES: usize = 4 * 1024;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendEndpoint {
    Health,
    Ready,
    AuditEventsProbe,
    Preferences,
}

impl BackendEndpoint {
    const fn path(self) -> &'static str {
        match self {
            Self::Health => "/api/v1/health",
            Self::Ready => "/api/v1/ready",
            Self::AuditEventsProbe => "/api/v1/audit/events?limit=1&offset=0",
            Self::Preferences => "/api/v1/settings/preferences",
        }
    }

    const fn requires_auth(self) -> bool {
        match self {
            Self::Health | Self::Ready => false,
            Self::AuditEventsProbe | Self::Preferences => true,
        }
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
            Self::InvalidRequest => write!(f, "backend rejected invalid preference request"),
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
            self.execute_get(BackendEndpoint::Health, false).await?;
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
                        "endpoint": endpoint.path(),
                        "error": mapped.to_string(),
                    }),
                );
                mapped
            })?;

        let status = resp.status().as_u16();
        let bytes = self
            .read_bounded_body(resp, self.config.max_response_bytes)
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
                        serde_json::json!({ "endpoint": endpoint.path(), "status": 503 }),
                    );
                    Err(BackendClientError::UnexpectedStatus(503))
                }
            }
            401 | 403 => {
                log_lifecycle(
                    "ERROR",
                    "backend_client_unauthorized",
                    serde_json::json!({ "endpoint": endpoint.path(), "status": status }),
                );
                Err(BackendClientError::Unauthorized)
            }
            other => {
                log_lifecycle(
                    "WARN",
                    "backend_client_unexpected_status",
                    serde_json::json!({ "endpoint": endpoint.path(), "status": other }),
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
        self.execute_get(BackendEndpoint::AuditEventsProbe, true)
            .await
    }

    /// Query authenticated `GET /api/v1/settings/preferences`.
    pub async fn get_preferences(&self) -> Result<BackendPreferencesPayload, BackendClientError> {
        self.execute_get(BackendEndpoint::Preferences, true).await
    }

    /// Update authenticated `PUT /api/v1/settings/preferences` with a validated theme value.
    pub async fn update_preferences(
        &self,
        theme: ThemePreference,
    ) -> Result<BackendPreferencesPayload, BackendClientError> {
        let payload = BackendPreferencesUpdatePayload { theme };
        self.execute_put_json(BackendEndpoint::Preferences, &payload)
            .await
    }

    async fn execute_put_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        endpoint: BackendEndpoint,
        body: &Req,
    ) -> Result<Resp, BackendClientError> {
        let serialized =
            serde_json::to_vec(body).map_err(|_| BackendClientError::InvalidRequest)?;
        if serialized.len() > MAX_REQUEST_BYTES {
            return Err(BackendClientError::InvalidRequest);
        }

        let (port, maybe_token) = self.resolve_running_target(endpoint.requires_auth())?;
        let url = format!("http://{LOOPBACK_HOST}:{port}{}", endpoint.path());

        let mut req = self
            .http
            .put(&url)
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
                    "endpoint": endpoint.path(),
                    "error": mapped.to_string(),
                }),
            );
            mapped
        })?;

        let status = resp.status().as_u16();
        let bytes = self
            .read_bounded_body(resp, self.config.max_response_bytes)
            .await?;

        match status {
            200 => parse_json_payload(&bytes),
            400 | 422 => {
                log_lifecycle(
                    "WARN",
                    "backend_client_invalid_request",
                    serde_json::json!({ "endpoint": endpoint.path(), "status": status }),
                );
                Err(BackendClientError::InvalidRequest)
            }
            401 | 403 => {
                log_lifecycle(
                    "ERROR",
                    "backend_client_unauthorized",
                    serde_json::json!({ "endpoint": endpoint.path(), "status": status }),
                );
                Err(BackendClientError::Unauthorized)
            }
            other => {
                log_lifecycle(
                    "WARN",
                    "backend_client_unexpected_status",
                    serde_json::json!({ "endpoint": endpoint.path(), "status": other }),
                );
                Err(BackendClientError::UnexpectedStatus(other))
            }
        }
    }

    async fn execute_get<T: DeserializeOwned>(
        &self,
        endpoint: BackendEndpoint,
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
                    "endpoint": endpoint.path(),
                    "error": mapped.to_string(),
                }),
            );
            mapped
        })?;

        let status = resp.status().as_u16();
        let bytes = self
            .read_bounded_body(resp, self.config.max_response_bytes)
            .await?;

        match status {
            200 => parse_json_payload(&bytes),
            401 | 403 => {
                log_lifecycle(
                    "ERROR",
                    "backend_client_unauthorized",
                    serde_json::json!({ "endpoint": endpoint.path(), "status": status }),
                );
                Err(BackendClientError::Unauthorized)
            }
            other => {
                log_lifecycle(
                    "WARN",
                    "backend_client_unexpected_status",
                    serde_json::json!({ "endpoint": endpoint.path(), "status": other }),
                );
                Err(BackendClientError::UnexpectedStatus(other))
            }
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

fn parse_json_payload<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, BackendClientError> {
    serde_json::from_slice::<T>(bytes)
        .map_err(|_| BackendClientError::InvalidResponse("malformed JSON payload".to_string()))
}
