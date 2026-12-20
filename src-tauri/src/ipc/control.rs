//! Tauri commands for emergency stop, control state and closing.

use crate::backend::client::BackendApiClient;
use crate::backend::control::{BackendStopStatus, SessionController, SessionState};
use crate::ipc::commands::IpcError;
use serde::Serialize;
use tauri::{AppHandle, State};

/// Reason recorded by the backend for a stop pressed in the desktop.
const OPERATOR_STOP_REASON: &str = "stopped by the operator from the desktop";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlStateResponse {
    pub session: SessionState,
    /// A stop was requested and has not reached the backend yet.
    pub stop_pending: bool,
    /// Absent when the backend could not be asked. Never assume it is stopped.
    pub stop: Option<BackendStopStatus>,
    pub error: Option<IpcError>,
}

pub async fn resolve_control_state(
    client: &BackendApiClient,
    controller: &SessionController,
) -> ControlStateResponse {
    let (stop, error) = match client.get_stop_status().await {
        Ok(status) => (Some(status), None),
        Err(err) => (None, Some(IpcError::from(err))),
    };
    ControlStateResponse {
        session: controller.session_state(),
        stop_pending: controller.stop_pending(),
        stop,
        error,
    }
}

#[tauri::command]
pub async fn get_control_state(
    client: State<'_, BackendApiClient>,
    controller: State<'_, SessionController>,
) -> Result<ControlStateResponse, IpcError> {
    Ok(resolve_control_state(client.inner(), controller.inner()).await)
}

#[tauri::command]
pub async fn emergency_stop(
    controller: State<'_, SessionController>,
) -> Result<BackendStopStatus, IpcError> {
    controller
        .request_stop(OPERATOR_STOP_REASON)
        .await
        .map_err(IpcError::from)
}

#[tauri::command]
pub async fn reset_emergency_stop(
    client: State<'_, BackendApiClient>,
) -> Result<BackendStopStatus, IpcError> {
    client.reset_emergency_stop().await.map_err(IpcError::from)
}

/// Exit after the operator has been told that the stop was not confirmed.
#[tauri::command]
pub async fn close_anyway(
    app: AppHandle,
    controller: State<'_, SessionController>,
) -> Result<(), IpcError> {
    controller.release().await;
    app.exit(0);
    Ok(())
}
