//! Emergency stop, controlling session and close handling (ADR-016).

use crate::backend::client::{BackendApiClient, BackendClientError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often the desktop renews its session in `system_unix` mode.
pub const RENEW_INTERVAL: Duration = Duration::from_secs(10);
/// How long closing the window waits for the stop to be confirmed.
pub const CLOSE_STOP_DEADLINE: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendStopItem {
    pub kind: String,
    pub item_id: String,
    pub state: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendStopStatus {
    /// `idle`, `stopped`, `stopping`, `stop_unconfirmed` or `stop_failed`.
    pub state: String,
    pub latched: bool,
    pub items: Vec<BackendStopItem>,
    pub active_work: u32,
}

/// The controlling session's credentials. Held in memory only and never logged.
#[derive(Clone, Deserialize)]
pub struct SessionCredentials {
    pub session_id: String,
    pub epoch: u64,
    pub secret: String,
}

impl fmt::Debug for SessionCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionCredentials([REDACTED])")
    }
}

pub type SharedSession = Arc<Mutex<Option<SessionCredentials>>>;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Sessions are only enforced for the installed service.
    #[default]
    NotRequired,
    Held,
    HeldElsewhere,
    Unavailable,
}

#[derive(Default)]
struct ControllerState {
    session: SessionState,
    pending_stop: Option<String>,
}

/// Keeps the session alive and delivers a stop that could not be sent earlier.
#[derive(Clone)]
pub struct SessionController {
    client: BackendApiClient,
    state: Arc<Mutex<ControllerState>>,
}

impl SessionController {
    pub fn new(client: BackendApiClient) -> Self {
        Self {
            client,
            state: Arc::default(),
        }
    }

    pub fn session_state(&self) -> SessionState {
        self.lock().session
    }

    pub fn stop_pending(&self) -> bool {
        self.lock().pending_stop.is_some()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ControllerState> {
        self.state
            .lock()
            .expect("session controller mutex poisoned")
    }

    /// Send an emergency stop. If it cannot be delivered it stays pending.
    pub async fn request_stop(
        &self,
        reason: &str,
    ) -> Result<BackendStopStatus, BackendClientError> {
        self.lock().pending_stop = Some(reason.to_string());
        self.deliver_stop(reason).await
    }

    async fn deliver_stop(&self, reason: &str) -> Result<BackendStopStatus, BackendClientError> {
        // Repeating a stop is harmless, so this is the one change that is retried.
        let status = self.client.emergency_stop(reason).await?;
        self.lock().pending_stop = None;
        Ok(status)
    }

    /// One renewal cycle. An undelivered stop always goes out before the session.
    pub async fn tick(&self) {
        let pending = self.lock().pending_stop.clone();
        if let Some(reason) = pending {
            if self.deliver_stop(&reason).await.is_err() {
                return;
            }
        }
        if !self.client.session_required() {
            return;
        }
        let held = self.client.has_session();
        let result = if held {
            self.client.renew_session().await
        } else {
            // Never claim control of a backend that speaks a different contract.
            match self.client.get_health().await {
                Ok(_) => self.client.acquire_session().await,
                Err(err) => Err(err),
            }
        };
        self.lock().session = match result {
            Ok(()) => SessionState::Held,
            Err(BackendClientError::SessionHeld) => SessionState::HeldElsewhere,
            Err(BackendClientError::SessionNotHeld) => {
                self.client.forget_session();
                SessionState::Unavailable
            }
            Err(_) => SessionState::Unavailable,
        };
    }

    /// Give up control. Best effort: an unreleased session expires on the backend.
    pub async fn release(&self) {
        if self.client.has_session() {
            let _ = self.client.release_session().await;
            self.client.forget_session();
        }
    }
}

/// What closing the window found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", tag = "outcome")]
pub enum CloseOutcome {
    /// Nothing is running: safe to exit.
    Safe,
    /// The stop was not confirmed. `state` is never reported as stopped.
    Blocked { state: String },
}

/// Stop active work before exiting and wait, bounded, for confirmation.
pub async fn prepare_close(
    controller: &SessionController,
    deadline: Duration,
    poll: Duration,
) -> CloseOutcome {
    let before = controller.client.get_stop_status().await;
    let busy = match &before {
        Ok(status) => status.active_work > 0 || (status.latched && status.state != "stopped"),
        Err(_) => true,
    };
    if !busy {
        controller.release().await;
        return CloseOutcome::Safe;
    }

    let started = Instant::now();
    let mut state = match controller.request_stop("desktop application closing").await {
        Ok(status) => status.state,
        Err(_) => "unknown".to_string(),
    };
    while state != "stopped" && started.elapsed() < deadline {
        std::thread::sleep(poll);
        controller.tick().await;
        state = match controller.client.get_stop_status().await {
            Ok(status) if status.latched => status.state,
            _ => "unknown".to_string(),
        };
    }
    if state == "stopped" {
        controller.release().await;
        CloseOutcome::Safe
    } else {
        CloseOutcome::Blocked { state }
    }
}
