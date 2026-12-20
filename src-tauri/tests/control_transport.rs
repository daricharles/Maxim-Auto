//! Unix socket transport, socket checks, mode selection, sessions and closing.
//!
//! Every server here is a mock on a temporary Unix socket owned by this user.

#![cfg(unix)]

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cybersentinel_desktop_lib::backend::client::{
    BackendApiClient, BackendClientError, ThemePreference,
};
use cybersentinel_desktop_lib::backend::control::{
    prepare_close, CloseOutcome, SessionController, SessionState,
};
use cybersentinel_desktop_lib::backend::transport::{
    resolve_mode, SocketProblem, SystemSocket, TransportMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

const HEALTH: &str = r#"{"status":"ok","service":"CyberSentinelAI","version":"0.1.0","environment":"testing","timestamp":"2026-12-20T00:00:00Z","transport":"system_unix","api_contract":1}"#;
const SESSION: &str = r#"{"session_id":"s1","epoch":3,"secret":"top-secret","ttl_seconds":60}"#;

/// A private directory holding one socket, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("cs-{}-{name}", std::process::id()));
        std::fs::create_dir(&path).expect("temp dir");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn socket(&self) -> SystemSocket {
        SystemSocket {
            path: self.0.join("api.sock"),
            // SAFETY: geteuid has no preconditions and cannot fail.
            parent_owner: unsafe { libc::geteuid() },
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bind(path: &Path) -> UnixListener {
    let listener = UnixListener::bind(path).expect("bind");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener
}

/// Status line and body, or `None` to close without answering.
type Reply = Option<(u16, String)>;

fn serve(
    listener: UnixListener,
    respond: impl Fn(&str) -> Reply + Send + 'static,
) -> Arc<Mutex<Vec<String>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let request = loop {
                let n = stream.read(&mut chunk).await.unwrap_or(0);
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).into_owned();
                let complete = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    body.len() >= length
                });
                if complete || n == 0 {
                    break text;
                }
            };
            log.lock().unwrap().push(request.clone());
            if let Some((status, body)) = respond(&request) {
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        }
    });
    seen
}

fn stop_status(state: &str, active: u32) -> String {
    let latched = state != "idle";
    format!(r#"{{"state":"{state}","latched":{latched},"items":[],"active_work":{active}}}"#)
}

fn line(request: &str) -> &str {
    request.lines().next().unwrap_or_default()
}

#[test]
fn unknown_or_conflicting_transport_settings_are_errors() {
    let env = |pairs: &'static [(&str, &str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| (*v).to_string())
        }
    };
    assert_eq!(
        resolve_mode(env(&[]), true),
        Ok(TransportMode::DevelopmentTcp)
    );
    assert_eq!(resolve_mode(env(&[]), false), Ok(TransportMode::SystemUnix));
    assert!(resolve_mode(env(&[("CYBERSENTINEL_TRANSPORT", "tcp")]), true).is_err());
    for extra in ["CYBERSENTINEL_API_TOKEN", "CYBERSENTINEL_DEV_BACKEND"] {
        let lookup = move |name: &str| {
            (name == extra || name == "CYBERSENTINEL_TRANSPORT").then(|| {
                if name == extra {
                    "1".to_string()
                } else {
                    "system_unix".to_string()
                }
            })
        };
        assert!(resolve_mode(lookup, false).is_err(), "{extra}");
    }
}

#[tokio::test]
async fn only_a_private_socket_in_a_protected_directory_is_used() {
    let dir = Dir::new("checks");
    let socket = dir.socket();
    assert_eq!(socket.verify(), Err(SocketProblem::NotInstalled));

    let listener = bind(&socket.path);
    assert_eq!(socket.verify(), Ok(()));

    std::fs::set_permissions(&socket.path, std::fs::Permissions::from_mode(0o660)).unwrap();
    assert_eq!(socket.verify(), Err(SocketProblem::Insecure));
    std::fs::set_permissions(&socket.path, std::fs::Permissions::from_mode(0o600)).unwrap();

    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(socket.verify(), Err(SocketProblem::Insecure));
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut wrong_owner = socket.clone();
    wrong_owner.parent_owner += 1;
    assert_eq!(wrong_owner.verify(), Err(SocketProblem::Insecure));

    let mut linked = socket.clone();
    linked.path = dir.0.join("link.sock");
    symlink(&socket.path, &linked.path).unwrap();
    assert_eq!(linked.verify(), Err(SocketProblem::Insecure));

    // A socket nobody is listening on is reported as such, with no fallback.
    drop(listener);
    let client = BackendApiClient::system(socket).unwrap();
    assert_eq!(
        client.get_preferences().await.unwrap_err(),
        BackendClientError::Socket(SocketProblem::NotListening)
    );
}

#[tokio::test]
async fn changes_carry_request_metadata_and_never_a_token() {
    let dir = Dir::new("changes");
    let socket = dir.socket();
    let seen = serve(bind(&socket.path), |request| {
        Some(match line(request) {
            l if l.starts_with("GET /api/v1/health") => (200, HEALTH.to_string()),
            l if l.starts_with("POST /api/v1/control/session") => (201, SESSION.to_string()),
            l if l.starts_with("PUT /api/v1/settings/preferences") => {
                (200, r#"{"theme":"dark","updated_at":null}"#.to_string())
            }
            _ => (
                409,
                r#"{"error":{"code":"emergency_stop_active","message":"x"}}"#.to_string(),
            ),
        })
    });
    let client = BackendApiClient::system(socket).unwrap();
    let controller = SessionController::new(client.clone());

    controller.tick().await;
    assert_eq!(controller.session_state(), SessionState::Held);
    client
        .update_preferences(ThemePreference::Dark)
        .await
        .unwrap();
    assert_eq!(
        client.release_session().await.unwrap_err(),
        BackendClientError::EmergencyStopActive
    );

    let seen = seen.lock().unwrap();
    let put = seen
        .iter()
        .find(|r| r.starts_with("PUT /api/v1/settings"))
        .unwrap()
        .to_ascii_lowercase();
    for header in [
        "idempotency-key: ",
        "x-request-expires-at: ",
        "x-cs-session-id: s1",
        "x-cs-session-epoch: 3",
        "x-cs-session-secret: top-secret",
    ] {
        assert!(put.contains(header), "{header}");
    }
    assert!(seen
        .iter()
        .all(|r| !r.to_ascii_lowercase().contains("authorization:")));
}

#[tokio::test]
async fn an_unanswered_change_is_unknown_and_is_not_retried() {
    let dir = Dir::new("unknown");
    let socket = dir.socket();
    let seen = serve(bind(&socket.path), |_| None);
    let client = BackendApiClient::system(socket).unwrap();

    let err = client
        .update_preferences(ThemePreference::Light)
        .await
        .unwrap_err();

    assert!(
        matches!(err, BackendClientError::OutcomeUnknown { .. }),
        "{err:?}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_incompatible_backend_is_never_claimed() {
    let dir = Dir::new("contract");
    let socket = dir.socket();
    let seen = serve(bind(&socket.path), |_| {
        Some((
            200,
            HEALTH.replace("\"api_contract\":1", "\"api_contract\":2"),
        ))
    });
    let client = BackendApiClient::system(socket).unwrap();
    let controller = SessionController::new(client.clone());

    controller.tick().await;

    assert_eq!(controller.session_state(), SessionState::Unavailable);
    assert_eq!(
        client.get_readiness().await.unwrap_err(),
        BackendClientError::Incompatible
    );
    assert!(seen.lock().unwrap().iter().all(|r| r.starts_with("GET ")));
}

#[tokio::test]
async fn an_undelivered_stop_is_sent_before_the_session_is_renewed() {
    let dir = Dir::new("pending");
    let socket = dir.socket();
    let client = BackendApiClient::system(socket.clone()).unwrap();
    let controller = SessionController::new(client);

    assert!(controller.request_stop("test").await.is_err());
    assert!(controller.stop_pending());

    let seen = serve(bind(&socket.path), |request| {
        Some(match line(request) {
            l if l.starts_with("GET /api/v1/health") => (200, HEALTH.to_string()),
            l if l.starts_with("POST /api/v1/control/session") => (201, SESSION.to_string()),
            _ => (200, stop_status("stopped", 0)),
        })
    });
    controller.tick().await;

    assert!(!controller.stop_pending());
    let seen = seen.lock().unwrap();
    assert!(seen[0].starts_with("POST /api/v1/control/emergency-stop "));
    assert!(seen
        .iter()
        .any(|r| r.starts_with("POST /api/v1/control/session")));
}

async fn close_against(
    name: &str,
    respond: impl Fn(&str) -> Reply + Send + 'static,
) -> (CloseOutcome, Vec<String>) {
    let dir = Dir::new(name);
    let socket = dir.socket();
    let seen = serve(bind(&socket.path), respond);
    let controller = SessionController::new(BackendApiClient::system(socket).unwrap());
    // The mock server runs on this runtime, so the flow's blocking poll is kept short.
    let outcome = tokio::task::LocalSet::new()
        .run_until(prepare_close(
            &controller,
            Duration::from_millis(0),
            Duration::from_millis(1),
        ))
        .await;
    let lines = seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| line(r).to_string())
        .collect();
    (outcome, lines)
}

#[tokio::test]
async fn closing_an_idle_application_sends_no_stop() {
    let (outcome, lines) = close_against("idle", |_| Some((200, stop_status("idle", 0)))).await;
    assert_eq!(outcome, CloseOutcome::Safe);
    assert!(lines.iter().all(|l| !l.contains("emergency-stop")));
}

#[tokio::test]
async fn closing_with_active_work_stops_and_waits_for_confirmation() {
    let (outcome, lines) = close_against("busy", |request| {
        Some(match line(request) {
            l if l.starts_with("GET /api/v1/control/status") => (200, stop_status("idle", 2)),
            _ => (200, stop_status("stopped", 0)),
        })
    })
    .await;
    assert_eq!(outcome, CloseOutcome::Safe);
    assert!(lines
        .iter()
        .any(|l| l.starts_with("POST /api/v1/control/emergency-stop")));
}

#[tokio::test]
async fn closing_reports_an_unconfirmed_stop_and_never_calls_it_stopped() {
    let (outcome, _) = close_against("unconfirmed", |request| {
        Some(match line(request) {
            l if l.starts_with("GET /api/v1/control/status") => (200, stop_status("idle", 1)),
            _ => (200, stop_status("stop_unconfirmed", 1)),
        })
    })
    .await;
    assert_eq!(
        outcome,
        CloseOutcome::Blocked {
            state: "stop_unconfirmed".to_string()
        }
    );
}
