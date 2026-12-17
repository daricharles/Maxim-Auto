//! Unit and integration tests for Phase 2C.2:
//! Secure Rust-Mediated IPC and Typed Backend Communication.

use cybersentinel_desktop_lib::backend::client::{
    AuditEventsQuery, AuditOutcome, BackendApiClient, BackendApiClientConfig, BackendClientError,
    ThemePreference,
};
use cybersentinel_desktop_lib::backend::config::{
    BackendError, BackendExecutable, BackendExecutableResolver, BackendExecutionMode,
    BackendRuntimeConfig, ChildLaunchSpec,
};
use cybersentinel_desktop_lib::backend::health::{ReadinessOutcome, ReadinessProbe};
use cybersentinel_desktop_lib::backend::manager::BackendManager;
use cybersentinel_desktop_lib::backend::process::{ManagedProcess, ProcessLauncher};
use cybersentinel_desktop_lib::ipc::commands::{
    resolve_backend_info, resolve_backend_status, resolve_get_preferences,
    resolve_list_audit_events, resolve_update_preferences, BackendStatusKind, DatabaseStatusKind,
    IpcErrorCode, ListAuditEventsRequest, UpdatePreferencesRequest,
};
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cybersentinel_ipc_{prefix}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn dummy_executable() -> BackendExecutable {
    BackendExecutable {
        mode: BackendExecutionMode::DevelopmentVenv,
        program: PathBuf::from("/usr/bin/python3"),
        working_dir: PathBuf::from("/tmp"),
        alembic_ini: Some(PathBuf::from("/tmp/alembic.ini")),
    }
}

type TerminateGate = (mpsc::SyncSender<()>, Arc<Mutex<Option<mpsc::Receiver<()>>>>);

struct StubProcess {
    exit_code: Arc<Mutex<Option<Option<i32>>>>,
    on_terminate: Option<TerminateGate>,
}

impl ManagedProcess for StubProcess {
    fn pid(&self) -> u32 {
        50_001
    }

    fn try_wait(&mut self) -> Result<Option<Option<i32>>, BackendError> {
        Ok(*self.exit_code.lock().unwrap())
    }

    fn signal_terminate(&mut self) -> Result<(), BackendError> {
        if let Some((entered_tx, release_rx_slot)) = &self.on_terminate {
            let _ = entered_tx.try_send(());
            if let Some(rx) = release_rx_slot.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
        }
        *self.exit_code.lock().unwrap() = Some(Some(0));
        Ok(())
    }

    fn force_kill(&mut self) -> Result<(), BackendError> {
        *self.exit_code.lock().unwrap() = Some(None);
        Ok(())
    }

    fn wait_reap(&mut self) -> Result<Option<i32>, BackendError> {
        Ok(self.exit_code.lock().unwrap().flatten())
    }
}

struct StubLauncher {
    exit_code: Arc<Mutex<Option<Option<i32>>>>,
    captured_token: Arc<Mutex<Option<String>>>,
    on_terminate: Option<TerminateGate>,
}

impl StubLauncher {
    fn new() -> Self {
        Self {
            exit_code: Arc::new(Mutex::new(None)),
            captured_token: Arc::new(Mutex::new(None)),
            on_terminate: None,
        }
    }

    fn with_blocking_terminate() -> (Self, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let launcher = Self {
            exit_code: Arc::new(Mutex::new(None)),
            captured_token: Arc::new(Mutex::new(None)),
            on_terminate: Some((entered_tx, Arc::new(Mutex::new(Some(release_rx))))),
        };
        (launcher, entered_rx, release_tx)
    }
}

impl ProcessLauncher for StubLauncher {
    fn run_migrations(
        &self,
        _spec: &ChildLaunchSpec,
        _timeout: Duration,
    ) -> Result<(), BackendError> {
        Ok(())
    }

    fn spawn_backend(
        &self,
        spec: &ChildLaunchSpec,
        _redacted_secret: Option<Arc<String>>,
    ) -> Result<Box<dyn ManagedProcess>, BackendError> {
        *self.captured_token.lock().unwrap() = spec.env.get("CYBERSENTINEL_API_TOKEN").cloned();
        Ok(Box::new(StubProcess {
            exit_code: Arc::clone(&self.exit_code),
            on_terminate: self.on_terminate.clone(),
        }))
    }
}

struct ControlledProbe {
    ready: Arc<AtomicBool>,
    first_probe_tx: Mutex<Option<mpsc::SyncSender<()>>>,
}

impl ControlledProbe {
    fn ready() -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(true)),
            first_probe_tx: Mutex::new(None),
        }
    }

    fn gated() -> (Self, Arc<AtomicBool>, mpsc::Receiver<()>) {
        let ready = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::sync_channel(1);
        let probe = Self {
            ready: Arc::clone(&ready),
            first_probe_tx: Mutex::new(Some(tx)),
        };
        (probe, ready, rx)
    }
}

impl ReadinessProbe for ControlledProbe {
    fn check_ready(&self, _port: u16, _timeout: Duration) -> ReadinessOutcome {
        if let Some(tx) = self.first_probe_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if self.ready.load(Ordering::SeqCst) {
            ReadinessOutcome::Ready
        } else {
            ReadinessOutcome::NotReady("waiting".to_string())
        }
    }
}

/// Spawn a local loopback TCP HTTP server serving a fixed list of sequential raw responses.
async fn spawn_mock_http_sequence(responses: Vec<(Vec<u8>, Duration)>) -> u16 {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock loopback server");
    let port = listener.local_addr().expect("local addr").port();

    tokio::spawn(async move {
        for (raw_response, delay) in responses {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = socket.read(&mut req_buf).await;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let _ = socket.write_all(&raw_response).await;
                let _ = socket.shutdown().await;
            }
        }
    });

    port
}

async fn spawn_mock_http_server(raw_response: Vec<u8>, delay: Duration) -> u16 {
    spawn_mock_http_sequence(vec![(raw_response, delay)]).await
}

fn running_manager_pointed_at(port: u16) -> (Arc<BackendManager>, Arc<StubLauncher>, PathBuf) {
    let dir = temp_test_dir("stub_mgr");
    let mut cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    cfg.poll_interval = Duration::from_millis(10);
    let launcher = Arc::new(StubLauncher::new());
    let manager = Arc::new(BackendManager::with_components(
        cfg,
        launcher.clone(),
        Arc::new(ControlledProbe::ready()),
        Arc::new(move || Ok(port)),
    ));
    let started_port = manager.start().expect("stub manager start");
    assert_eq!(started_port, port);
    (manager, launcher, dir)
}

// ---------------------------------------------------------------------------
// 1. Real end-to-end FastAPI typed IPC & internal authentication tests (M-2, L-1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_fastapi_ipc_commands_and_authenticated_client_succeed_without_token_or_env_leak() {
    let executable = BackendExecutableResolver::resolve_development(None)
        .expect("dev backend/.venv/bin/python must exist");
    let data_dir = temp_test_dir("real_ipc");
    let mut cfg = BackendRuntimeConfig::new(executable, data_dir.clone());
    cfg.startup_timeout = Duration::from_secs(20);
    cfg.graceful_shutdown_timeout = Duration::from_secs(5);

    let manager = Arc::new(BackendManager::new(cfg));
    let start_mgr = Arc::clone(&manager);
    let port = tokio::task::spawn_blocking(move || start_mgr.start())
        .await
        .expect("join start")
        .expect("real backend start");

    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client init");

    // 1. get_backend_status returns Ready + database ok
    let status = resolve_backend_status(&client).await;
    assert_eq!(status.state, BackendStatusKind::Ready);
    assert!(status.ready);
    assert_eq!(status.database, Some(DatabaseStatusKind::Ok));
    assert!(status.checked_at.is_some());
    assert!(status.error.is_none());

    // 2. get_backend_info returns minimal typed service metadata (NO environment field)
    let info = resolve_backend_info(&client)
        .await
        .expect("get_backend_info should succeed");
    assert_eq!(info.service, "CyberSentinelAI");
    assert_eq!(info.version, "0.1.0");
    assert!(!info.timestamp.is_empty());

    let status_json = serde_json::to_string(&status).expect("serialize status");
    let info_json = serde_json::to_string(&info).expect("serialize info");
    assert!(status_json.contains("\"checkedAt\""));
    assert!(
        !info_json.contains("\"environment\""),
        "BackendInfoResponse must not expose backend environment"
    );

    // 3. Authenticated internal request succeeds using BackendManager's single managed token
    let audit_probe = client
        .probe_authenticated_audit()
        .await
        .expect("authenticated internal request should succeed with managed token");
    assert_eq!(audit_probe.limit, 1);
    assert_eq!(audit_probe.offset, 0);

    // 4. Test missing and invalid Bearer auth directly using a test-only HTTP client (M-2)
    let test_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .expect("test http client");
    let audit_url = format!("http://127.0.0.1:{port}/api/v1/audit/events?limit=1&offset=0");

    let missing_resp = test_http
        .get(&audit_url)
        .send()
        .await
        .expect("send missing");
    assert_eq!(missing_resp.status().as_u16(), 401);

    let wrong_resp = test_http
        .get(&audit_url)
        .header("Authorization", "Bearer definitely-wrong-token")
        .send()
        .await
        .expect("send wrong");
    assert_eq!(wrong_resp.status().as_u16(), 401);

    let stop_mgr = Arc::clone(&manager);
    tokio::task::spawn_blocking(move || stop_mgr.shutdown())
        .await
        .expect("join shutdown")
        .expect("clean shutdown");

    let _ = fs::remove_dir_all(&data_dir);
}

// ---------------------------------------------------------------------------
// 2. Lifecycle states: stopped, starting, stopping, exited unexpectedly, concurrent race (M-1, L-3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ipc_commands_report_unavailable_when_backend_is_stopped() {
    let dir = temp_test_dir("stopped");
    let cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    let manager = Arc::new(BackendManager::with_components(
        cfg,
        Arc::new(StubLauncher::new()),
        Arc::new(ControlledProbe::ready()),
        Arc::new(|| Ok(19400)),
    ));
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let status = resolve_backend_status(&client).await;
    assert_eq!(status.state, BackendStatusKind::Unavailable);
    assert!(!status.ready);
    assert_eq!(
        status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::BackendUnavailable)
    );

    let info_err = resolve_backend_info(&client)
        .await
        .expect_err("info should fail when stopped");
    assert_eq!(info_err.code, IpcErrorCode::BackendUnavailable);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ipc_commands_report_starting_while_backend_is_booting() {
    let dir = temp_test_dir("starting");
    let mut cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    cfg.startup_timeout = Duration::from_secs(5);
    cfg.poll_interval = Duration::from_millis(10);

    let (probe, ready_flag, probe_entered_rx) = ControlledProbe::gated();
    let manager = Arc::new(BackendManager::with_components(
        cfg,
        Arc::new(StubLauncher::new()),
        Arc::new(probe),
        Arc::new(|| Ok(19401)),
    ));
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let start_mgr = Arc::clone(&manager);
    let start_handle = thread::spawn(move || start_mgr.start());

    // Deterministic wait until startup thread enters readiness polling (state == Starting)
    probe_entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("probe should be entered");

    let status = resolve_backend_status(&client).await;
    assert_eq!(status.state, BackendStatusKind::Starting);
    assert!(!status.ready);
    assert_eq!(
        status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::BackendStarting)
    );

    let info_err = resolve_backend_info(&client)
        .await
        .expect_err("info should report starting");
    assert_eq!(info_err.code, IpcErrorCode::BackendStarting);

    ready_flag.store(true, Ordering::SeqCst);
    start_handle
        .join()
        .expect("join")
        .expect("start should complete");
    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ipc_commands_report_shutting_down_while_backend_is_stopping() {
    let dir = temp_test_dir("stopping");
    let mut cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    cfg.poll_interval = Duration::from_millis(10);
    cfg.graceful_shutdown_timeout = Duration::from_secs(5);

    let (launcher, stopping_entered_rx, release_terminate_tx) =
        StubLauncher::with_blocking_terminate();
    let manager = Arc::new(BackendManager::with_components(
        cfg,
        Arc::new(launcher),
        Arc::new(ControlledProbe::ready()),
        Arc::new(|| Ok(19403)),
    ));
    manager.start().expect("start");
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    // Begin shutdown on a worker thread and deterministically pause inside Stopping
    let shutdown_mgr = Arc::clone(&manager);
    let shutdown_handle = thread::spawn(move || shutdown_mgr.shutdown());

    stopping_entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("manager must enter Stopping state");

    let status = resolve_backend_status(&client).await;
    assert_eq!(status.state, BackendStatusKind::ShuttingDown);
    assert!(!status.ready);
    assert_eq!(
        status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::BackendShuttingDown)
    );

    let info_err = resolve_backend_info(&client)
        .await
        .expect_err("info must report shutting down");
    assert_eq!(info_err.code, IpcErrorCode::BackendShuttingDown);

    // Release shutdown and confirm clean transition to Stopped
    let _ = release_terminate_tx.send(());
    shutdown_handle
        .join()
        .expect("join shutdown")
        .expect("shutdown succeeds");

    let after_status = resolve_backend_status(&client).await;
    assert_eq!(after_status.state, BackendStatusKind::Unavailable);
    assert_eq!(
        after_status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::BackendUnavailable)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn in_flight_request_racing_with_shutdown_is_mapped_safely_without_deadlock() {
    // Deterministic loopback server: accepts connection, signals request-in-flight,
    // then drops socket abruptly when told, simulating backend termination mid-request.
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (in_flight_tx, in_flight_rx) = oneshot::channel::<()>();
    let (drop_conn_tx, drop_conn_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let _ = in_flight_tx.send(());
            let _ = drop_conn_rx.await;
            drop(socket);
        }
    });

    let dir = temp_test_dir("inflight_race");
    let mut cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    cfg.poll_interval = Duration::from_millis(10);
    cfg.graceful_shutdown_timeout = Duration::from_secs(5);

    let (launcher, stopping_entered_rx, release_terminate_tx) =
        StubLauncher::with_blocking_terminate();
    let manager = Arc::new(BackendManager::with_components(
        cfg,
        Arc::new(launcher),
        Arc::new(ControlledProbe::ready()),
        Arc::new(move || Ok(port)),
    ));
    manager.start().expect("start");
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    // Launch IPC request concurrently and wait deterministically until TCP request is in-flight
    let req_client = client.clone();
    let req_task = tokio::spawn(async move { resolve_backend_status(&req_client).await });
    in_flight_rx
        .await
        .expect("server must observe in-flight request");

    // Start shutdown while request is mid-flight, pause deterministically in Stopping
    let shutdown_mgr = Arc::clone(&manager);
    let shutdown_handle = thread::spawn(move || shutdown_mgr.shutdown());
    stopping_entered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("shutdown must enter Stopping");

    // Now drop the backend socket while manager is in Stopping
    let _ = drop_conn_tx.send(());
    let status = req_task.await.expect("in-flight task join");
    assert_eq!(status.state, BackendStatusKind::ShuttingDown);
    assert!(!status.ready);
    assert_eq!(
        status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::BackendShuttingDown)
    );

    // Finish shutdown cleanly
    let _ = release_terminate_tx.send(());
    shutdown_handle
        .join()
        .expect("join shutdown")
        .expect("shutdown ok");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ipc_commands_report_unexpected_exit_after_backend_crash() {
    let (manager, launcher, dir) = running_manager_pointed_at(19402);
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    *launcher.exit_code.lock().unwrap() = Some(Some(137));

    for _ in 0..40 {
        let status = resolve_backend_status(&client).await;
        if status.state == BackendStatusKind::ExitedUnexpectedly {
            assert!(!status.ready);
            assert_eq!(
                status.error.as_ref().map(|e| e.code),
                Some(IpcErrorCode::BackendExitedUnexpectedly)
            );
            let info_err = resolve_backend_info(&client)
                .await
                .expect_err("info should fail after crash");
            assert_eq!(info_err.code, IpcErrorCode::BackendExitedUnexpectedly);
            manager.shutdown().expect("shutdown");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    panic!("BackendManager monitor did not transition to ExitedUnexpectedly in time");
}

// ---------------------------------------------------------------------------
// 3. HTTP security & error paths: redirects, 503, timeout, status, JSON, oversized, token leaks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_302_redirects_are_not_followed_and_never_forward_authorization() {
    // Target server that must NEVER be contacted by a redirected request
    let target_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind redirect target");
    let target_port = target_listener.local_addr().expect("target addr").port();
    let target_hit = Arc::new(AtomicBool::new(false));
    let target_hit_clone = Arc::clone(&target_hit);
    let target_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            target_hit_clone.store(true, Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        }
    });

    let redirect_resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();

    // Serve two 302 responses: one for unauthenticated health, one for authenticated audit probe
    let primary_port = spawn_mock_http_sequence(vec![
        (redirect_resp.clone(), Duration::ZERO),
        (redirect_resp, Duration::ZERO),
    ])
    .await;

    let (manager, _launcher, dir) = running_manager_pointed_at(primary_port);
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let health_err = client
        .get_health()
        .await
        .expect_err("302 redirect on health must not be followed");
    assert_eq!(health_err, BackendClientError::UnexpectedStatus(302));

    let auth_err = client
        .probe_authenticated_audit()
        .await
        .expect_err("302 redirect on authenticated endpoint must not be followed");
    assert_eq!(auth_err, BackendClientError::UnexpectedStatus(302));

    assert!(
        !target_hit.load(Ordering::SeqCst),
        "Redirect target must NEVER be contacted or receive Authorization header"
    );

    target_task.abort();
    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn actual_api_token_value_never_appears_in_ipc_responses_or_sanitized_errors() {
    let dir = temp_test_dir("token_leak_check");
    let mut cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    cfg.poll_interval = Duration::from_millis(10);
    let launcher = Arc::new(StubLauncher::new());

    // Allocate mock server that echoes the captured token inside error bodies
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();

    let manager = Arc::new(BackendManager::with_components(
        cfg,
        launcher.clone(),
        Arc::new(ControlledProbe::ready()),
        Arc::new(move || Ok(port)),
    ));
    manager.start().expect("start");
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let secret_token = launcher
        .captured_token
        .lock()
        .unwrap()
        .clone()
        .expect("token captured in child env");
    assert_eq!(secret_token.len(), 64);

    let tok_for_server = secret_token.clone();
    tokio::spawn(async move {
        let payloads = [
            // 1. Valid 200 readiness
            r#"{"status":"ready","checks":{"database":"ok"},"timestamp":"2026-12-17T19:00:00Z"}"#.to_string(),
            // 2. Valid 200 health
            r#"{"status":"ok","service":"CyberSentinelAI","version":"0.1.0","environment":"testing","timestamp":"2026-12-17T19:00:00Z"}"#.to_string(),
            // 3. 500 error body trying to echo the real API token
            format!("CRASH LEAK token={tok_for_server}"),
            // 4. 401 unauthorized body trying to echo the real API token
            format!("UNAUTHORIZED token={tok_for_server}"),
            // 5. Malformed JSON trying to echo the real API token
            format!("not-json-{tok_for_server}"),
        ];
        let statuses = [
            "200 OK",
            "200 OK",
            "500 Internal Server Error",
            "401 Unauthorized",
            "200 OK",
        ];
        for (status_line, body) in statuses.into_iter().zip(payloads) {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let raw = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(raw.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        }
    });

    // 1. Serialized BackendStatusResponse
    let status = resolve_backend_status(&client).await;
    assert_eq!(status.state, BackendStatusKind::Ready);
    let status_json = serde_json::to_string(&status).unwrap();
    assert!(!status_json.contains(&secret_token));

    // 2. Serialized BackendInfoResponse
    let info = resolve_backend_info(&client).await.unwrap();
    let info_json = serde_json::to_string(&info).unwrap();
    assert!(!info_json.contains(&secret_token));
    assert!(!info_json.contains("\"environment\""));

    // 3. Serialized 500 IpcError
    let err_500 = resolve_backend_info(&client).await.unwrap_err();
    let err_500_json = serde_json::to_string(&err_500).unwrap();
    assert_eq!(err_500.code, IpcErrorCode::UnexpectedStatus);
    assert!(!err_500_json.contains(&secret_token));

    // 4. Serialized 401 Unauthorized error from authenticated probe
    let err_401 = client.probe_authenticated_audit().await.unwrap_err();
    assert_eq!(err_401, BackendClientError::Unauthorized);
    let ipc_401_json =
        serde_json::to_string(&cybersentinel_desktop_lib::ipc::IpcError::from(err_401)).unwrap();
    assert!(!ipc_401_json.contains(&secret_token));

    // 5. Serialized malformed JSON IpcError
    let err_bad_json = resolve_backend_info(&client).await.unwrap_err();
    let err_bad_json_str = serde_json::to_string(&err_bad_json).unwrap();
    assert_eq!(err_bad_json.code, IpcErrorCode::InvalidBackendResponse);
    assert!(!err_bad_json_str.contains(&secret_token));

    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn invalid_status_values_in_health_and_readiness_are_rejected() {
    let bad_health_body = r#"{"status":"degraded","service":"CyberSentinelAI","version":"0.1.0","environment":"testing","timestamp":"2026-12-17T19:00:00Z"}"#;
    let bad_ready_status = r#"{"status":"unknown_state","checks":{"database":"ok"},"timestamp":"2026-12-17T19:00:00Z"}"#;
    let bad_ready_db =
        r#"{"status":"ready","checks":{"database":"corrupt"},"timestamp":"2026-12-17T19:00:00Z"}"#;
    let bad_502 = "Bad Gateway";

    let resp = |status_line: &str, body: &str| {
        format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    };

    let port = spawn_mock_http_sequence(vec![
        (resp("200 OK", bad_health_body), Duration::ZERO),
        (resp("200 OK", bad_ready_status), Duration::ZERO),
        (resp("200 OK", bad_ready_db), Duration::ZERO),
        (resp("502 Bad Gateway", bad_502), Duration::ZERO),
    ])
    .await;

    let (manager, _launcher, dir) = running_manager_pointed_at(port);
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    // 1. Invalid health status on 200 OK
    let health_err = resolve_backend_info(&client).await.unwrap_err();
    assert_eq!(health_err.code, IpcErrorCode::InvalidBackendResponse);

    // 2. Invalid readiness status value on 200 OK
    let ready_bad_status = resolve_backend_status(&client).await;
    assert_eq!(ready_bad_status.state, BackendStatusKind::Unavailable);
    assert_eq!(
        ready_bad_status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::InvalidBackendResponse)
    );

    // 3. Invalid readiness database check value on 200 OK
    let ready_bad_db = resolve_backend_status(&client).await;
    assert_eq!(ready_bad_db.state, BackendStatusKind::Unavailable);
    assert_eq!(
        ready_bad_db.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::InvalidBackendResponse)
    );

    // 4. Unexpected HTTP 502 status on readiness
    let ready_502 = resolve_backend_status(&client).await;
    assert_eq!(ready_502.state, BackendStatusKind::Unavailable);
    assert_eq!(
        ready_502.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::UnexpectedStatus)
    );

    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn backend_not_ready_503_is_mapped_cleanly() {
    let body = r#"{"status":"not_ready","checks":{"database":"unavailable"},"timestamp":"2026-12-17T19:00:00Z"}"#;
    let raw = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let port = spawn_mock_http_server(raw.into_bytes(), Duration::ZERO).await;
    let (manager, _launcher, dir) = running_manager_pointed_at(port);
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let status = resolve_backend_status(&client).await;
    assert_eq!(status.state, BackendStatusKind::Unavailable);
    assert!(!status.ready);
    assert_eq!(status.database, Some(DatabaseStatusKind::Unavailable));
    assert_eq!(
        status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::BackendNotReady)
    );

    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn request_timeout_is_handled_safely() {
    let body =
        r#"{"status":"ready","checks":{"database":"ok"},"timestamp":"2026-12-17T19:00:00Z"}"#;
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let port = spawn_mock_http_server(raw.into_bytes(), Duration::from_millis(500)).await;
    let (manager, _launcher, dir) = running_manager_pointed_at(port);
    let client = BackendApiClient::with_config(
        Arc::clone(&manager),
        BackendApiClientConfig {
            connect_timeout: Duration::from_millis(150),
            request_timeout: Duration::from_millis(150),
            max_response_bytes: 16 * 1024,
        },
    )
    .expect("client");

    let status = resolve_backend_status(&client).await;
    assert_eq!(status.state, BackendStatusKind::Unavailable);
    assert_eq!(
        status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::RequestTimeout)
    );

    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unexpected_http_status_returns_sanitized_error_without_raw_body() {
    let body = "INTERNAL SECRET TRACEBACK: /home/user/.env secret=supersecret123";
    let raw = format!(
        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let port = spawn_mock_http_server(raw.into_bytes(), Duration::ZERO).await;
    let (manager, _launcher, dir) = running_manager_pointed_at(port);
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let err = resolve_backend_info(&client)
        .await
        .expect_err("500 should fail");
    assert_eq!(err.code, IpcErrorCode::UnexpectedStatus);
    assert!(!err.message.contains("supersecret123"));
    assert!(!err.message.contains("TRACEBACK"));

    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn malformed_json_is_rejected_with_invalid_backend_response() {
    let body = "<html>not valid json</html>";
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let port = spawn_mock_http_server(raw.into_bytes(), Duration::ZERO).await;
    let (manager, _launcher, dir) = running_manager_pointed_at(port);
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let status = resolve_backend_status(&client).await;
    assert_eq!(status.state, BackendStatusKind::Unavailable);
    assert_eq!(
        status.error.as_ref().map(|e| e.code),
        Some(IpcErrorCode::InvalidBackendResponse)
    );

    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn oversized_response_is_rejected_for_both_known_and_streamed_bodies() {
    let large_body = "x".repeat(512);
    let raw_known = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        large_body.len(),
        large_body
    );
    let port_a = spawn_mock_http_server(raw_known.into_bytes(), Duration::ZERO).await;
    let (manager_a, _launcher_a, dir_a) = running_manager_pointed_at(port_a);
    let client_a = BackendApiClient::with_config(
        Arc::clone(&manager_a),
        BackendApiClientConfig {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(2),
            max_response_bytes: 128,
        },
    )
    .expect("client");

    let err_a = resolve_backend_info(&client_a)
        .await
        .expect_err("oversized known Content-Length must be rejected");
    assert_eq!(err_a.code, IpcErrorCode::ResponseTooLarge);
    manager_a.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir_a);

    let raw_streamed = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
        "y".repeat(512)
    );
    let port_b = spawn_mock_http_server(raw_streamed.into_bytes(), Duration::ZERO).await;
    let (manager_b, _launcher_b, dir_b) = running_manager_pointed_at(port_b);
    let client_b = BackendApiClient::with_config(
        Arc::clone(&manager_b),
        BackendApiClientConfig {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(2),
            max_response_bytes: 128,
        },
    )
    .expect("client");

    let err_b = resolve_backend_info(&client_b)
        .await
        .expect_err("oversized streamed body must be rejected");
    assert_eq!(err_b.code, IpcErrorCode::ResponseTooLarge);
    manager_b.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir_b);
}

// ---------------------------------------------------------------------------
// 4. Static security boundary verification: closed command surface & no override hooks
// ---------------------------------------------------------------------------

#[test]
fn ipc_commands_cannot_accept_arbitrary_urls_methods_or_headers_and_client_has_no_auth_override() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let commands_src =
        fs::read_to_string(manifest_dir.join("src/ipc/commands.rs")).expect("read commands.rs");
    let client_src =
        fs::read_to_string(manifest_dir.join("src/backend/client.rs")).expect("read client.rs");

    assert!(
        !client_src.contains("override_token"),
        "Production BackendApiClient must not expose any auth-header override helper"
    );

    let lines: Vec<&str> = commands_src.lines().collect();
    let mut command_signatures = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if line.trim() == "#[tauri::command]" {
            let sig = lines[idx + 1..lines.len().min(idx + 4)].join(" ");
            command_signatures.push(sig);
        }
    }

    assert_eq!(
        command_signatures.len(),
        5,
        "Only 5 narrowly scoped IPC commands should exist in Phase 2C.5"
    );

    for sig in &command_signatures {
        assert!(
            !sig.contains("url:") && !sig.contains("method:") && !sig.contains("headers:"),
            "IPC command must not accept arbitrary destination/method/headers: {sig}"
        );
        assert!(
            !sig.contains("ApiToken") && !sig.contains("token"),
            "IPC command must not accept or return API tokens: {sig}"
        );
    }

    let (manager, launcher, dir) = running_manager_pointed_at(19499);
    let generated_token = launcher
        .captured_token
        .lock()
        .unwrap()
        .clone()
        .expect("token captured in child env");
    let snapshot_debug = format!("{:?}", manager.snapshot());
    assert!(!snapshot_debug.contains(&generated_token));
    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 5. Phase 2C.4 Preferences IPC: validation, lifecycle states, persistence & token isolation
// ---------------------------------------------------------------------------

#[test]
fn update_preferences_request_rejects_invalid_theme_and_unknown_fields() {
    let valid: UpdatePreferencesRequest =
        serde_json::from_str(r#"{"theme":"dark"}"#).expect("valid dark theme");
    assert_eq!(valid.theme, ThemePreference::Dark);

    assert!(serde_json::from_str::<UpdatePreferencesRequest>(r#"{"theme":"system"}"#).is_ok());
    assert!(serde_json::from_str::<UpdatePreferencesRequest>(r#"{"theme":"light"}"#).is_ok());

    assert!(
        serde_json::from_str::<UpdatePreferencesRequest>(r#"{"theme":"midnight"}"#).is_err(),
        "Invalid theme value must fail deserialization"
    );
    assert!(
        serde_json::from_str::<UpdatePreferencesRequest>(r#"{"theme":"dark","url":"http://x"}"#)
            .is_err(),
        "Extra unknown fields must be rejected by deny_unknown_fields"
    );
}

#[tokio::test]
async fn preference_ipc_commands_handle_unavailable_and_shutting_down_states() {
    let dir = temp_test_dir("prefs_lifecycle");
    let cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    let manager = Arc::new(BackendManager::with_components(
        cfg,
        Arc::new(StubLauncher::new()),
        Arc::new(ControlledProbe::ready()),
        Arc::new(|| Ok(19511)),
    ));
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    // Stopped / unavailable state
    let get_err = resolve_get_preferences(&client).await.unwrap_err();
    assert_eq!(get_err.code, IpcErrorCode::BackendUnavailable);
    let put_err = resolve_update_preferences(
        &client,
        UpdatePreferencesRequest {
            theme: ThemePreference::Dark,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(put_err.code, IpcErrorCode::BackendUnavailable);

    // Shutting down state
    let (launcher2, entered_rx, release_tx) = StubLauncher::with_blocking_terminate();
    let dir2 = temp_test_dir("prefs_stopping");
    let cfg2 = BackendRuntimeConfig::new(dummy_executable(), dir2.clone());
    let manager2 = Arc::new(BackendManager::with_components(
        cfg2,
        Arc::new(launcher2),
        Arc::new(ControlledProbe::ready()),
        Arc::new(|| Ok(19512)),
    ));
    manager2.start().expect("start");
    let client2 = BackendApiClient::new(Arc::clone(&manager2)).expect("client2");

    let shutdown_mgr = Arc::clone(&manager2);
    let shutdown_handle = thread::spawn(move || shutdown_mgr.shutdown());
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("shutdown entered Stopping");

    let stop_get_err = resolve_get_preferences(&client2).await.unwrap_err();
    assert_eq!(stop_get_err.code, IpcErrorCode::BackendShuttingDown);
    let stop_put_err = resolve_update_preferences(
        &client2,
        UpdatePreferencesRequest {
            theme: ThemePreference::Light,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(stop_put_err.code, IpcErrorCode::BackendShuttingDown);

    let _ = release_tx.send(());
    shutdown_handle.join().expect("join").expect("shutdown ok");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[tokio::test]
async fn real_fastapi_preferences_persist_across_backend_restart_without_token_leak() {
    let executable = BackendExecutableResolver::resolve_default()
        .expect("development backend/.venv must exist for integration test");
    let dir = temp_test_dir("real_fastapi_prefs");

    // Launch #1: verify default -> update to Dark -> verify read & zero token leak
    let cfg1 = BackendRuntimeConfig::new(executable.clone(), dir.clone());
    let manager1 = Arc::new(BackendManager::new(cfg1));
    manager1.start().expect("backend #1 start");
    let client1 = BackendApiClient::new(Arc::clone(&manager1)).expect("client #1");

    let initial = resolve_get_preferences(&client1)
        .await
        .expect("initial get_preferences");
    assert_eq!(initial.theme, ThemePreference::System);
    assert!(initial.updated_at.is_none());

    let updated = resolve_update_preferences(
        &client1,
        UpdatePreferencesRequest {
            theme: ThemePreference::Dark,
        },
    )
    .await
    .expect("update_preferences to dark");
    assert_eq!(updated.theme, ThemePreference::Dark);
    assert!(updated.updated_at.is_some());

    let serialized = serde_json::to_string(&updated).expect("serialize");
    assert!(!serialized.contains("CYBERSENTINEL_API_TOKEN"));
    assert!(!serialized.contains("Bearer"));

    manager1.shutdown().expect("backend #1 shutdown");

    // Launch #2 against the SAME SQLite app_data_dir (simulates cold restart + new 256-bit token)
    let cfg2 = BackendRuntimeConfig::new(executable, dir.clone());
    let manager2 = Arc::new(BackendManager::new(cfg2));
    manager2.start().expect("backend #2 start");
    let client2 = BackendApiClient::new(Arc::clone(&manager2)).expect("client #2");

    let reloaded = resolve_get_preferences(&client2)
        .await
        .expect("reloaded get_preferences");
    assert_eq!(reloaded.theme, ThemePreference::Dark);
    assert_eq!(reloaded.updated_at, updated.updated_at);

    manager2.shutdown().expect("backend #2 shutdown");
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 6. Phase 2C.5 Activity Log IPC: validation, security, lifecycle & real FastAPI
// ---------------------------------------------------------------------------

#[test]
fn list_audit_events_request_validates_bounds_characters_and_unknown_fields() {
    let default_q = AuditEventsQuery::validate(None, None, None).expect("default valid");
    assert_eq!(default_q.limit, 25);
    assert_eq!(default_q.offset, 0);
    assert!(default_q.event_type.is_none());

    assert_eq!(
        AuditEventsQuery::validate(Some(0), None, None).unwrap_err(),
        BackendClientError::InvalidRequest
    );
    assert_eq!(
        AuditEventsQuery::validate(Some(101), None, None).unwrap_err(),
        BackendClientError::InvalidRequest
    );
    assert_eq!(
        AuditEventsQuery::validate(Some(10), Some(1_000_001), None).unwrap_err(),
        BackendClientError::InvalidRequest
    );
    assert_eq!(
        AuditEventsQuery::validate(Some(10), Some(0), Some("bad?query=1".to_string())).unwrap_err(),
        BackendClientError::InvalidRequest
    );
    assert_eq!(
        AuditEventsQuery::validate(Some(10), Some(0), Some("a".repeat(129))).unwrap_err(),
        BackendClientError::InvalidRequest
    );

    let ok_filter = AuditEventsQuery::validate(
        Some(10),
        Some(5),
        Some("  preferences.theme_updated  ".to_string()),
    )
    .expect("valid dotted event_type");
    assert_eq!(
        ok_filter.event_type.as_deref(),
        Some("preferences.theme_updated")
    );

    // Extra unknown fields must be rejected at IPC deserialization boundary
    assert!(serde_json::from_str::<ListAuditEventsRequest>(
        r#"{"limit":10,"url":"http://evil.invalid"}"#
    )
    .is_err());
}

#[tokio::test]
async fn list_audit_events_handles_lifecycle_redirects_malformed_and_oversized_responses() {
    // 1. Stopped / unavailable
    let dir_stopped = temp_test_dir("audit_stopped");
    let manager_stopped = Arc::new(BackendManager::with_components(
        BackendRuntimeConfig::new(dummy_executable(), dir_stopped.clone()),
        Arc::new(StubLauncher::new()),
        Arc::new(ControlledProbe::ready()),
        Arc::new(|| Ok(19521)),
    ));
    let client_stopped = BackendApiClient::new(Arc::clone(&manager_stopped)).expect("client");
    let err_stopped = resolve_list_audit_events(&client_stopped, ListAuditEventsRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err_stopped.code, IpcErrorCode::BackendUnavailable);
    let _ = fs::remove_dir_all(&dir_stopped);

    // 2. Stopping state
    let (launcher_stop, entered_rx, release_tx) = StubLauncher::with_blocking_terminate();
    let dir_stop = temp_test_dir("audit_stopping");
    let manager_stop = Arc::new(BackendManager::with_components(
        BackendRuntimeConfig::new(dummy_executable(), dir_stop.clone()),
        Arc::new(launcher_stop),
        Arc::new(ControlledProbe::ready()),
        Arc::new(|| Ok(19522)),
    ));
    manager_stop.start().expect("start");
    let client_stop = BackendApiClient::new(Arc::clone(&manager_stop)).expect("client");
    let shutdown_mgr = Arc::clone(&manager_stop);
    let shutdown_handle = thread::spawn(move || shutdown_mgr.shutdown());
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("entered Stopping");
    let err_stopping = resolve_list_audit_events(&client_stop, ListAuditEventsRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err_stopping.code, IpcErrorCode::BackendShuttingDown);
    let _ = release_tx.send(());
    shutdown_handle.join().expect("join").expect("shutdown");
    let _ = fs::remove_dir_all(&dir_stop);

    // 3. 302 redirect must NOT be followed and must NOT forward Authorization
    let target_listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind target");
    let target_port = target_listener.local_addr().expect("addr").port();
    let target_hit = Arc::new(AtomicBool::new(false));
    let target_hit_clone = Arc::clone(&target_hit);
    let target_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            target_hit_clone.store(true, Ordering::SeqCst);
            let _ = sock.shutdown().await;
        }
    });

    let redirect_resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let unauth_resp =
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 18\r\nConnection: close\r\n\r\nsecret-token-leak!".to_vec();
    let bad_json_resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"bad\":\"data\"}".to_vec();
    let oversized_body = "x".repeat(512);
    let oversized_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        oversized_body.len(),
        oversized_body
    )
    .into_bytes();

    let mock_port = spawn_mock_http_sequence(vec![
        (redirect_resp, Duration::ZERO),
        (unauth_resp, Duration::ZERO),
        (bad_json_resp, Duration::ZERO),
        (oversized_resp, Duration::ZERO),
    ])
    .await;

    let (mock_mgr, _mock_launcher, mock_dir) = running_manager_pointed_at(mock_port);
    let bounded_client = BackendApiClient::with_config(
        Arc::clone(&mock_mgr),
        BackendApiClientConfig {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(2),
            max_response_bytes: 256,
        },
    )
    .expect("client");

    let err_302 = resolve_list_audit_events(&bounded_client, ListAuditEventsRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err_302.code, IpcErrorCode::UnexpectedStatus);
    assert!(
        !target_hit.load(Ordering::SeqCst),
        "302 redirect target must never be contacted"
    );

    let err_401 = resolve_list_audit_events(&bounded_client, ListAuditEventsRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err_401.code, IpcErrorCode::Unauthorized);
    assert!(!err_401.message.contains("secret-token-leak"));

    let err_malformed =
        resolve_list_audit_events(&bounded_client, ListAuditEventsRequest::default())
            .await
            .unwrap_err();
    assert_eq!(err_malformed.code, IpcErrorCode::InvalidBackendResponse);

    let err_oversized =
        resolve_list_audit_events(&bounded_client, ListAuditEventsRequest::default())
            .await
            .unwrap_err();
    assert_eq!(err_oversized.code, IpcErrorCode::ResponseTooLarge);

    target_task.abort();
    mock_mgr.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&mock_dir);
}

#[tokio::test]
async fn real_fastapi_audit_events_ipc_pagination_filter_and_token_isolation() {
    let executable = BackendExecutableResolver::resolve_default()
        .expect("development backend/.venv must exist for integration test");
    let dir = temp_test_dir("real_fastapi_audit_ipc");
    let cfg = BackendRuntimeConfig::new(executable, dir.clone());
    let manager = Arc::new(BackendManager::new(cfg));
    manager.start().expect("backend start");
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    // Initially empty audit log
    let empty = resolve_list_audit_events(&client, ListAuditEventsRequest::default())
        .await
        .expect("empty audit list");
    assert_eq!(empty.total, 0);
    assert!(empty.items.is_empty());

    // Generate two real persisted audit events via authenticated preferences updates
    resolve_update_preferences(
        &client,
        UpdatePreferencesRequest {
            theme: ThemePreference::Dark,
        },
    )
    .await
    .expect("update dark");
    resolve_update_preferences(
        &client,
        UpdatePreferencesRequest {
            theme: ThemePreference::Light,
        },
    )
    .await
    .expect("update light");

    // Fetch newest-first page 1 (limit=1, offset=0)
    let page1 = resolve_list_audit_events(
        &client,
        ListAuditEventsRequest {
            limit: Some(1),
            offset: Some(0),
            event_type: Some("preferences.theme_updated".to_string()),
        },
    )
    .await
    .expect("page 1");
    assert_eq!(page1.total, 2);
    assert_eq!(page1.items.len(), 1);
    assert_eq!(page1.items[0].event_type, "preferences.theme_updated");
    assert_eq!(page1.items[0].outcome, AuditOutcome::Success);
    assert_eq!(
        page1.items[0]
            .metadata
            .get("theme")
            .and_then(|v| v.as_str()),
        Some("light")
    );

    // Fetch page 2 (limit=1, offset=1)
    let page2 = resolve_list_audit_events(
        &client,
        ListAuditEventsRequest {
            limit: Some(1),
            offset: Some(1),
            event_type: Some("preferences.theme_updated".to_string()),
        },
    )
    .await
    .expect("page 2");
    assert_eq!(page2.total, 2);
    assert_eq!(page2.items.len(), 1);
    assert_eq!(
        page2.items[0]
            .metadata
            .get("theme")
            .and_then(|v| v.as_str()),
        Some("dark")
    );

    // Filter matching no events
    let no_match = resolve_list_audit_events(
        &client,
        ListAuditEventsRequest {
            limit: Some(25),
            offset: Some(0),
            event_type: Some("nonexistent.event".to_string()),
        },
    )
    .await
    .expect("no match");
    assert_eq!(no_match.total, 0);
    assert!(no_match.items.is_empty());

    // Confirm zero API token or Bearer header leakage in serialized DTO
    let serialized = serde_json::to_string(&page1).expect("serialize");
    assert!(!serialized.contains("CYBERSENTINEL_API_TOKEN"));
    assert!(!serialized.contains("Bearer"));

    manager.shutdown().expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}
