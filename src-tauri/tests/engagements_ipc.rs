//! Comprehensive Rust unit and integration tests for Phase 3A.2:
//! Secure Rust-Mediated Engagement, Target, and Authorization IPC.

use cybersentinel_desktop_lib::backend::client::{BackendApiClient, BackendApiClientConfig};
use cybersentinel_desktop_lib::backend::config::{
    BackendError, BackendExecutable, BackendExecutableResolver, BackendExecutionMode,
    BackendRuntimeConfig, ChildLaunchSpec,
};
use cybersentinel_desktop_lib::backend::engagements::{EngagementStatus, TargetType};
use cybersentinel_desktop_lib::backend::health::{ReadinessOutcome, ReadinessProbe};
use cybersentinel_desktop_lib::backend::manager::{BackendManager, BackendState};
use cybersentinel_desktop_lib::backend::process::{ManagedProcess, ProcessLauncher};
use cybersentinel_desktop_lib::ipc::commands::IpcErrorCode;
use cybersentinel_desktop_lib::ipc::engagements::{
    resolve_create_authorization, resolve_create_engagement, resolve_create_target,
    resolve_get_engagement, resolve_get_target, resolve_list_authorizations,
    resolve_list_engagements, resolve_list_targets, resolve_update_authorization,
    resolve_update_engagement, resolve_update_target, CreateAuthorizationRequest,
    CreateEngagementRequest, CreateTargetRequest, GetEngagementRequest, GetTargetRequest,
    ListAuthorizationsRequest, ListEngagementsRequest, ListTargetsRequest,
    UpdateAuthorizationRequest, UpdateEngagementRequest, UpdateTargetRequest,
};
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ENG_UUID: &str = "11111111-2222-4333-8444-555555555555";
const OTHER_ENG_UUID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const TARGET_UUID: &str = "22222222-3333-4444-8555-666666666666";
const AUTH_UUID: &str = "33333333-4444-4555-8666-777777777777";

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cybersentinel_3a2_{prefix}_{}_{}",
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
        61_001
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
            ReadinessOutcome::NotReady("starting".to_string())
        }
    }
}

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    body: String,
}

fn parse_http_request(raw: &[u8]) -> CapturedRequest {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut authorization = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(val.trim().to_string());
            }
        }
    }
    CapturedRequest {
        method,
        target,
        authorization,
        body: body.to_string(),
    }
}

async fn read_full_http_request(stream: &mut tokio::net::TcpStream) -> CapturedRequest {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;

    loop {
        let n = stream.read(&mut chunk).await.expect("read request");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if expected_total.is_none() {
            if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers_str = String::from_utf8_lossy(&buf[..header_end]);
                let content_len = headers_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                expected_total = Some(header_end + 4 + content_len);
            }
        }
        if let Some(total) = expected_total {
            if buf.len() >= total {
                break;
            }
        }
    }
    parse_http_request(&buf)
}

async fn spawn_mock_http_server<F>(
    handler: F,
) -> (
    u16,
    Arc<Mutex<Vec<CapturedRequest>>>,
    tokio::task::JoinHandle<()>,
)
where
    F: Fn(&CapturedRequest) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback mock server");
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let captured_conn = Arc::clone(&captured_bg);
            let handler_conn = Arc::clone(&handler);
            tokio::spawn(async move {
                let req = read_full_http_request(&mut stream).await;
                let response = handler_conn(&req);
                captured_conn.lock().unwrap().push(req);
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (port, captured, handle)
}

fn json_http_response(status_line: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

struct RunningTestBackend {
    manager: Arc<BackendManager>,
    captured_token: Arc<Mutex<Option<String>>>,
    exit_code: Arc<Mutex<Option<Option<i32>>>>,
    dir: PathBuf,
}

fn build_running_manager(port: u16, prefix: &str) -> RunningTestBackend {
    let dir = temp_test_dir(prefix);
    let mut config = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    config.poll_interval = Duration::from_millis(10);
    let launcher = StubLauncher::new();
    let captured_token = Arc::clone(&launcher.captured_token);
    let exit_code = Arc::clone(&launcher.exit_code);
    let manager = Arc::new(BackendManager::with_components(
        config,
        Arc::new(launcher),
        Arc::new(ControlledProbe::ready()),
        Arc::new(move || Ok(port)),
    ));
    manager.start().expect("start stub manager");
    RunningTestBackend {
        manager,
        captured_token,
        exit_code,
        dir,
    }
}

fn sample_engagement_json(id: &str, name: &str, description: Option<&str>, status: &str) -> String {
    serde_json::json!({
        "id": id,
        "name": name,
        "description": description,
        "status": status,
        "created_at": "2026-12-17T21:00:00Z",
        "updated_at": "2026-12-17T21:00:00Z"
    })
    .to_string()
}

fn sample_target_json(
    id: &str,
    engagement_id: &str,
    name: &str,
    target_type: &str,
    value: &str,
    description: Option<&str>,
) -> String {
    serde_json::json!({
        "id": id,
        "engagement_id": engagement_id,
        "name": name,
        "target_type": target_type,
        "value": value,
        "description": description,
        "created_at": "2026-12-17T21:00:00Z",
        "updated_at": "2026-12-17T21:00:00Z"
    })
    .to_string()
}

fn sample_auth_json(
    id: &str,
    engagement_id: &str,
    reference: Option<&str>,
    authorized_by: Option<&str>,
    notes: Option<&str>,
) -> String {
    serde_json::json!({
        "id": id,
        "engagement_id": engagement_id,
        "authorization_reference": reference,
        "authorized_by": authorized_by,
        "valid_from": "2026-12-18T00:00:00Z",
        "valid_until": "2026-12-25T00:00:00Z",
        "notes": notes,
        "created_at": "2026-12-17T21:00:00Z",
        "updated_at": "2026-12-17T21:00:00Z"
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// 1. All 11 endpoints: method, path, query, JSON body, PATCH null semantics, Bearer auth
// ---------------------------------------------------------------------------

#[tokio::test]
async fn all_eleven_endpoints_send_exact_routes_methods_payloads_and_internal_bearer_token() {
    let (port, captured, server) = spawn_mock_http_server(|req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/api/v1/engagements") => json_http_response(
                "201 Created",
                &sample_engagement_json(ENG_UUID, "Q4 Assessment", Some("Staging"), "draft"),
            ),
            ("GET", "/api/v1/engagements?limit=25&offset=5&status=active") => json_http_response(
                "200 OK",
                &serde_json::json!({
                    "items": [serde_json::from_str::<serde_json::Value>(
                        &sample_engagement_json(ENG_UUID, "Q4 Assessment", None, "active")
                    ).unwrap()],
                    "total": 1,
                    "limit": 25,
                    "offset": 5
                })
                .to_string(),
            ),
            ("GET", path) if path == format!("/api/v1/engagements/{ENG_UUID}") => {
                json_http_response(
                    "200 OK",
                    &sample_engagement_json(ENG_UUID, "Q4 Assessment", None, "draft"),
                )
            }
            ("PATCH", path) if path == format!("/api/v1/engagements/{ENG_UUID}") => {
                json_http_response(
                    "200 OK",
                    &sample_engagement_json(ENG_UUID, "Renamed", None, "active"),
                )
            }
            ("POST", path) if path == format!("/api/v1/engagements/{ENG_UUID}/targets") => {
                json_http_response(
                    "201 Created",
                    &sample_target_json(
                        TARGET_UUID,
                        ENG_UUID,
                        "Portal",
                        "url",
                        "https://staging.example.com/",
                        Some("Main app"),
                    ),
                )
            }
            ("GET", path)
                if path == format!("/api/v1/engagements/{ENG_UUID}/targets?limit=10&offset=0") =>
            {
                json_http_response(
                    "200 OK",
                    &serde_json::json!({
                        "items": [serde_json::from_str::<serde_json::Value>(
                            &sample_target_json(
                                TARGET_UUID,
                                ENG_UUID,
                                "Portal",
                                "url",
                                "https://staging.example.com/",
                                None
                            )
                        ).unwrap()],
                        "total": 1,
                        "limit": 10,
                        "offset": 0
                    })
                    .to_string(),
                )
            }
            ("GET", path)
                if path == format!("/api/v1/engagements/{ENG_UUID}/targets/{TARGET_UUID}") =>
            {
                json_http_response(
                    "200 OK",
                    &sample_target_json(
                        TARGET_UUID,
                        ENG_UUID,
                        "Portal",
                        "url",
                        "https://staging.example.com/",
                        None,
                    ),
                )
            }
            ("PATCH", path)
                if path == format!("/api/v1/engagements/{ENG_UUID}/targets/{TARGET_UUID}") =>
            {
                json_http_response(
                    "200 OK",
                    &sample_target_json(
                        TARGET_UUID,
                        ENG_UUID,
                        "Portal Renamed",
                        "url",
                        "https://staging.example.com/",
                        None,
                    ),
                )
            }
            ("POST", path)
                if path == format!("/api/v1/engagements/{ENG_UUID}/authorizations") =>
            {
                json_http_response(
                    "201 Created",
                    &sample_auth_json(
                        AUTH_UUID,
                        ENG_UUID,
                        Some("SOW-2026-01"),
                        Some("CISO"),
                        Some("Approved window"),
                    ),
                )
            }
            ("GET", path)
                if path
                    == format!(
                        "/api/v1/engagements/{ENG_UUID}/authorizations?limit=5&offset=0"
                    ) =>
            {
                json_http_response(
                    "200 OK",
                    &serde_json::json!({
                        "items": [serde_json::from_str::<serde_json::Value>(
                            &sample_auth_json(AUTH_UUID, ENG_UUID, Some("SOW-2026-01"), Some("CISO"), None)
                        ).unwrap()],
                        "total": 1,
                        "limit": 5,
                        "offset": 0
                    })
                    .to_string(),
                )
            }
            ("PATCH", path)
                if path
                    == format!("/api/v1/engagements/{ENG_UUID}/authorizations/{AUTH_UUID}") =>
            {
                json_http_response(
                    "200 OK",
                    &sample_auth_json(AUTH_UUID, ENG_UUID, Some("SOW-2026-01"), None, None),
                )
            }
            _ => json_http_response("404 Not Found", r#"{"detail":"unexpected route"}"#),
        }
    })
    .await;

    let RunningTestBackend {
        manager,
        captured_token,
        exit_code: _exit,
        dir,
    } = build_running_manager(port, "all11");
    let expected_token = captured_token
        .lock()
        .unwrap()
        .clone()
        .expect("manager must generate launch token");
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    // 1. POST /api/v1/engagements
    let created_eng = resolve_create_engagement(
        &client,
        CreateEngagementRequest {
            name: "Q4 Assessment".to_string(),
            description: Some("Staging".to_string()),
            status: Some(EngagementStatus::Draft),
        },
    )
    .await
    .expect("create_engagement");
    assert_eq!(created_eng.id, ENG_UUID);

    // 2. GET /api/v1/engagements
    let listed_engs = resolve_list_engagements(
        &client,
        ListEngagementsRequest {
            limit: Some(25),
            offset: Some(5),
            status: Some(EngagementStatus::Active),
        },
    )
    .await
    .expect("list_engagements");
    assert_eq!(listed_engs.total, 1);

    // 3. GET /api/v1/engagements/{id} (also tests uppercase UUID normalization)
    let fetched_eng = resolve_get_engagement(
        &client,
        GetEngagementRequest {
            engagement_id: ENG_UUID.to_uppercase(),
        },
    )
    .await
    .expect("get_engagement");
    assert_eq!(fetched_eng.id, ENG_UUID);

    // 4. PATCH /api/v1/engagements/{id} — explicit null description, omitted status
    let updated_eng = resolve_update_engagement(
        &client,
        UpdateEngagementRequest {
            engagement_id: ENG_UUID.to_string(),
            name: Some("Renamed".to_string()),
            description: Some(None),
            status: None,
        },
    )
    .await
    .expect("update_engagement");
    assert_eq!(updated_eng.name, "Renamed");

    // 5. POST /api/v1/engagements/{id}/targets
    let created_target = resolve_create_target(
        &client,
        CreateTargetRequest {
            engagement_id: ENG_UUID.to_string(),
            name: "Portal".to_string(),
            target_type: TargetType::Url,
            value: "https://staging.example.com/".to_string(),
            description: Some("Main app".to_string()),
        },
    )
    .await
    .expect("create_target");
    assert_eq!(created_target.id, TARGET_UUID);

    // 6. GET /api/v1/engagements/{id}/targets
    let listed_targets = resolve_list_targets(
        &client,
        ListTargetsRequest {
            engagement_id: ENG_UUID.to_string(),
            limit: Some(10),
            offset: Some(0),
        },
    )
    .await
    .expect("list_targets");
    assert_eq!(listed_targets.items.len(), 1);

    // 7. GET /api/v1/engagements/{id}/targets/{target_id}
    let fetched_target = resolve_get_target(
        &client,
        GetTargetRequest {
            engagement_id: ENG_UUID.to_string(),
            target_id: TARGET_UUID.to_string(),
        },
    )
    .await
    .expect("get_target");
    assert_eq!(fetched_target.target_type, TargetType::Url);

    // 8. PATCH /api/v1/engagements/{id}/targets/{target_id}
    let updated_target = resolve_update_target(
        &client,
        UpdateTargetRequest {
            engagement_id: ENG_UUID.to_string(),
            target_id: TARGET_UUID.to_string(),
            name: Some("Portal Renamed".to_string()),
            description: Some(None),
        },
    )
    .await
    .expect("update_target");
    assert_eq!(updated_target.name, "Portal Renamed");

    // 9. POST /api/v1/engagements/{id}/authorizations
    let created_auth = resolve_create_authorization(
        &client,
        CreateAuthorizationRequest {
            engagement_id: ENG_UUID.to_string(),
            authorization_reference: Some("SOW-2026-01".to_string()),
            authorized_by: Some("CISO".to_string()),
            valid_from: Some("2026-12-18T00:00:00Z".to_string()),
            valid_until: Some("2026-12-25T00:00:00Z".to_string()),
            notes: Some("Approved window".to_string()),
        },
    )
    .await
    .expect("create_authorization");
    assert_eq!(created_auth.id, AUTH_UUID);

    // 10. GET /api/v1/engagements/{id}/authorizations
    let listed_auths = resolve_list_authorizations(
        &client,
        ListAuthorizationsRequest {
            engagement_id: ENG_UUID.to_string(),
            limit: Some(5),
            offset: Some(0),
        },
    )
    .await
    .expect("list_authorizations");
    assert_eq!(listed_auths.items.len(), 1);

    // 11. PATCH /api/v1/engagements/{id}/authorizations/{auth_id} — clear authorized_by, omit reference
    let updated_auth = resolve_update_authorization(
        &client,
        UpdateAuthorizationRequest {
            engagement_id: ENG_UUID.to_string(),
            authorization_id: AUTH_UUID.to_string(),
            authorization_reference: None,
            authorized_by: Some(None),
            valid_from: None,
            valid_until: None,
            notes: None,
        },
    )
    .await
    .expect("update_authorization");
    assert_eq!(updated_auth.authorized_by, None);

    // Verify all 11 requests carried the exact internal Bearer token and expected PATCH shapes.
    let reqs = captured.lock().unwrap().clone();
    assert_eq!(reqs.len(), 11);
    let expected_auth_header = format!("Bearer {expected_token}");
    for req in &reqs {
        assert_eq!(
            req.authorization.as_deref(),
            Some(expected_auth_header.as_str()),
            "missing or mismatched Bearer auth on {} {}",
            req.method,
            req.target
        );
    }

    // Verify PATCH engagement omitted `status` while sending explicit `"description": null`.
    let patch_eng_body: serde_json::Value =
        serde_json::from_str(&reqs[3].body).expect("patch eng json");
    assert_eq!(
        patch_eng_body.get("name"),
        Some(&serde_json::json!("Renamed"))
    );
    assert_eq!(
        patch_eng_body.get("description"),
        Some(&serde_json::Value::Null)
    );
    assert!(patch_eng_body.get("status").is_none());

    // Verify PATCH authorization sent ONLY `"authorized_by": null` (other fields omitted).
    let patch_auth_body: serde_json::Value =
        serde_json::from_str(&reqs[10].body).expect("patch auth json");
    assert_eq!(
        patch_auth_body,
        serde_json::json!({ "authorized_by": null })
    );

    // Ensure launch token never appears in serialized DTOs.
    let serialized_all = serde_json::to_string(&(
        &created_eng,
        &listed_engs,
        &created_target,
        &listed_targets,
        &created_auth,
        &listed_auths,
    ))
    .unwrap();
    assert!(!serialized_all.contains(&expected_token));

    server.abort();
    let _ = manager.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 2. Malformed identifiers, path/URL injection, and pagination bounds (zero HTTP calls)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn malformed_uuids_injection_attempts_and_pagination_bounds_are_rejected_before_http() {
    let request_count = Arc::new(AtomicUsize::new(0));
    let count_bg = Arc::clone(&request_count);
    let (port, _captured, server) = spawn_mock_http_server(move |_req| {
        count_bg.fetch_add(1, Ordering::SeqCst);
        json_http_response("200 OK", "{}")
    })
    .await;

    let RunningTestBackend { manager, dir, .. } = build_running_manager(port, "invalid_inputs");
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    for bad_id in [
        "",
        "not-a-uuid",
        "../health",
        "http://evil.example/api",
        "11111111-2222-4333-8444-555555555555/../../audit",
        "11111111-2222-4333-8444-555555555555?admin=1",
        "11111111-2222-4333-8444-55555555555g",
        " 11111111-2222-4333-8444-555555555555 ",
    ] {
        let err = resolve_get_engagement(
            &client,
            GetEngagementRequest {
                engagement_id: bad_id.to_string(),
            },
        )
        .await
        .expect_err("bad UUID must fail");
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);

        let err2 = resolve_get_target(
            &client,
            GetTargetRequest {
                engagement_id: ENG_UUID.to_string(),
                target_id: bad_id.to_string(),
            },
        )
        .await
        .expect_err("bad target UUID must fail");
        assert_eq!(err2.code, IpcErrorCode::InvalidRequest);
    }

    // Pagination bounds
    for (limit, offset) in [
        (Some(0), Some(0)),
        (Some(101), Some(0)),
        (Some(10), Some(1_000_001)),
    ] {
        let err = resolve_list_engagements(
            &client,
            ListEngagementsRequest {
                limit,
                offset,
                status: None,
            },
        )
        .await
        .expect_err("invalid pagination must fail");
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);

        let err_t = resolve_list_targets(
            &client,
            ListTargetsRequest {
                engagement_id: ENG_UUID.to_string(),
                limit,
                offset,
            },
        )
        .await
        .expect_err("invalid target pagination must fail");
        assert_eq!(err_t.code, IpcErrorCode::InvalidRequest);
    }

    // Empty PATCH payloads rejected locally
    let empty_patch = resolve_update_target(
        &client,
        UpdateTargetRequest {
            engagement_id: ENG_UUID.to_string(),
            target_id: TARGET_UUID.to_string(),
            name: None,
            description: None,
        },
    )
    .await
    .expect_err("empty PATCH must fail");
    assert_eq!(empty_patch.code, IpcErrorCode::InvalidRequest);

    // Zero HTTP requests reached the server.
    assert_eq!(request_count.load(Ordering::SeqCst), 0);

    server.abort();
    let _ = manager.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 3. Strict deserialization: unknown request fields & unexpected response fields / invariants
// ---------------------------------------------------------------------------

#[test]
fn ipc_request_structs_reject_unknown_fields_and_preserve_patch_null_semantics() {
    // Reject unknown fields like `url`, `method`, `token`, or immutable target `value`
    assert!(serde_json::from_str::<CreateEngagementRequest>(
        r#"{"name":"Test","url":"http://evil.example"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<UpdateTargetRequest>(
        r#"{"engagementId":"11111111-2222-4333-8444-555555555555","targetId":"22222222-3333-4444-8555-666666666666","value":"https://tamper.example"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<GetEngagementRequest>(
        r#"{"engagementId":"11111111-2222-4333-8444-555555555555","headers":{"Authorization":"Bearer x"}}"#
    )
    .is_err());

    // Omitted vs explicit null on UpdateEngagementRequest
    let omitted: UpdateEngagementRequest =
        serde_json::from_str(&format!(r#"{{"engagementId":"{ENG_UUID}","name":"New"}}"#))
            .expect("omitted description");
    assert_eq!(omitted.description, None);

    let cleared: UpdateEngagementRequest = serde_json::from_str(&format!(
        r#"{{"engagementId":"{ENG_UUID}","description":null}}"#
    ))
    .expect("explicit null description");
    assert_eq!(cleared.description, Some(None));
}

#[tokio::test]
async fn unexpected_response_fields_and_broken_invariants_are_rejected() {
    let cases: Vec<String> = vec![
        // Unexpected extra field on Engagement
        serde_json::json!({
            "id": ENG_UUID,
            "name": "Test",
            "description": null,
            "status": "draft",
            "created_at": "2026-12-17T21:00:00Z",
            "updated_at": "2026-12-17T21:00:00Z",
            "internal_secret": "should-not-pass"
        })
        .to_string(),
        // Non-UUID id
        sample_engagement_json("not-a-uuid", "Test", None, "draft"),
        // Empty name
        sample_engagement_json(ENG_UUID, "   ", None, "draft"),
        // Invalid status enum
        sample_engagement_json(ENG_UUID, "Test", None, "running"),
        // Malformed JSON
        "{not-json".to_string(),
    ];

    for (idx, body) in cases.into_iter().enumerate() {
        let body_clone = body.clone();
        let (port, _captured, server) =
            spawn_mock_http_server(move |_req| json_http_response("200 OK", &body_clone)).await;
        let RunningTestBackend { manager, dir, .. } =
            build_running_manager(port, &format!("bad_resp_{idx}"));
        let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

        let err = resolve_get_engagement(
            &client,
            GetEngagementRequest {
                engagement_id: ENG_UUID.to_string(),
            },
        )
        .await
        .expect_err("malformed response must be rejected");
        assert_eq!(err.code, IpcErrorCode::InvalidBackendResponse);
        assert!(!err.message.contains("should-not-pass"));

        server.abort();
        let _ = manager.shutdown();
        let _ = fs::remove_dir_all(dir);
    }

    // Cross-engagement ownership mismatch in target response must be rejected
    let mismatched_target = sample_target_json(
        TARGET_UUID,
        OTHER_ENG_UUID,
        "Wrong Owner",
        "ip",
        "192.0.2.1",
        None,
    );
    let (port, _captured, server) =
        spawn_mock_http_server(move |_req| json_http_response("200 OK", &mismatched_target)).await;
    let RunningTestBackend { manager, dir, .. } = build_running_manager(port, "mismatch_owner");
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let err = resolve_get_target(
        &client,
        GetTargetRequest {
            engagement_id: ENG_UUID.to_string(),
            target_id: TARGET_UUID.to_string(),
        },
    )
    .await
    .expect_err("mismatched engagement_id must be rejected");
    assert_eq!(err.code, IpcErrorCode::InvalidBackendResponse);

    server.abort();
    let _ = manager.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 4. Oversized response enforcement (including streaming without Content-Length)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oversized_response_is_rejected_even_without_content_length() {
    let oversized_body = "x".repeat(2048);
    let (port, _captured, server) = spawn_mock_http_server(move |_req| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{oversized_body}"
        )
    })
    .await;

    let RunningTestBackend { manager, dir, .. } = build_running_manager(port, "oversized");
    let client = BackendApiClient::with_config(
        Arc::clone(&manager),
        BackendApiClientConfig {
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(5),
            max_response_bytes: 256,
        },
    )
    .expect("client");

    let err = resolve_list_engagements(&client, ListEngagementsRequest::default())
        .await
        .expect_err("oversized body must fail");
    assert_eq!(err.code, IpcErrorCode::ResponseTooLarge);

    server.abort();
    let _ = manager.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 5. HTTP 302 redirect prohibition (never forwards Bearer auth)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_redirects_are_not_followed_and_never_forward_bearer_token() {
    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&redirect_target_hits);
    let (sink_port, _sink_captured, sink_server) = spawn_mock_http_server(move |_req| {
        hits_bg.fetch_add(1, Ordering::SeqCst);
        json_http_response("200 OK", "{}")
    })
    .await;

    let (port, _captured, server) = spawn_mock_http_server(move |_req| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{sink_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    })
    .await;

    let RunningTestBackend { manager, dir, .. } = build_running_manager(port, "redirect");
    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    let err = resolve_list_engagements(&client, ListEngagementsRequest::default())
        .await
        .expect_err("redirect must be rejected");
    assert_eq!(err.code, IpcErrorCode::UnexpectedStatus);
    assert_eq!(redirect_target_hits.load(Ordering::SeqCst), 0);

    server.abort();
    sink_server.abort();
    let _ = manager.shutdown();
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 6. Sanitized HTTP error mapping (404, 409, 422, 401, 500) with zero token/body leaks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_error_statuses_return_sanitized_ipc_errors_without_leaking_bodies_or_tokens() {
    let cases = [
        ("404 Not Found", IpcErrorCode::NotFound),
        ("409 Conflict", IpcErrorCode::Conflict),
        ("422 Unprocessable Entity", IpcErrorCode::InvalidRequest),
        ("401 Unauthorized", IpcErrorCode::Unauthorized),
        ("500 Internal Server Error", IpcErrorCode::UnexpectedStatus),
    ];

    for (idx, (status_line, expected_code)) in cases.into_iter().enumerate() {
        let status_owned = status_line.to_string();
        let (port, _captured, server) = spawn_mock_http_server(move |_req| {
            json_http_response(
                &status_owned,
                r#"{"detail":"SENSITIVE_INTERNAL_SQL_STACKTRACE"}"#,
            )
        })
        .await;
        let RunningTestBackend {
            manager,
            captured_token,
            dir,
            ..
        } = build_running_manager(port, &format!("err_{idx}"));
        let token = captured_token.lock().unwrap().clone().unwrap();
        let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

        let err = resolve_create_target(
            &client,
            CreateTargetRequest {
                engagement_id: ENG_UUID.to_string(),
                name: "Target".to_string(),
                target_type: TargetType::Hostname,
                value: "example.com".to_string(),
                description: None,
            },
        )
        .await
        .expect_err("error status must fail");

        assert_eq!(err.code, expected_code);
        let serialized_err = serde_json::to_string(&err).unwrap();
        assert!(!serialized_err.contains("SENSITIVE_INTERNAL_SQL_STACKTRACE"));
        assert!(!serialized_err.contains(&token));

        server.abort();
        let _ = manager.shutdown();
        let _ = fs::remove_dir_all(dir);
    }
}

// ---------------------------------------------------------------------------
// 7. Backend lifecycle states: stopped, starting, shutting down, exited unexpectedly
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backend_lifecycle_states_block_requests_safely() {
    // 1. Stopped / unavailable
    let dir_stopped = temp_test_dir("stopped");
    let stopped_mgr = Arc::new(BackendManager::with_components(
        BackendRuntimeConfig::new(dummy_executable(), dir_stopped.clone()),
        Arc::new(StubLauncher::new()),
        Arc::new(ControlledProbe::ready()),
        Arc::new(|| Ok(51_001)),
    ));
    let stopped_client = BackendApiClient::new(Arc::clone(&stopped_mgr)).expect("client");
    let err_stopped = resolve_list_engagements(&stopped_client, ListEngagementsRequest::default())
        .await
        .expect_err("stopped backend must fail");
    assert_eq!(err_stopped.code, IpcErrorCode::BackendUnavailable);
    let _ = fs::remove_dir_all(dir_stopped);

    // 2. Starting
    let dir_starting = temp_test_dir("starting");
    let (probe, ready_flag, first_probe_rx) = ControlledProbe::gated();
    let mut cfg_starting = BackendRuntimeConfig::new(dummy_executable(), dir_starting.clone());
    cfg_starting.poll_interval = Duration::from_millis(10);
    let starting_mgr = Arc::new(BackendManager::with_components(
        cfg_starting,
        Arc::new(StubLauncher::new()),
        Arc::new(probe),
        Arc::new(|| Ok(51_002)),
    ));
    let mgr_bg = Arc::clone(&starting_mgr);
    let start_thread = thread::spawn(move || {
        let _ = mgr_bg.start();
    });
    first_probe_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("entered Starting state");

    let starting_client = BackendApiClient::new(Arc::clone(&starting_mgr)).expect("client");
    let err_starting =
        resolve_list_engagements(&starting_client, ListEngagementsRequest::default())
            .await
            .expect_err("starting backend must fail");
    assert_eq!(err_starting.code, IpcErrorCode::BackendStarting);

    ready_flag.store(true, Ordering::SeqCst);
    let _ = start_thread.join();
    let _ = starting_mgr.shutdown();
    let _ = fs::remove_dir_all(dir_starting);

    // 3. Shutting down (`Stopping`)
    let dir_stopping = temp_test_dir("stopping");
    let (launcher, entered_rx, release_tx) = StubLauncher::with_blocking_terminate();
    let stopping_mgr = Arc::new(BackendManager::with_components(
        BackendRuntimeConfig::new(dummy_executable(), dir_stopping.clone()),
        Arc::new(launcher),
        Arc::new(ControlledProbe::ready()),
        Arc::new(|| Ok(51_003)),
    ));
    stopping_mgr.start().expect("start");
    let stopping_bg = Arc::clone(&stopping_mgr);
    let shutdown_thread = thread::spawn(move || {
        let _ = stopping_bg.shutdown();
    });
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("entered Stopping state");

    let stopping_client = BackendApiClient::new(Arc::clone(&stopping_mgr)).expect("client");
    let err_stopping =
        resolve_list_engagements(&stopping_client, ListEngagementsRequest::default())
            .await
            .expect_err("stopping backend must fail");
    assert_eq!(err_stopping.code, IpcErrorCode::BackendShuttingDown);

    let _ = release_tx.send(());
    let _ = shutdown_thread.join();
    let _ = fs::remove_dir_all(dir_stopping);

    // 4. Unexpected exit
    let (port, _captured, server) =
        spawn_mock_http_server(|_req| json_http_response("200 OK", "{}")).await;
    let RunningTestBackend {
        manager: crash_mgr,
        exit_code,
        dir: dir_crash,
        ..
    } = build_running_manager(port, "crashed");
    *exit_code.lock().unwrap() = Some(Some(137));

    // Wait deterministically for the monitor thread to observe the unexpected exit.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if matches!(
            crash_mgr.snapshot().state,
            BackendState::ExitedUnexpectedly { .. }
        ) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for monitor thread to detect unexpected exit"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let crash_client = BackendApiClient::new(Arc::clone(&crash_mgr)).expect("client");
    let err_crashed = resolve_list_engagements(&crash_client, ListEngagementsRequest::default())
        .await
        .expect_err("crashed backend must fail");
    assert_eq!(err_crashed.code, IpcErrorCode::BackendExitedUnexpectedly);

    server.abort();
    let _ = crash_mgr.shutdown();
    let _ = fs::remove_dir_all(dir_crash);
}

// ---------------------------------------------------------------------------
// 8. End-to-end test against the real FastAPI backend and SQLite migrations
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_fastapi_engagements_targets_and_authorizations_ipc_end_to_end() {
    let executable = BackendExecutableResolver::resolve_development(None)
        .expect("dev backend/.venv/bin/python must exist");
    let data_dir = temp_test_dir("real_3a2_e2e");
    let mut cfg = BackendRuntimeConfig::new(executable, data_dir.clone());
    cfg.startup_timeout = Duration::from_secs(20);
    cfg.graceful_shutdown_timeout = Duration::from_secs(5);

    let manager = Arc::new(BackendManager::new(cfg));
    let start_mgr = Arc::clone(&manager);
    let _port = tokio::task::spawn_blocking(move || start_mgr.start())
        .await
        .expect("join start task")
        .expect("real FastAPI backend must start");

    let client = BackendApiClient::new(Arc::clone(&manager)).expect("client");

    // Create two engagements
    let eng_a = resolve_create_engagement(
        &client,
        CreateEngagementRequest {
            name: "Real E2E Engagement A".to_string(),
            description: Some("Initial description".to_string()),
            status: Some(EngagementStatus::Draft),
        },
    )
    .await
    .expect("create eng_a");
    assert_eq!(eng_a.status, EngagementStatus::Draft);

    let eng_b = resolve_create_engagement(
        &client,
        CreateEngagementRequest {
            name: "Real E2E Engagement B".to_string(),
            description: None,
            status: Some(EngagementStatus::Active),
        },
    )
    .await
    .expect("create eng_b");

    // List with status filter + get + update (explicit null clears description)
    let active_list = resolve_list_engagements(
        &client,
        ListEngagementsRequest {
            limit: Some(10),
            offset: Some(0),
            status: Some(EngagementStatus::Active),
        },
    )
    .await
    .expect("list active engagements");
    assert_eq!(active_list.total, 1);
    assert_eq!(active_list.items[0].id, eng_b.id);

    let fetched_a = resolve_get_engagement(
        &client,
        GetEngagementRequest {
            engagement_id: eng_a.id.clone(),
        },
    )
    .await
    .expect("get eng_a");
    assert_eq!(
        fetched_a.description.as_deref(),
        Some("Initial description")
    );

    let updated_a = resolve_update_engagement(
        &client,
        UpdateEngagementRequest {
            engagement_id: eng_a.id.clone(),
            name: None,
            description: Some(None),
            status: Some(EngagementStatus::Active),
        },
    )
    .await
    .expect("update eng_a");
    assert_eq!(updated_a.description, None);
    assert_eq!(updated_a.status, EngagementStatus::Active);

    // Create target (verify IDNA2008 / URL canonicalization from FastAPI)
    let target = resolve_create_target(
        &client,
        CreateTargetRequest {
            engagement_id: eng_a.id.clone(),
            name: "Web Portal".to_string(),
            target_type: TargetType::Url,
            value: "HTTPS://Straße.DE:443/login?".to_string(),
            description: Some("Authorized login surface".to_string()),
        },
    )
    .await
    .expect("create target");
    assert_eq!(target.value, "https://xn--strae-oqa.de/login?");

    // Duplicate canonical target in same engagement -> Conflict
    let dup_err = resolve_create_target(
        &client,
        CreateTargetRequest {
            engagement_id: eng_a.id.clone(),
            name: "Duplicate Portal".to_string(),
            target_type: TargetType::Url,
            value: "https://xn--strae-oqa.de/login?".to_string(),
            description: None,
        },
    )
    .await
    .expect_err("duplicate target must return Conflict");
    assert_eq!(dup_err.code, IpcErrorCode::Conflict);

    // Cross-engagement target lookup -> NotFound
    let cross_err = resolve_get_target(
        &client,
        GetTargetRequest {
            engagement_id: eng_b.id.clone(),
            target_id: target.id.clone(),
        },
    )
    .await
    .expect_err("cross-engagement get_target must fail");
    assert_eq!(cross_err.code, IpcErrorCode::NotFound);

    // List, get, and update target (clear description)
    let targets = resolve_list_targets(
        &client,
        ListTargetsRequest {
            engagement_id: eng_a.id.clone(),
            limit: Some(10),
            offset: Some(0),
        },
    )
    .await
    .expect("list targets");
    assert_eq!(targets.total, 1);

    let updated_target = resolve_update_target(
        &client,
        UpdateTargetRequest {
            engagement_id: eng_a.id.clone(),
            target_id: target.id.clone(),
            name: Some("Web Portal Renamed".to_string()),
            description: Some(None),
        },
    )
    .await
    .expect("update target");
    assert_eq!(updated_target.name, "Web Portal Renamed");
    assert_eq!(updated_target.description, None);

    // Authorization create, list, update (clear notes while preserving reference)
    let auth = resolve_create_authorization(
        &client,
        CreateAuthorizationRequest {
            engagement_id: eng_a.id.clone(),
            authorization_reference: Some("SOW-E2E-1".to_string()),
            authorized_by: Some("CISO".to_string()),
            valid_from: Some("2026-12-18T00:00:00Z".to_string()),
            valid_until: Some("2026-12-25T00:00:00Z".to_string()),
            notes: Some("Internal note".to_string()),
        },
    )
    .await
    .expect("create authorization");

    let auths = resolve_list_authorizations(
        &client,
        ListAuthorizationsRequest {
            engagement_id: eng_a.id.clone(),
            limit: Some(10),
            offset: Some(0),
        },
    )
    .await
    .expect("list authorizations");
    assert_eq!(auths.total, 1);

    let updated_auth = resolve_update_authorization(
        &client,
        UpdateAuthorizationRequest {
            engagement_id: eng_a.id.clone(),
            authorization_id: auth.id.clone(),
            authorization_reference: None,
            authorized_by: None,
            valid_from: None,
            valid_until: None,
            notes: Some(None),
        },
    )
    .await
    .expect("update authorization");
    assert_eq!(
        updated_auth.authorization_reference.as_deref(),
        Some("SOW-E2E-1")
    );
    assert_eq!(updated_auth.notes, None);

    let stop_mgr = Arc::clone(&manager);
    tokio::task::spawn_blocking(move || stop_mgr.shutdown())
        .await
        .expect("join shutdown")
        .expect("graceful shutdown");
    let _ = fs::remove_dir_all(data_dir);
}
