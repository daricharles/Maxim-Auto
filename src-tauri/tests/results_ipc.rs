//! Loopback-transport tests for the read-only results IPC commands:
//! executions/findings by assessment, execution logs, evidence integrity and reports.

use cybersentinel_desktop_lib::backend::client::{BackendApiClient, BackendApiClientConfig};
use cybersentinel_desktop_lib::backend::config::{
    BackendError, BackendExecutable, BackendExecutionMode, BackendRuntimeConfig, ChildLaunchSpec,
};
use cybersentinel_desktop_lib::backend::health::{ReadinessOutcome, ReadinessProbe};
use cybersentinel_desktop_lib::backend::manager::BackendManager;
use cybersentinel_desktop_lib::backend::process::{ManagedProcess, ProcessLauncher};
use cybersentinel_desktop_lib::ipc::commands::IpcErrorCode;
use cybersentinel_desktop_lib::ipc::executions::{
    resolve_get_assessment_report, resolve_get_execution_logs, resolve_list_assessment_executions,
    resolve_list_assessment_findings, resolve_request_real_launch,
    resolve_verify_execution_evidence, AssessmentIdRequest, AssessmentResultsRequest,
    GetExecutionRequest, RealLaunchRequest, VerifyEvidenceRequest,
};
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ASSESS: &str = "44444444-5555-4666-8777-888888888888";
const EXEC: &str = "11111111-1111-4111-8111-111111111111";
const EVID: &str = "22222222-2222-4222-8222-222222222222";

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cybersentinel_results_{prefix}_{}_{}",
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

struct StubProcess;
impl ManagedProcess for StubProcess {
    fn pid(&self) -> u32 {
        62_001
    }
    fn try_wait(&mut self) -> Result<Option<Option<i32>>, BackendError> {
        Ok(None)
    }
    fn signal_terminate(&mut self) -> Result<(), BackendError> {
        Ok(())
    }
    fn force_kill(&mut self) -> Result<(), BackendError> {
        Ok(())
    }
    fn wait_reap(&mut self) -> Result<Option<i32>, BackendError> {
        Ok(Some(0))
    }
}

struct StubLauncher {
    captured_token: Arc<Mutex<Option<String>>>,
}
impl ProcessLauncher for StubLauncher {
    fn spawn_backend(
        &self,
        spec: &ChildLaunchSpec,
        _redacted_secret: Option<Arc<String>>,
    ) -> Result<Box<dyn ManagedProcess>, BackendError> {
        let token = spec
            .env
            .iter()
            .find(|(k, _)| k.as_str() == "CYBERSENTINEL_API_TOKEN")
            .map(|(_, v)| v.clone());
        *self.captured_token.lock().unwrap() = token;
        Ok(Box::new(StubProcess))
    }
}

struct AlwaysReadyProbe;
impl ReadinessProbe for AlwaysReadyProbe {
    fn check_ready(&self, _port: u16, _timeout: Duration) -> ReadinessOutcome {
        ReadinessOutcome::Ready
    }
}

fn make_running_client(
    port: u16,
    config: BackendApiClientConfig,
) -> (Arc<BackendManager>, BackendApiClient, String, PathBuf) {
    let dir = temp_test_dir("results_ipc");
    let captured_token = Arc::new(Mutex::new(None));
    let rt_cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    let manager = Arc::new(BackendManager::with_components(
        rt_cfg,
        Arc::new(StubLauncher {
            captured_token: Arc::clone(&captured_token),
        }),
        Arc::new(AlwaysReadyProbe),
        Arc::new(move || Ok(port)),
    ));
    manager.start().expect("manager start");
    let token = captured_token
        .lock()
        .unwrap()
        .clone()
        .expect("captured token");
    let client = BackendApiClient::with_config(Arc::clone(&manager), config).expect("client");
    (manager, client, token, dir)
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct CapturedHttpRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    body: String,
}

async fn spawn_mock_http_server(
    status_line: &'static str,
    extra_headers: &'static str,
    response_body: String,
    delay: Option<Duration>,
) -> (u16, Arc<Mutex<Option<CapturedHttpRequest>>>) {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let captured = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0u8; 16 * 1024];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
            let mut lines = head.lines();
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let authorization = lines.find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("authorization") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            });
            *captured_clone.lock().unwrap() = Some(CapturedHttpRequest {
                method,
                target,
                authorization,
                body: body.to_string(),
            });
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });

    (port, captured)
}

fn sha() -> String {
    "a".repeat(64)
}

#[tokio::test]
async fn logs_integrity_and_report_use_exact_paths_and_attach_token() {
    // Logs
    let logs = serde_json::json!({"execution_id": EXEC, "streams": [{
        "kind": "structured_output", "evidence_id": EVID, "size_bytes": 2,
        "sha256_digest": sha(), "integrity_verified": true, "truncated": false, "content": "{}"
    }]})
    .to_string();
    let (port, cap) = spawn_mock_http_server("200 OK", "", logs, None).await;
    let (mgr, client, token, dir) = make_running_client(port, BackendApiClientConfig::default());
    let out = resolve_get_execution_logs(
        &client,
        GetExecutionRequest {
            execution_id: EXEC.to_string(),
        },
    )
    .await
    .expect("logs");
    assert_eq!(out.streams[0].content.as_deref(), Some("{}"));
    let req = cap.lock().unwrap().clone().expect("captured");
    assert_eq!(
        (req.method.as_str(), req.target.as_str()),
        ("GET", format!("/api/v1/executions/{EXEC}/logs").as_str())
    );
    assert_eq!(
        req.authorization.as_deref(),
        Some(format!("Bearer {token}").as_str())
    );
    assert!(!serde_json::to_string(&out).unwrap().contains(&token));
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // Integrity
    let body = serde_json::json!({"evidence_id": EVID, "execution_id": EXEC,
        "sha256_digest": sha(), "size_bytes": 2, "verified": false, "detail": "mismatch"})
    .to_string();
    let (port, cap) = spawn_mock_http_server("200 OK", "", body, None).await;
    let (mgr, client, _t, dir) = make_running_client(port, BackendApiClientConfig::default());
    let out = resolve_verify_execution_evidence(
        &client,
        VerifyEvidenceRequest {
            execution_id: EXEC.to_string(),
            evidence_id: EVID.to_string(),
        },
    )
    .await
    .expect("verify");
    assert!(!out.verified);
    assert_eq!(
        cap.lock().unwrap().clone().unwrap().target,
        format!("/api/v1/executions/{EXEC}/evidence/{EVID}/verify")
    );
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // Report
    let body = serde_json::json!({"report": {"schema_version": "1.0", "overview": {}}}).to_string();
    let (port, cap) = spawn_mock_http_server("200 OK", "", body, None).await;
    let (mgr, client, _t, dir) = make_running_client(port, BackendApiClientConfig::default());
    let out = resolve_get_assessment_report(
        &client,
        AssessmentIdRequest {
            assessment_id: ASSESS.to_string(),
        },
    )
    .await
    .expect("report");
    assert_eq!(out.report["schema_version"], "1.0");
    assert_eq!(
        cap.lock().unwrap().clone().unwrap().target,
        format!("/api/v1/assessments/{ASSESS}/report")
    );
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn lists_by_assessment_send_bounded_pagination() {
    let empty = serde_json::json!({"items": [], "total": 0, "limit": 25, "offset": 5}).to_string();
    let (port, cap) = spawn_mock_http_server("200 OK", "", empty.clone(), None).await;
    let (mgr, client, _t, dir) = make_running_client(port, BackendApiClientConfig::default());
    let req = AssessmentResultsRequest {
        assessment_id: ASSESS.to_string(),
        limit: Some(25),
        offset: Some(5),
    };
    let out = resolve_list_assessment_executions(&client, req.clone())
        .await
        .expect("executions");
    assert_eq!(out.total, 0);
    let target = cap.lock().unwrap().clone().unwrap().target;
    assert!(target.starts_with(&format!("/api/v1/assessments/{ASSESS}/executions?")));
    assert!(target.contains("limit=25") && target.contains("offset=5"));
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    let (port, cap) = spawn_mock_http_server("200 OK", "", empty, None).await;
    let (mgr, client, _t, dir) = make_running_client(port, BackendApiClientConfig::default());
    resolve_list_assessment_findings(&client, req)
        .await
        .expect("findings");
    assert!(cap
        .lock()
        .unwrap()
        .clone()
        .unwrap()
        .target
        .starts_with(&format!("/api/v1/assessments/{ASSESS}/findings?")));
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn invalid_requests_never_reach_the_backend() {
    // Port 9 is never contacted: validation fails first.
    let (mgr, client, _t, dir) = make_running_client(9, BackendApiClientConfig::default());
    for bad in ["not-a-uuid", "../../etc/passwd", ""] {
        let err = resolve_get_execution_logs(
            &client,
            GetExecutionRequest {
                execution_id: bad.to_string(),
            },
        )
        .await
        .expect_err("invalid uuid");
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }
    for (limit, offset) in [(Some(0), None), (Some(101), None), (None, Some(2_000_000))] {
        let err = resolve_list_assessment_executions(
            &client,
            AssessmentResultsRequest {
                assessment_id: ASSESS.to_string(),
                limit,
                offset,
            },
        )
        .await
        .expect_err("bad page");
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn malformed_backend_payloads_are_rejected() {
    // Unverified evidence carrying content must be refused.
    let logs = serde_json::json!({"execution_id": EXEC, "streams": [{
        "kind": "stderr_raw", "evidence_id": EVID, "size_bytes": 2,
        "sha256_digest": sha(), "integrity_verified": false, "truncated": false, "content": "x"
    }]})
    .to_string();
    let (port, _cap) = spawn_mock_http_server("200 OK", "", logs, None).await;
    let (mgr, client, _t, dir) = make_running_client(port, BackendApiClientConfig::default());
    assert!(resolve_get_execution_logs(
        &client,
        GetExecutionRequest {
            execution_id: EXEC.to_string()
        }
    )
    .await
    .is_err());
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn real_launch_posts_to_the_exact_path_with_the_token_and_reports_the_backend_answer() {
    let body = serde_json::json!({"execution_id": EXEC, "status": "running"}).to_string();
    let (port, cap) = spawn_mock_http_server("202 Accepted", "", body, None).await;
    let (mgr, client, token, dir) = make_running_client(port, BackendApiClientConfig::default());
    let out = resolve_request_real_launch(
        &client,
        RealLaunchRequest {
            execution_id: EXEC.to_string(),
        },
    )
    .await
    .expect("launch");
    assert_eq!(
        (out.execution_id.as_str(), out.status.as_str()),
        (EXEC, "running")
    );
    let req = cap.lock().unwrap().clone().expect("captured");
    assert_eq!(
        (req.method.as_str(), req.target.as_str()),
        (
            "POST",
            format!("/api/v1/executions/{EXEC}/real-launch").as_str()
        )
    );
    assert_eq!(
        req.authorization.as_deref(),
        Some(format!("Bearer {token}").as_str())
    );
    assert!(!serde_json::to_string(&out).unwrap().contains(&token));
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_refused_real_launch_is_an_error_never_a_started_run() {
    let refusal = serde_json::json!({"error": {"code": "real_launch_refused"}}).to_string();
    let (port, _cap) = spawn_mock_http_server("409 Conflict", "", refusal, None).await;
    let (mgr, client, _t, dir) = make_running_client(port, BackendApiClientConfig::default());
    let err = resolve_request_real_launch(
        &client,
        RealLaunchRequest {
            execution_id: EXEC.to_string(),
        },
    )
    .await
    .expect_err("refused");
    assert_eq!(err.code, IpcErrorCode::Conflict);
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn an_unexpected_real_launch_success_status_or_extra_field_is_rejected() {
    // A 200 is not the contract's 202, and unknown fields are refused rather than ignored.
    for (status, body) in [
        (
            "200 OK",
            serde_json::json!({"execution_id": EXEC, "status": "running"}),
        ),
        (
            "202 Accepted",
            serde_json::json!({"execution_id": EXEC, "status": "running", "extra": 1}),
        ),
    ] {
        let (port, _cap) = spawn_mock_http_server(status, "", body.to_string(), None).await;
        let (mgr, client, _t, dir) = make_running_client(port, BackendApiClientConfig::default());
        assert!(resolve_request_real_launch(
            &client,
            RealLaunchRequest {
                execution_id: EXEC.to_string()
            },
        )
        .await
        .is_err());
        let _ = mgr.shutdown();
        let _ = fs::remove_dir_all(dir);
    }
}

#[tokio::test]
async fn real_launch_validates_the_id_before_any_request() {
    let (mgr, client, _t, dir) = make_running_client(9, BackendApiClientConfig::default());
    for bad in ["not-a-uuid", "../../etc/passwd", ""] {
        let err = resolve_request_real_launch(
            &client,
            RealLaunchRequest {
                execution_id: bad.to_string(),
            },
        )
        .await
        .expect_err("invalid uuid");
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
    }
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn the_execution_dto_carries_the_recorded_class_and_network_mode() {
    let backend = serde_json::json!({
        "id": EXEC, "assessment_id": ASSESS, "engagement_id": ASSESS, "target_id": ASSESS,
        "attempt_number": 1, "checkpoint_a_snapshot_id": ASSESS, "checkpoint_b_snapshot_id": ASSESS,
        "checkpoint_b_outcome": "allow", "checkpoint_b_reason_codes": [], "allows_execution": false,
        "tool_id": "cs-http-probe", "tool_version": "1.0.0", "tool_image_digest": null,
        "tool_config": {}, "status": "queued", "worker_id": null, "container_id": null,
        "exit_code": null, "cleanup_status": "not_started", "timeout_seconds": 60,
        "cancellation_requested_at": null, "cancellation_reason": null, "started_at": null,
        "finished_at": null, "created_at": "2026-12-25T00:00:00Z", "updated_at": "2026-12-25T00:00:00Z",
        "run_id": null, "tool_slot_index": null, "runtime_kind": "rootless", "daemon_id": null,
        "execution_class": "real", "network_mode": "internal_only", "class_basis": "recorded"
    })
    .to_string();
    let (port, _cap) = spawn_mock_http_server("200 OK", "", backend, None).await;
    let (mgr, client, _t, dir) = make_running_client(port, BackendApiClientConfig::default());
    let dto = cybersentinel_desktop_lib::ipc::executions::resolve_get_execution(
        &client,
        GetExecutionRequest {
            execution_id: EXEC.to_string(),
        },
    )
    .await
    .expect("execution");
    let json = serde_json::to_value(&dto).unwrap();
    assert_eq!(json["executionClass"], "real");
    assert_eq!(json["networkMode"], "internal_only");
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}
