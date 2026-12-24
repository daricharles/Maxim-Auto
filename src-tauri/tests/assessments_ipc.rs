//! Comprehensive Rust unit and loopback-transport tests for Phase 3C.3:
//! Secure Rust-Mediated Assessment IPC.

use cybersentinel_desktop_lib::backend::assessments::{
    validate_assessment_payload, AssessmentStatus, AssessmentsListQuery,
    BackendAssessmentCancelPayload, BackendAssessmentCreatePayload, BackendAssessmentPayload,
    PolicyOutcome, MAX_ASSESSMENT_NAME_LEN, MAX_CANCELLATION_REASON_LEN,
};
use cybersentinel_desktop_lib::backend::client::{BackendApiClient, BackendApiClientConfig};
use cybersentinel_desktop_lib::backend::config::{
    BackendError, BackendExecutable, BackendExecutableResolver, BackendExecutionMode,
    BackendRuntimeConfig, ChildLaunchSpec,
};
use cybersentinel_desktop_lib::backend::health::{ReadinessOutcome, ReadinessProbe};
use cybersentinel_desktop_lib::backend::manager::BackendManager;
use cybersentinel_desktop_lib::backend::process::{ManagedProcess, ProcessLauncher};
use cybersentinel_desktop_lib::ipc::assessments::{
    resolve_cancel_assessment, resolve_create_assessment, resolve_delete_assessment,
    resolve_get_assessment, resolve_list_assessments, CancelAssessmentRequest,
    CreateAssessmentRequest, DeleteAssessmentRequest, GetAssessmentRequest,
    ListAssessmentsRequest,
};
use cybersentinel_desktop_lib::ipc::commands::IpcErrorCode;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ENG_UUID: &str = "11111111-2222-4333-8444-555555555555";
const OTHER_ENG_UUID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const TARGET_UUID: &str = "22222222-3333-4444-8555-666666666666";
const SNAP_UUID: &str = "33333333-4444-4555-8666-777777777777";
const ASSESS_UUID: &str = "44444444-5555-4666-8777-888888888888";

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cybersentinel_3c3_{prefix}_{}_{}",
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
    let dir = temp_test_dir("assess_ipc");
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

fn sample_assessment_json(status: &str, outcome: &str, allows_execution: bool) -> String {
    serde_json::json!({
        "id": ASSESS_UUID,
        "engagement_id": ENG_UUID,
        "target_id": TARGET_UUID,
        "name": "API Surface Check",
        "description": "Initial policy check",
        "status": status,
        "checkpoint_a_outcome": outcome,
        "checkpoint_a_reason_codes": ["SCOPE_MATCHED_OFFLINE", "CHECKPOINT_EXECUTION_DISABLED"],
        "checkpoint_a_snapshot_id": SNAP_UUID,
        "allows_execution": allows_execution,
        "cancelled_at": if status == "cancelled" { serde_json::json!("2026-12-20T12:05:00+00:00") } else { serde_json::Value::Null },
        "cancellation_reason": if status == "cancelled" { serde_json::json!("Rescheduled") } else { serde_json::Value::Null },
        "created_at": "2026-12-20T12:00:00+00:00",
        "updated_at": "2026-12-20T12:00:00+00:00",
    })
    .to_string()
}

#[test]
fn unit_dto_validation_and_strict_enum_deserialization() {
    // Reject invalid UUIDs, blank/overlength names, and blank/overlength reasons
    assert!(BackendAssessmentCreatePayload::new("not-a-uuid", "Valid", None).is_err());
    assert!(BackendAssessmentCreatePayload::new(TARGET_UUID, "   ", None).is_err());
    assert!(BackendAssessmentCreatePayload::new(
        TARGET_UUID,
        &"x".repeat(MAX_ASSESSMENT_NAME_LEN + 1),
        None
    )
    .is_err());
    assert!(BackendAssessmentCancelPayload::new("   ").is_err());
    assert!(
        BackendAssessmentCancelPayload::new(&"r".repeat(MAX_CANCELLATION_REASON_LEN + 1)).is_err()
    );

    // Pagination bounds
    assert!(AssessmentsListQuery::validate(Some(0), Some(0), None).is_err());
    assert!(AssessmentsListQuery::validate(Some(101), Some(0), None).is_err());
    assert!(AssessmentsListQuery::validate(Some(50), Some(1_000_001), None).is_err());
    let ok_q =
        AssessmentsListQuery::validate(Some(25), Some(5), Some(AssessmentStatus::PolicyVerified))
            .expect("valid query");
    assert_eq!(ok_q.limit, 25);
    assert_eq!(ok_q.offset, 5);
    assert_eq!(ok_q.status, Some(AssessmentStatus::PolicyVerified));

    // Unknown status or policy outcome fails deserialization safely
    assert!(serde_json::from_str::<AssessmentStatus>("\"running\"").is_err());
    assert!(serde_json::from_str::<PolicyOutcome>("\"bypass\"").is_err());

    // Client-injected extra fields on IPC request DTOs rejected (deny_unknown_fields)
    let injected_create = serde_json::json!({
        "engagementId": ENG_UUID,
        "targetId": TARGET_UUID,
        "name": "Test",
        "allowsExecution": true
    });
    assert!(serde_json::from_value::<CreateAssessmentRequest>(injected_create).is_err());

    let injected_cancel = serde_json::json!({
        "assessmentId": ASSESS_UUID,
        "reason": "Done",
        "status": "cancelled"
    });
    assert!(serde_json::from_value::<CancelAssessmentRequest>(injected_cancel).is_err());

    // Response validator rejects allows_execution=true
    let bad_exec: BackendAssessmentPayload =
        serde_json::from_str(&sample_assessment_json("policy_verified", "allow", true))
            .expect("json");
    assert!(validate_assessment_payload(bad_exec, None).is_err());
}

#[tokio::test]
async fn transport_all_four_assessment_commands_attach_token_and_isolate_secrets() {
    // 1. create_assessment -> POST /api/v1/engagements/{id}/assessments (201)
    let (port, cap) = spawn_mock_http_server(
        "201 Created",
        "",
        sample_assessment_json("policy_verified", "allow", false),
        None,
    )
    .await;
    let (mgr, client, token, dir) = make_running_client(port, BackendApiClientConfig::default());
    let created = resolve_create_assessment(
        &client,
        CreateAssessmentRequest {
            engagement_id: ENG_UUID.to_string(),
            target_id: TARGET_UUID.to_string(),
            name: "API Surface Check".to_string(),
            description: Some("Initial policy check".to_string()),
        },
    )
    .await
    .expect("create_assessment");
    assert_eq!(created.id, ASSESS_UUID);
    assert_eq!(created.status, AssessmentStatus::PolicyVerified);
    assert_eq!(created.checkpoint_a_outcome, PolicyOutcome::Allow);
    assert!(!created.allows_execution);
    let serialized = serde_json::to_string(&created).expect("serialize");
    assert!(!serialized.contains(&token));
    let req = cap.lock().unwrap().clone().expect("captured");
    assert_eq!(req.method, "POST");
    assert_eq!(
        req.target,
        format!("/api/v1/engagements/{ENG_UUID}/assessments")
    );
    assert_eq!(
        req.authorization.as_deref(),
        Some(format!("Bearer {token}").as_str())
    );
    let sent_body: serde_json::Value = serde_json::from_str(&req.body).expect("json body");
    assert_eq!(sent_body["target_id"], TARGET_UUID);
    assert_eq!(sent_body["name"], "API Surface Check");
    assert_eq!(sent_body["description"], "Initial policy check");
    assert!(sent_body.get("allows_execution").is_none());
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // 2. list_assessments -> GET /api/v1/engagements/{id}/assessments?limit=10&offset=0&status=policy_denied
    let list_body = serde_json::json!({
        "items": [serde_json::from_str::<serde_json::Value>(&sample_assessment_json("policy_denied", "deny", false)).unwrap()],
        "total": 1,
        "limit": 10,
        "offset": 0
    })
    .to_string();
    let (port, cap) = spawn_mock_http_server("200 OK", "", list_body, None).await;
    let (mgr, client, token, dir) = make_running_client(port, BackendApiClientConfig::default());
    let listed = resolve_list_assessments(
        &client,
        ListAssessmentsRequest {
            engagement_id: ENG_UUID.to_string(),
            limit: Some(10),
            offset: Some(0),
            status: Some(AssessmentStatus::PolicyDenied),
        },
    )
    .await
    .expect("list_assessments");
    assert_eq!(listed.total, 1);
    assert_eq!(listed.items[0].status, AssessmentStatus::PolicyDenied);
    assert!(!listed.items[0].allows_execution);
    let req = cap.lock().unwrap().clone().expect("captured");
    assert_eq!(req.method, "GET");
    assert_eq!(
        req.target,
        format!(
            "/api/v1/engagements/{ENG_UUID}/assessments?limit=10&offset=0&status=policy_denied"
        )
    );
    assert_eq!(
        req.authorization.as_deref(),
        Some(format!("Bearer {token}").as_str())
    );
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // 3. get_assessment -> GET /api/v1/assessments/{id}
    let (port, cap) = spawn_mock_http_server(
        "200 OK",
        "",
        sample_assessment_json("policy_indeterminate", "indeterminate", false),
        None,
    )
    .await;
    let (mgr, client, token, dir) = make_running_client(port, BackendApiClientConfig::default());
    let fetched = resolve_get_assessment(
        &client,
        GetAssessmentRequest {
            assessment_id: ASSESS_UUID.to_string(),
        },
    )
    .await
    .expect("get_assessment");
    assert_eq!(fetched.status, AssessmentStatus::PolicyIndeterminate);
    assert!(!fetched.allows_execution);
    let req = cap.lock().unwrap().clone().expect("captured");
    assert_eq!(req.method, "GET");
    assert_eq!(req.target, format!("/api/v1/assessments/{ASSESS_UUID}"));
    assert_eq!(
        req.authorization.as_deref(),
        Some(format!("Bearer {token}").as_str())
    );
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // 4. cancel_assessment -> POST /api/v1/assessments/{id}/cancel
    let (port, cap) = spawn_mock_http_server(
        "200 OK",
        "",
        sample_assessment_json("cancelled", "allow", false),
        None,
    )
    .await;
    let (mgr, client, token, dir) = make_running_client(port, BackendApiClientConfig::default());
    let cancelled = resolve_cancel_assessment(
        &client,
        CancelAssessmentRequest {
            assessment_id: ASSESS_UUID.to_string(),
            reason: "Rescheduled".to_string(),
        },
    )
    .await
    .expect("cancel_assessment");
    assert_eq!(cancelled.status, AssessmentStatus::Cancelled);
    assert!(!cancelled.allows_execution);
    let req = cap.lock().unwrap().clone().expect("captured");
    assert_eq!(req.method, "POST");
    assert_eq!(
        req.target,
        format!("/api/v1/assessments/{ASSESS_UUID}/cancel")
    );
    assert_eq!(
        req.authorization.as_deref(),
        Some(format!("Bearer {token}").as_str())
    );
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn transport_error_mapping_redirects_oversize_malformed_and_timeout() {
    let cases = [
        (
            "401 Unauthorized",
            "",
            r#"{"detail":"unauthorized"}"#,
            IpcErrorCode::Unauthorized,
        ),
        (
            "404 Not Found",
            "",
            r#"{"detail":"not found"}"#,
            IpcErrorCode::NotFound,
        ),
        (
            "409 Conflict",
            "",
            r#"{"detail":"conflict"}"#,
            IpcErrorCode::Conflict,
        ),
        (
            "422 Unprocessable Entity",
            "",
            r#"{"detail":"invalid"}"#,
            IpcErrorCode::InvalidRequest,
        ),
        (
            "302 Found",
            "Location: http://169.254.169.254/latest/meta-data/\r\n",
            "{}",
            IpcErrorCode::UnexpectedStatus,
        ),
        (
            "200 OK",
            "",
            "{broken-json",
            IpcErrorCode::InvalidBackendResponse,
        ),
    ];

    for (status_line, extra_headers, body, expected_code) in cases {
        let (port, _) =
            spawn_mock_http_server(status_line, extra_headers, body.to_string(), None).await;
        let (mgr, client, token, dir) =
            make_running_client(port, BackendApiClientConfig::default());
        let err = resolve_get_assessment(
            &client,
            GetAssessmentRequest {
                assessment_id: ASSESS_UUID.to_string(),
            },
        )
        .await
        .expect_err("expected error");
        assert_eq!(err.code, expected_code, "status_line={status_line}");
        assert!(!err.message.contains(&token));
        let _ = mgr.shutdown();
        let _ = fs::remove_dir_all(dir);
    }

    // Oversized response rejected
    let (port, _) = spawn_mock_http_server("200 OK", "", "a".repeat(2048), None).await;
    let cfg = BackendApiClientConfig {
        max_response_bytes: 256,
        ..BackendApiClientConfig::default()
    };
    let (mgr, client, _, dir) = make_running_client(port, cfg);
    let err = resolve_get_assessment(
        &client,
        GetAssessmentRequest {
            assessment_id: ASSESS_UUID.to_string(),
        },
    )
    .await
    .expect_err("expected oversize");
    assert_eq!(err.code, IpcErrorCode::ResponseTooLarge);
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // Timeout rejected
    let (port, _) = spawn_mock_http_server(
        "200 OK",
        "",
        sample_assessment_json("policy_verified", "allow", false),
        Some(Duration::from_millis(250)),
    )
    .await;
    let cfg = BackendApiClientConfig {
        request_timeout: Duration::from_millis(50),
        ..BackendApiClientConfig::default()
    };
    let (mgr, client, _, dir) = make_running_client(port, cfg);
    let err = resolve_get_assessment(
        &client,
        GetAssessmentRequest {
            assessment_id: ASSESS_UUID.to_string(),
        },
    )
    .await
    .expect_err("expected timeout");
    assert_eq!(err.code, IpcErrorCode::RequestTimeout);
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // Cross-engagement response mismatch rejected fail-closed
    let mismatched_json =
        sample_assessment_json("policy_verified", "allow", false).replace(ENG_UUID, OTHER_ENG_UUID);
    let (port, _) = spawn_mock_http_server("201 Created", "", mismatched_json, None).await;
    let (mgr, client, _, dir) = make_running_client(port, BackendApiClientConfig::default());
    let err = resolve_create_assessment(
        &client,
        CreateAssessmentRequest {
            engagement_id: ENG_UUID.to_string(),
            target_id: TARGET_UUID.to_string(),
            name: "Mismatch Check".to_string(),
            description: None,
        },
    )
    .await
    .expect_err("expected mismatch error");
    assert_eq!(err.code, IpcErrorCode::InvalidBackendResponse);
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // Verify BackendExecutableResolver stays linked & no unused warnings
    let _ = std::any::type_name::<BackendExecutableResolver>();
}

#[tokio::test]
async fn delete_assessment_validates_uuid_unknown_fields_and_transport() {
    // Reject unknown fields before IPC execution
    let unknown: Result<DeleteAssessmentRequest, _> = serde_json::from_str(&format!(
        r#"{{"assessmentId":"{ASSESS_UUID}","permanent":true}}"#
    ));
    assert!(unknown.is_err());

    // 1. Invalid UUID fails before HTTP
    let (port, cap) = spawn_mock_http_server("204 No Content", "", String::new(), None).await;
    let (mgr, client, _, dir) = make_running_client(port, BackendApiClientConfig::default());
    let bad = resolve_delete_assessment(
        &client,
        DeleteAssessmentRequest {
            assessment_id: "not-a-uuid".to_string(),
        },
    )
    .await
    .expect_err("invalid uuid must fail");
    assert_eq!(bad.code, IpcErrorCode::InvalidRequest);
    assert!(cap.lock().unwrap().is_none());
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // 2. Successful DELETE -> 204 No Content with Bearer token & request metadata
    let (port, cap) = spawn_mock_http_server("204 No Content", "", String::new(), None).await;
    let (mgr, client, token, dir) = make_running_client(port, BackendApiClientConfig::default());
    resolve_delete_assessment(
        &client,
        DeleteAssessmentRequest {
            assessment_id: ASSESS_UUID.to_string(),
        },
    )
    .await
    .expect("delete_assessment 204");
    let req = cap.lock().unwrap().clone().expect("captured");
    assert_eq!(req.method, "DELETE");
    assert_eq!(req.target, format!("/api/v1/assessments/{ASSESS_UUID}"));
    assert_eq!(
        req.authorization.as_deref(),
        Some(format!("Bearer {token}").as_str())
    );
    let _ = mgr.shutdown();
    let _ = fs::remove_dir_all(dir);

    // 3. 404, 409, and 302 errors map cleanly without leaking token
    for (status, header, body, expected) in [
        (
            "404 Not Found",
            "",
            r#"{"detail":"Assessment not found"}"#,
            IpcErrorCode::NotFound,
        ),
        (
            "409 Conflict",
            "",
            r#"{"detail":"Assessment cannot be deleted while execution is running."}"#,
            IpcErrorCode::Conflict,
        ),
        (
            "302 Found",
            "Location: http://127.0.0.1:9999/redirect\r\n",
            "",
            IpcErrorCode::UnexpectedStatus,
        ),
    ] {
        let (port, _) = spawn_mock_http_server(status, header, body.to_string(), None).await;
        let (mgr, client, tok, dir) = make_running_client(port, BackendApiClientConfig::default());
        let err = resolve_delete_assessment(
            &client,
            DeleteAssessmentRequest {
                assessment_id: ASSESS_UUID.to_string(),
            },
        )
        .await
        .expect_err("expected error");
        assert_eq!(err.code, expected, "status={status}");
        assert!(!err.message.contains(&tok));
        let _ = mgr.shutdown();
        let _ = fs::remove_dir_all(dir);
    }
}
