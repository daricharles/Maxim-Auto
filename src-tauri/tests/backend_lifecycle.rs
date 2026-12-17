//! Unit and integration tests for Phase 2C.1: Secure Tauri-Managed FastAPI Backend Lifecycle.

use cybersentinel_desktop_lib::backend::config::{
    allocate_ephemeral_loopback_port, build_backend_launch_spec, build_migration_spec,
    sqlite_database_url, ApiToken, BackendError, BackendExecutable, BackendExecutableResolver,
    BackendExecutionMode, BackendRuntimeConfig, ChildLaunchSpec, ENV_API_TOKEN, ENV_BACKEND_HOST,
    ENV_DATABASE_URL, LOOPBACK_HOST,
};
use cybersentinel_desktop_lib::backend::health::{
    parse_readiness_http_response, ReadinessOutcome, ReadinessProbe,
};
use cybersentinel_desktop_lib::backend::manager::{BackendManager, BackendState};
use cybersentinel_desktop_lib::backend::process::{
    terminate_and_reap, ManagedProcess, ProcessLauncher, RealProcessLauncher,
};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cybersentinel_{prefix}_{}_{}",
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

// ---------------------------------------------------------------------------
// Mock test doubles
// ---------------------------------------------------------------------------

struct MockProcessState {
    pid: u32,
    exit_code: Option<Option<i32>>,
    terminated_signal: bool,
    force_killed: bool,
    reaped: bool,
    ignore_sigterm: bool,
}

struct MockProcess {
    state: Arc<Mutex<MockProcessState>>,
}

impl ManagedProcess for MockProcess {
    fn pid(&self) -> u32 {
        self.state.lock().unwrap().pid
    }

    fn try_wait(&mut self) -> Result<Option<Option<i32>>, BackendError> {
        Ok(self.state.lock().unwrap().exit_code)
    }

    fn signal_terminate(&mut self) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        st.terminated_signal = true;
        if !st.ignore_sigterm {
            st.exit_code = Some(Some(0));
        }
        Ok(())
    }

    fn force_kill(&mut self) -> Result<(), BackendError> {
        let mut st = self.state.lock().unwrap();
        st.force_killed = true;
        st.exit_code = Some(None);
        Ok(())
    }

    fn wait_reap(&mut self) -> Result<Option<i32>, BackendError> {
        let mut st = self.state.lock().unwrap();
        st.reaped = true;
        Ok(st.exit_code.flatten())
    }
}

struct MockLauncher {
    fail_migrations: bool,
    spawn_specs: Arc<Mutex<Vec<ChildLaunchSpec>>>,
    spawn_count: Arc<AtomicUsize>,
    early_exit_attempts: usize,
    ignore_sigterm: bool,
    last_process_state: Arc<Mutex<Option<Arc<Mutex<MockProcessState>>>>>,
}

impl MockLauncher {
    fn new() -> Self {
        Self {
            fail_migrations: false,
            spawn_specs: Arc::new(Mutex::new(Vec::new())),
            spawn_count: Arc::new(AtomicUsize::new(0)),
            early_exit_attempts: 0,
            ignore_sigterm: false,
            last_process_state: Arc::new(Mutex::new(None)),
        }
    }
}

impl ProcessLauncher for MockLauncher {
    fn run_migrations(
        &self,
        _spec: &ChildLaunchSpec,
        _timeout: Duration,
    ) -> Result<(), BackendError> {
        if self.fail_migrations {
            Err(BackendError::MigrationFailed(
                "simulated alembic failure".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    fn spawn_backend(
        &self,
        spec: &ChildLaunchSpec,
        _redacted_secret: Option<Arc<String>>,
    ) -> Result<Box<dyn ManagedProcess>, BackendError> {
        self.spawn_specs.lock().unwrap().push(spec.clone());
        let attempt = self.spawn_count.fetch_add(1, Ordering::SeqCst) + 1;
        let early_exit = attempt <= self.early_exit_attempts;
        let st = Arc::new(Mutex::new(MockProcessState {
            pid: 40_000 + attempt as u32,
            exit_code: if early_exit { Some(Some(1)) } else { None },
            terminated_signal: false,
            force_killed: false,
            reaped: false,
            ignore_sigterm: self.ignore_sigterm,
        }));
        *self.last_process_state.lock().unwrap() = Some(Arc::clone(&st));
        Ok(Box::new(MockProcess { state: st }))
    }
}

struct MockProbe {
    ready: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
}

impl MockProbe {
    fn new(ready: bool) -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(ready)),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ReadinessProbe for MockProbe {
    fn check_ready(&self, _port: u16, _timeout: Duration) -> ReadinessOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.ready.load(Ordering::SeqCst) {
            ReadinessOutcome::Ready
        } else {
            ReadinessOutcome::NotReady("simulated not ready".to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Token generation & isolation tests
// ---------------------------------------------------------------------------

#[test]
fn token_generation_produces_unique_256_bit_redacted_tokens() {
    let mut seen = HashSet::new();
    for _ in 0..32 {
        let token = ApiToken::generate().expect("generate token");
        assert_eq!(format!("{token}"), "[REDACTED]");
        assert_eq!(format!("{token:?}"), "ApiToken([REDACTED])");

        // Verify via build_backend_launch_spec that the env token is 64 hex chars (256 bits)
        let dir = temp_test_dir("tok");
        let cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
        let spec = build_backend_launch_spec(&cfg, 18999, &token).expect("launch spec");
        let raw = spec
            .env
            .get(ENV_API_TOKEN)
            .expect("CYBERSENTINEL_API_TOKEN in env");
        assert_eq!(raw.len(), 64, "256-bit hex token must be 64 chars");
        assert!(
            raw.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')),
            "token must be lowercase hex"
        );
        assert!(seen.insert(raw.clone()), "tokens must be unique");

        // Debug output of launch spec must never leak the raw token
        let spec_debug = format!("{spec:?}");
        assert!(!spec_debug.contains(raw));

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn token_is_never_in_cli_arguments_and_backend_binds_loopback_only() {
    let dir = temp_test_dir("args");
    let cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    let token = ApiToken::generate().expect("generate token");
    let spec = build_backend_launch_spec(&cfg, 18765, &token).expect("launch spec");

    let raw_token = spec.env.get(ENV_API_TOKEN).expect("token in env");
    for arg in &spec.args {
        assert!(
            !arg.contains(raw_token),
            "API token must NEVER appear in command-line arguments"
        );
        assert_ne!(arg, "0.0.0.0", "backend must never bind 0.0.0.0");
    }

    let host_idx = spec
        .args
        .iter()
        .position(|a| a == "--host")
        .expect("--host argument");
    assert_eq!(spec.args[host_idx + 1], LOOPBACK_HOST);
    assert_eq!(spec.env.get(ENV_BACKEND_HOST).unwrap(), LOOPBACK_HOST);

    // Migration spec must not include the runtime API token (least privilege)
    let mig_spec = build_migration_spec(&cfg).expect("migration spec");
    assert!(!mig_spec.env.contains_key(ENV_API_TOKEN));
    assert_eq!(
        mig_spec.env.get(ENV_DATABASE_URL),
        spec.env.get(ENV_DATABASE_URL)
    );

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 2. Executable resolution & SQLite URL tests
// ---------------------------------------------------------------------------

#[test]
fn executable_resolution_finds_dev_venv_and_rejects_missing_or_packaged() {
    let resolved = BackendExecutableResolver::resolve_development(None)
        .expect("resolve repository development backend/.venv/bin/python");
    assert_eq!(resolved.mode, BackendExecutionMode::DevelopmentVenv);
    assert!(resolved.program.is_file());
    assert!(resolved
        .program
        .to_string_lossy()
        .ends_with(".venv/bin/python"));
    assert!(resolved.working_dir.join("alembic.ini").is_file());

    let missing_dir = temp_test_dir("missing_backend");
    let missing_err = BackendExecutableResolver::resolve_development(Some(&missing_dir))
        .expect_err("missing venv should fail");
    assert!(matches!(
        missing_err,
        BackendError::ExecutableResolutionFailed(_)
    ));

    let packaged_err = BackendExecutableResolver::resolve_packaged_sidecar(Some(&missing_dir))
        .expect_err("packaged sidecar is not yet implemented");
    assert!(matches!(
        packaged_err,
        BackendError::PackagedSidecarNotImplemented(_)
    ));

    let _ = fs::remove_dir_all(&missing_dir);
}

#[test]
fn sqlite_url_requires_absolute_path_and_formats_four_slashes_on_unix() {
    let rel_err = sqlite_database_url(Path::new("relative/cybersentinel.db"))
        .expect_err("relative path must be rejected");
    assert!(matches!(rel_err, BackendError::DataDirectoryFailed(_)));

    let url = sqlite_database_url(Path::new("/tmp/cs_data/cybersentinel.db")).expect("abs path");
    assert_eq!(url, "sqlite+aiosqlite:////tmp/cs_data/cybersentinel.db");
}

// ---------------------------------------------------------------------------
// 3. Port allocation & retry tests
// ---------------------------------------------------------------------------

#[test]
fn port_allocation_returns_valid_ephemeral_loopback_port() {
    let port = allocate_ephemeral_loopback_port().expect("allocate loopback port");
    assert!(port > 0);
}

#[test]
fn startup_retries_when_first_port_bind_fails_and_succeeds_on_next_port() {
    let dir = temp_test_dir("retry");
    let mut cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    cfg.poll_interval = Duration::from_millis(10);
    cfg.startup_timeout = Duration::from_secs(5);
    cfg.max_port_attempts = 3;

    let mut launcher = MockLauncher::new();
    launcher.early_exit_attempts = 1; // Simulate EADDRINUSE on attempt 1
    let launcher = Arc::new(launcher);
    let probe = Arc::new(MockProbe::new(true));

    let next_port = Arc::new(AtomicUsize::new(19100));
    let alloc_port = Arc::clone(&next_port);
    let manager = BackendManager::with_components(
        cfg,
        launcher.clone(),
        probe.clone(),
        Arc::new(move || Ok(alloc_port.fetch_add(1, Ordering::SeqCst) as u16)),
    );

    let bound_port = manager.start().expect("should succeed on attempt 2");
    assert_eq!(bound_port, 19101);
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 2);
    assert!(matches!(
        manager.snapshot().state,
        BackendState::Running { port: 19101, .. }
    ));

    manager.shutdown().expect("clean shutdown");
    assert_eq!(manager.snapshot().state, BackendState::Stopped);

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 4. Readiness parsing, timeout, and migration failure tests
// ---------------------------------------------------------------------------

#[test]
fn readiness_parser_verifies_real_json_status_and_rejects_bad_responses() {
    let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ready\",\"checks\":{\"database\":\"ok\"},\"timestamp\":\"2026-12-17T00:00:00Z\"}";
    assert_eq!(
        parse_readiness_http_response(ok_resp),
        ReadinessOutcome::Ready
    );

    let not_ready_503 = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\r\n{\"status\":\"not_ready\",\"checks\":{\"database\":\"unavailable\"}}";
    assert!(matches!(
        parse_readiness_http_response(not_ready_503),
        ReadinessOutcome::NotReady(_)
    ));

    let bad_db_200 = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ready\",\"checks\":{\"database\":\"unavailable\"}}";
    assert!(matches!(
        parse_readiness_http_response(bad_db_200),
        ReadinessOutcome::NotReady(_)
    ));

    let invalid_json = b"HTTP/1.1 200 OK\r\n\r\n<html>not json</html>";
    assert!(matches!(
        parse_readiness_http_response(invalid_json),
        ReadinessOutcome::NotReady(_)
    ));
}

#[test]
fn migration_failure_aborts_startup_before_spawning_backend() {
    let dir = temp_test_dir("mig_fail");
    let cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    let mut launcher = MockLauncher::new();
    launcher.fail_migrations = true;
    let launcher = Arc::new(launcher);
    let probe = Arc::new(MockProbe::new(true));

    let manager =
        BackendManager::with_components(cfg, launcher.clone(), probe, Arc::new(|| Ok(19200)));

    let err = manager
        .start()
        .expect_err("migration failure must abort startup");
    assert!(matches!(err, BackendError::MigrationFailed(_)));
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 0);
    assert!(matches!(manager.snapshot().state, BackendState::Failed(_)));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn startup_timeout_terminates_and_reaps_child_process() {
    let dir = temp_test_dir("timeout");
    let mut cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    cfg.startup_timeout = Duration::from_millis(120);
    cfg.poll_interval = Duration::from_millis(20);
    cfg.graceful_shutdown_timeout = Duration::from_millis(100);
    cfg.max_port_attempts = 1;

    let launcher = Arc::new(MockLauncher::new());
    let probe = Arc::new(MockProbe::new(false)); // Never becomes ready

    let manager = BackendManager::with_components(
        cfg,
        launcher.clone(),
        probe.clone(),
        Arc::new(|| Ok(19201)),
    );

    let err = manager.start().expect_err("should time out");
    assert!(matches!(err, BackendError::ReadinessTimeout(_)));
    assert!(probe.calls.load(Ordering::SeqCst) >= 1);

    let child_state = launcher
        .last_process_state
        .lock()
        .unwrap()
        .clone()
        .expect("child spawned");
    let st = child_state.lock().unwrap();
    assert!(st.terminated_signal, "child must be signaled on timeout");
    assert!(st.reaped, "child must be reaped on timeout (no orphan)");

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 5. Shutdown escalation (graceful -> forced SIGKILL) & unexpected exit tests
// ---------------------------------------------------------------------------

#[test]
fn graceful_shutdown_timeout_escalates_to_forced_kill_and_reap_mock_and_real() {
    // Part A: Mock process ignoring SIGTERM
    let st = Arc::new(Mutex::new(MockProcessState {
        pid: 42_000,
        exit_code: None,
        terminated_signal: false,
        force_killed: false,
        reaped: false,
        ignore_sigterm: true,
    }));
    let mut mock_proc = MockProcess {
        state: Arc::clone(&st),
    };
    let forced =
        terminate_and_reap(&mut mock_proc, Duration::from_millis(80)).expect("terminate_and_reap");
    assert!(
        forced,
        "should escalate to force kill when SIGTERM is ignored"
    );
    {
        let guard = st.lock().unwrap();
        assert!(guard.terminated_signal);
        assert!(guard.force_killed);
        assert!(guard.reaped);
    }

    // Part B: Real Python subprocess that explicitly traps and ignores SIGTERM
    let spec = ChildLaunchSpec {
        program: PathBuf::from("/usr/bin/python3"),
        args: vec![
            "-c".to_string(),
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"
                .to_string(),
        ],
        working_dir: PathBuf::from("/tmp"),
        env: Default::default(),
    };
    let launcher = RealProcessLauncher;
    let mut real_proc = launcher
        .spawn_backend(&spec, None)
        .expect("spawn real sigterm-ignoring python process");
    // Give Python ~150ms to install SIG_IGN handler
    thread::sleep(Duration::from_millis(150));

    let real_forced = terminate_and_reap(&mut *real_proc, Duration::from_millis(200))
        .expect("force kill real stubborn process");
    assert!(
        real_forced,
        "real SIGTERM-ignoring process must be force killed"
    );
    assert!(
        real_proc.try_wait().expect("try_wait after reap").is_some(),
        "real process must be confirmed exited and reaped"
    );
}

#[test]
fn monitor_detects_unexpected_backend_exit_without_restarting() {
    let dir = temp_test_dir("unexp_exit");
    let mut cfg = BackendRuntimeConfig::new(dummy_executable(), dir.clone());
    cfg.poll_interval = Duration::from_millis(10);

    let launcher = Arc::new(MockLauncher::new());
    let probe = Arc::new(MockProbe::new(true));

    let manager =
        BackendManager::with_components(cfg, launcher.clone(), probe, Arc::new(|| Ok(19300)));

    manager.start().expect("start");
    assert!(matches!(
        manager.snapshot().state,
        BackendState::Running { .. }
    ));

    // Simulate sudden crash with exit code 137
    let child_state = launcher
        .last_process_state
        .lock()
        .unwrap()
        .clone()
        .expect("child");
    child_state.lock().unwrap().exit_code = Some(Some(137));

    // Wait for monitor thread to observe crash
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        if matches!(
            manager.snapshot().state,
            BackendState::ExitedUnexpectedly {
                exit_code: Some(137)
            }
        ) {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    assert_eq!(
        manager.snapshot().state,
        BackendState::ExitedUnexpectedly {
            exit_code: Some(137)
        }
    );
    // Must NOT automatically restart
    assert_eq!(launcher.spawn_count.load(Ordering::SeqCst), 1);

    manager.shutdown().expect("shutdown after crash");
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 6. Real end-to-end loopback FastAPI lifecycle test (Alembic + Uvicorn + Auth + Shutdown)
// ---------------------------------------------------------------------------

fn http_get_loopback(port: u16, path: &str, auth_header: Option<&str>) -> (u16, String) {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let auth_line = auth_header
        .map(|h| format!("Authorization: {h}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth_line}Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).expect("write");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read");
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, raw)
}

#[test]
fn real_fastapi_backend_runs_migrations_enforces_token_and_shuts_down_cleanly() {
    let executable = BackendExecutableResolver::resolve_development(None)
        .expect("dev backend/.venv/bin/python must exist");
    let data_dir = temp_test_dir("real_e2e");
    let mut cfg = BackendRuntimeConfig::new(executable, data_dir.clone());
    cfg.startup_timeout = Duration::from_secs(20);
    cfg.graceful_shutdown_timeout = Duration::from_secs(5);

    // 1. Start from a short-lived caller thread (mirrors Tauri setup()) to prove
    //    Linux PR_SET_PDEATHSIG stays bound to the long-lived lifecycle thread.
    let manager = Arc::new(BackendManager::new(cfg.clone()));
    let starter = Arc::clone(&manager);
    let port = thread::spawn(move || starter.start())
        .join()
        .expect("starter thread join")
        .expect("real FastAPI backend should start cleanly");

    // Allow caller thread exit to settle and verify backend stays healthy (no spurious SIGTERM)
    thread::sleep(Duration::from_millis(300));
    assert!(matches!(
        manager.snapshot().state,
        BackendState::Running { port: p, .. } if p == port
    ));

    // 2. Database created inside app_data_dir (NOT repo cwd), with WAL & schema migrated
    assert!(
        cfg.database_path().is_file(),
        "SQLite DB must exist in app_data_dir"
    );

    // 3. Readiness endpoint returns 200 ready
    let (ready_status, ready_raw) = http_get_loopback(port, "/api/v1/ready", None);
    assert_eq!(ready_status, 200);
    assert!(ready_raw.contains("\"status\":\"ready\""));

    // 4. Unauthenticated request to /api/v1/audit/events MUST be rejected with 401
    let (unauth_status, _) = http_get_loopback(port, "/api/v1/audit/events", None);
    assert_eq!(
        unauth_status, 401,
        "Backend must enforce generated CYBERSENTINEL_API_TOKEN"
    );

    // 5. Shutdown preserves existing DB file (never deletes/recreates)
    let db_len_before = fs::metadata(cfg.database_path()).unwrap().len();
    manager.shutdown().expect("graceful shutdown");
    assert_eq!(manager.snapshot().state, BackendState::Stopped);
    assert!(cfg.database_path().is_file());
    assert!(fs::metadata(cfg.database_path()).unwrap().len() >= db_len_before);

    // Confirm socket is closed after shutdown
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err(),
        "Backend port must no longer accept connections after shutdown"
    );

    let _ = fs::remove_dir_all(&data_dir);
}

// ---------------------------------------------------------------------------
// 7. Static security check: zero token exposure to frontend or Tauri IPC
// ---------------------------------------------------------------------------

#[test]
fn no_api_token_exposure_in_tauri_ipc_or_frontend_sources() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().expect("repo root");

    // Verify lib.rs only registers allowlisted Phase 2C.2 IPC commands and never exposes secrets
    let lib_rs = fs::read_to_string(manifest_dir.join("src/lib.rs")).expect("read lib.rs");
    assert!(!lib_rs.contains("expose_secret"));
    assert!(!lib_rs.contains("CYBERSENTINEL_API_TOKEN"));
    assert!(lib_rs.contains("ipc::commands::get_backend_status"));
    assert!(lib_rs.contains("ipc::commands::get_backend_info"));

    // Verify ipc/commands.rs never exposes secrets or accepts arbitrary URLs/methods/headers
    let ipc_rs =
        fs::read_to_string(manifest_dir.join("src/ipc/commands.rs")).expect("read commands.rs");
    assert!(!ipc_rs.contains("expose_secret"));
    assert!(!ipc_rs.contains("CYBERSENTINEL_API_TOKEN"));
    assert!(!ipc_rs.contains("ApiToken"));

    // Verify frontend/src and frontend/index.html never reference CYBERSENTINEL_API_TOKEN
    fn scan_dir(dir: &Path) {
        for entry in fs::read_dir(dir).expect("read dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                scan_dir(&path);
            } else if let Ok(content) = fs::read_to_string(&path) {
                assert!(
                    !content.contains("CYBERSENTINEL_API_TOKEN"),
                    "Frontend file {} must never reference CYBERSENTINEL_API_TOKEN",
                    path.display()
                );
            }
        }
    }

    scan_dir(&repo_root.join("frontend/src"));
    let index_html =
        fs::read_to_string(repo_root.join("frontend/index.html")).expect("read index.html");
    assert!(!index_html.contains("CYBERSENTINEL_API_TOKEN"));
}
