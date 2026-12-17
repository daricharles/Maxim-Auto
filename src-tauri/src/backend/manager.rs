//! Backend lifecycle state machine, startup orchestration, unexpected-exit
//! monitoring, and idempotent graceful-then-forced shutdown.
//!
//! Spawning and monitoring execute on the **same** long-lived `backend-lifecycle`
//! thread so Linux `PR_SET_PDEATHSIG(SIGTERM)` stays bound to an active thread
//! for the entire lifetime of the backend child (never firing spuriously when
//! startup completes, while still protecting against hard Tauri crashes).

use crate::backend::config::{
    allocate_ephemeral_loopback_port, build_backend_launch_spec, build_migration_spec, ApiToken,
    BackendError, BackendRuntimeConfig, LOOPBACK_HOST,
};
use crate::backend::health::{LoopbackReadinessProbe, ReadinessOutcome, ReadinessProbe};
use crate::backend::log_lifecycle;
use crate::backend::process::{
    terminate_and_reap, ManagedProcess, ProcessLauncher, RealProcessLauncher,
};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Current lifecycle state of the Tauri-managed FastAPI backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendState {
    Stopped,
    Starting,
    Running { port: u16, pid: u32 },
    Stopping,
    Failed(String),
    ExitedUnexpectedly { exit_code: Option<i32> },
}

/// Non-sensitive snapshot of backend lifecycle status.
///
/// Intentionally omits the API token and environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendLifecycleSnapshot {
    pub state: BackendState,
    pub host: String,
    pub port: Option<u16>,
}

/// Atomic single-lock connection snapshot for Rust-mediated backend HTTP calls.
///
/// Guarantees `state`, `port`, and optional `ApiToken` are read together under one
/// mutex acquisition so callers can never mix port/token across lifecycle transitions.
#[derive(Debug, Clone)]
pub(crate) enum ActiveBackendConnection {
    Running { port: u16, token: Option<ApiToken> },
    NotRunning(BackendState),
}

struct InnerState {
    state: BackendState,
    port: Option<u16>,
    token: Option<ApiToken>,
    process: Option<Box<dyn ManagedProcess>>,
    shutdown_requested: bool,
}

/// Thread-safe manager owning the FastAPI backend process and its launch secret.
pub struct BackendManager {
    config: BackendRuntimeConfig,
    launcher: Arc<dyn ProcessLauncher>,
    probe: Arc<dyn ReadinessProbe>,
    port_allocator: Arc<dyn Fn() -> Result<u16, BackendError> + Send + Sync>,
    inner: Arc<(Mutex<InnerState>, Condvar)>,
    lifecycle_thread: Mutex<Option<JoinHandle<()>>>,
}

impl BackendManager {
    /// Construct a production `BackendManager` backed by real OS processes and loopback HTTP checks.
    pub fn new(config: BackendRuntimeConfig) -> Self {
        Self::with_components(
            config,
            Arc::new(RealProcessLauncher),
            Arc::new(LoopbackReadinessProbe),
            Arc::new(allocate_ephemeral_loopback_port),
        )
    }

    /// Construct a `BackendManager` with injectable components for deterministic testing.
    pub fn with_components(
        config: BackendRuntimeConfig,
        launcher: Arc<dyn ProcessLauncher>,
        probe: Arc<dyn ReadinessProbe>,
        port_allocator: Arc<dyn Fn() -> Result<u16, BackendError> + Send + Sync>,
    ) -> Self {
        Self {
            config,
            launcher,
            probe,
            port_allocator,
            inner: Arc::new((
                Mutex::new(InnerState {
                    state: BackendState::Stopped,
                    port: None,
                    token: None,
                    process: None,
                    shutdown_requested: false,
                }),
                Condvar::new(),
            )),
            lifecycle_thread: Mutex::new(None),
        }
    }

    /// Return a safe, secret-free snapshot of the current lifecycle state.
    pub fn snapshot(&self) -> BackendLifecycleSnapshot {
        let (lock, _) = &*self.inner;
        let guard = lock.lock().expect("backend state mutex poisoned");
        BackendLifecycleSnapshot {
            state: guard.state.clone(),
            host: LOOPBACK_HOST.to_string(),
            port: guard.port,
        }
    }

    /// Atomically obtain the active loopback port and optional API token under a
    /// single mutex acquisition.
    ///
    /// Never holds the lifecycle lock across I/O and never exposes the token via IPC.
    pub(crate) fn active_connection(&self, include_token: bool) -> ActiveBackendConnection {
        let (lock, _) = &*self.inner;
        let guard = lock.lock().expect("backend state mutex poisoned");
        match (&guard.state, guard.port, &guard.token) {
            (BackendState::Running { port, .. }, Some(active_port), Some(token))
                if *port == active_port =>
            {
                ActiveBackendConnection::Running {
                    port: active_port,
                    token: if include_token {
                        Some(token.clone())
                    } else {
                        None
                    },
                }
            }
            (BackendState::Running { .. }, _, _) => {
                ActiveBackendConnection::NotRunning(BackendState::Stopped)
            }
            (other, _, _) => ActiveBackendConnection::NotRunning(other.clone()),
        }
    }

    /// Execute the full bounded startup sequence and wait for readiness.
    ///
    /// Runs migrations, child spawning, readiness polling, and unexpected-exit monitoring
    /// on a single dedicated `backend-lifecycle` thread so Linux `PR_SET_PDEATHSIG`
    /// remains attached to a live thread for the full lifetime of the child process.
    pub fn start(&self) -> Result<u16, BackendError> {
        {
            let (lock, _) = &*self.inner;
            let mut guard = lock.lock().expect("backend state mutex poisoned");
            if let BackendState::Running { port, .. } = guard.state {
                return Ok(port);
            }
            guard.shutdown_requested = false;
            guard.state = BackendState::Starting;
            guard.port = None;
        }

        // Join any previous finished lifecycle thread before starting a new one.
        if let Some(prev) = self
            .lifecycle_thread
            .lock()
            .expect("lifecycle thread mutex poisoned")
            .take()
        {
            let _ = prev.join();
        }

        let (tx, rx) = mpsc::sync_channel::<Result<u16, BackendError>>(1);
        let config = self.config.clone();
        let launcher = Arc::clone(&self.launcher);
        let probe = Arc::clone(&self.probe);
        let port_allocator = Arc::clone(&self.port_allocator);
        let inner = Arc::clone(&self.inner);

        let handle = thread::Builder::new()
            .name("backend-lifecycle".to_string())
            .spawn(move || {
                run_lifecycle_thread(config, launcher, probe, port_allocator, inner, tx);
            })
            .map_err(|err| {
                let berr = BackendError::SpawnFailed(format!(
                    "Failed to spawn backend-lifecycle thread: {err}"
                ));
                mark_failed(&self.inner, &berr);
                berr
            })?;

        *self
            .lifecycle_thread
            .lock()
            .expect("lifecycle thread mutex poisoned") = Some(handle);

        rx.recv().unwrap_or_else(|_| {
            let err = BackendError::SpawnFailed(
                "backend-lifecycle thread terminated before reporting startup result".to_string(),
            );
            mark_failed(&self.inner, &err);
            Err(err)
        })
    }

    /// Gracefully shut down the managed backend process (escalating to forced termination
    /// after `graceful_shutdown_timeout`) and reap it before returning.
    ///
    /// Idempotent and safe to call multiple times during Tauri exit hooks or `Drop`.
    pub fn shutdown(&self) -> Result<(), BackendError> {
        let maybe_process = {
            let (lock, cvar) = &*self.inner;
            let mut guard = lock.lock().expect("backend state mutex poisoned");
            guard.shutdown_requested = true;
            cvar.notify_all();

            let proc_opt = guard.process.take();
            if proc_opt.is_some() {
                guard.state = BackendState::Stopping;
            }
            guard.port = None;
            guard.token = None;
            proc_opt
        };

        // First gracefully terminate & reap any active process we took ownership of.
        if let Some(mut child) = maybe_process {
            let pid = child.pid();
            log_lifecycle(
                "INFO",
                "backend_shutdown_initiated",
                serde_json::json!({
                    "pid": pid,
                    "graceful_timeout_ms": self.config.graceful_shutdown_timeout.as_millis() as u64,
                }),
            );

            let forced = terminate_and_reap(child.as_mut(), self.config.graceful_shutdown_timeout)?;

            if !forced {
                log_lifecycle(
                    "INFO",
                    "backend_shutdown_graceful_success",
                    serde_json::json!({ "pid": pid }),
                );
            }

            let (lock, _) = &*self.inner;
            let mut guard = lock.lock().expect("backend state mutex poisoned");
            guard.state = BackendState::Stopped;
        }

        // Join lifecycle thread (also ensures any in-flight startup finishes aborting & reaping).
        if let Some(handle) = self
            .lifecycle_thread
            .lock()
            .expect("lifecycle thread mutex poisoned")
            .take()
        {
            let _ = handle.join();
        }

        // Safety sweep if a process was parked just before join completed.
        let remaining_process = {
            let (lock, _) = &*self.inner;
            let mut guard = lock.lock().expect("backend state mutex poisoned");
            guard.process.take()
        };
        if let Some(mut child) = remaining_process {
            let _ = terminate_and_reap(child.as_mut(), self.config.graceful_shutdown_timeout);
            let (lock, _) = &*self.inner;
            let mut guard = lock.lock().expect("backend state mutex poisoned");
            guard.state = BackendState::Stopped;
        }

        Ok(())
    }
}

impl Drop for BackendManager {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn mark_failed(inner: &Arc<(Mutex<InnerState>, Condvar)>, err: &BackendError) {
    let (lock, _) = &**inner;
    let mut guard = lock.lock().expect("backend state mutex poisoned");
    guard.state = BackendState::Failed(err.to_string());
    guard.port = None;
    guard.token = None;
}

fn is_shutdown_requested(inner: &Arc<(Mutex<InnerState>, Condvar)>) -> bool {
    let (lock, _) = &**inner;
    let guard = lock.lock().expect("backend state mutex poisoned");
    guard.shutdown_requested
}

fn run_lifecycle_thread(
    config: BackendRuntimeConfig,
    launcher: Arc<dyn ProcessLauncher>,
    probe: Arc<dyn ReadinessProbe>,
    port_allocator: Arc<dyn Fn() -> Result<u16, BackendError> + Send + Sync>,
    inner: Arc<(Mutex<InnerState>, Condvar)>,
    startup_tx: mpsc::SyncSender<Result<u16, BackendError>>,
) {
    let start_result = start_backend_on_thread(
        &config,
        launcher.as_ref(),
        probe.as_ref(),
        port_allocator.as_ref(),
        &inner,
    );

    match start_result {
        Ok(port) => {
            let _ = startup_tx.send(Ok(port));
            monitor_until_exit_or_shutdown(&inner);
        }
        Err(err) => {
            mark_failed(&inner, &err);
            let _ = startup_tx.send(Err(err));
        }
    }
}

fn start_backend_on_thread(
    config: &BackendRuntimeConfig,
    launcher: &dyn ProcessLauncher,
    probe: &dyn ReadinessProbe,
    port_allocator: &(dyn Fn() -> Result<u16, BackendError> + Send + Sync),
    inner: &Arc<(Mutex<InnerState>, Condvar)>,
) -> Result<u16, BackendError> {
    log_lifecycle(
        "INFO",
        "backend_startup_initiated",
        serde_json::json!({
            "mode": format!("{:?}", config.executable.mode),
            "host": LOOPBACK_HOST,
            "max_port_attempts": config.max_port_attempts,
            "startup_timeout_s": config.startup_timeout.as_secs(),
        }),
    );

    log_lifecycle(
        "INFO",
        "backend_executable_resolved",
        serde_json::json!({
            "mode": format!("{:?}", config.executable.mode),
            "program": config.executable.program.display().to_string(),
            "working_dir": config.executable.working_dir.display().to_string(),
        }),
    );

    config.ensure_data_directories()?;
    let token = ApiToken::generate()?;

    // Step 1: Run Alembic migrations before launching FastAPI.
    let migration_spec = build_migration_spec(config)?;
    log_lifecycle(
        "INFO",
        "backend_migration_started",
        serde_json::json!({
            "database_file": config.database_path().file_name().and_then(|n| n.to_str()).unwrap_or("cybersentinel.db"),
        }),
    );

    if let Err(err) = launcher.run_migrations(&migration_spec, config.migration_timeout) {
        log_lifecycle(
            "ERROR",
            "backend_migration_failed",
            serde_json::json!({ "error": err.to_string() }),
        );
        return Err(err);
    }

    log_lifecycle(
        "INFO",
        "backend_migration_completed",
        serde_json::json!({ "status": "ok" }),
    );

    // Step 2: Allocate loopback port & launch FastAPI with bounded retries.
    let overall_deadline = Instant::now() + config.startup_timeout;
    let max_attempts = config.max_port_attempts.max(1);
    let mut last_error: Option<BackendError> = None;

    for attempt in 1..=max_attempts {
        if is_shutdown_requested(inner) {
            return Err(BackendError::ShutdownFailed(
                "Shutdown requested before backend launch".to_string(),
            ));
        }
        if Instant::now() >= overall_deadline {
            return Err(BackendError::ReadinessTimeout(format!(
                "Startup deadline ({}s) exceeded before attempt {attempt}",
                config.startup_timeout.as_secs()
            )));
        }

        let port = match port_allocator() {
            Ok(p) => p,
            Err(err) => {
                last_error = Some(err);
                continue;
            }
        };

        log_lifecycle(
            "INFO",
            "backend_port_allocated",
            serde_json::json!({
                "host": LOOPBACK_HOST,
                "port": port,
                "attempt": attempt,
                "max_attempts": max_attempts,
            }),
        );

        let launch_spec = build_backend_launch_spec(config, port, &token)?;
        let secret_arc = Arc::new(token.expose_secret().to_string());
        let mut child = match launcher.spawn_backend(&launch_spec, Some(secret_arc)) {
            Ok(c) => c,
            Err(err) => {
                last_error = Some(err);
                continue;
            }
        };

        let pid = child.pid();

        match wait_until_ready(config, probe, child.as_mut(), port, overall_deadline, inner) {
            Ok(()) => {
                log_lifecycle(
                    "INFO",
                    "backend_readiness_succeeded",
                    serde_json::json!({
                        "host": LOOPBACK_HOST,
                        "port": port,
                        "pid": pid,
                        "attempt": attempt,
                    }),
                );

                let (lock, _) = &**inner;
                let mut guard = lock.lock().expect("backend state mutex poisoned");
                if guard.shutdown_requested {
                    drop(guard);
                    let _ = terminate_and_reap(child.as_mut(), config.graceful_shutdown_timeout);
                    return Err(BackendError::ShutdownFailed(
                        "Shutdown requested before backend startup finalized".to_string(),
                    ));
                }
                guard.state = BackendState::Running { port, pid };
                guard.port = Some(port);
                guard.token = Some(token);
                guard.process = Some(child);
                return Ok(port);
            }
            Err(err) => {
                log_lifecycle(
                    "WARN",
                    "backend_readiness_attempt_failed",
                    serde_json::json!({
                        "port": port,
                        "pid": pid,
                        "attempt": attempt,
                        "error": err.to_string(),
                    }),
                );

                let _ = terminate_and_reap(child.as_mut(), config.graceful_shutdown_timeout);

                let should_retry = matches!(err, BackendError::ProcessExitedEarly { .. })
                    && attempt < max_attempts
                    && Instant::now() < overall_deadline
                    && !is_shutdown_requested(inner);
                last_error = Some(err);

                if !should_retry {
                    break;
                }
            }
        }
    }

    let final_err = last_error.unwrap_or_else(|| {
        BackendError::ReadinessFailed("Backend failed to become ready".to_string())
    });
    log_lifecycle(
        "ERROR",
        "backend_readiness_failed",
        serde_json::json!({ "error": final_err.to_string() }),
    );
    Err(final_err)
}

fn wait_until_ready(
    config: &BackendRuntimeConfig,
    probe: &dyn ReadinessProbe,
    child: &mut dyn ManagedProcess,
    port: u16,
    deadline: Instant,
    inner: &Arc<(Mutex<InnerState>, Condvar)>,
) -> Result<(), BackendError> {
    let mut last_reason = String::from("no readiness response received yet");

    loop {
        if is_shutdown_requested(inner) {
            return Err(BackendError::ShutdownFailed(
                "Shutdown requested during startup".to_string(),
            ));
        }

        if let Some(exit_code) = child.try_wait()? {
            return Err(BackendError::ProcessExitedEarly { exit_code });
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(BackendError::ReadinessTimeout(format!(
                "Backend on 127.0.0.1:{port} did not become ready within {}s (last check: {last_reason})",
                config.startup_timeout.as_secs()
            )));
        }

        let per_probe_timeout = remaining.min(Duration::from_secs(2));
        match probe.check_ready(port, per_probe_timeout) {
            ReadinessOutcome::Ready => return Ok(()),
            ReadinessOutcome::NotReady(reason) => {
                last_reason = reason;
            }
        }

        let sleep_for = config
            .poll_interval
            .min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            thread::sleep(sleep_for);
        }
    }
}

fn monitor_until_exit_or_shutdown(inner: &Arc<(Mutex<InnerState>, Condvar)>) {
    let (lock, cvar) = &**inner;
    loop {
        let mut guard = lock.lock().expect("backend state mutex poisoned");
        if guard.shutdown_requested {
            break;
        }

        let check_result = match guard.process.as_mut() {
            Some(proc_handle) => proc_handle.try_wait(),
            None => break,
        };

        match check_result {
            Ok(Some(exit_code)) => {
                let pid = guard.process.as_ref().map(|p| p.pid());
                if let Some(mut proc_handle) = guard.process.take() {
                    let _ = proc_handle.wait_reap();
                }
                guard.port = None;
                guard.token = None;
                guard.state = BackendState::ExitedUnexpectedly { exit_code };

                log_lifecycle(
                    "ERROR",
                    "backend_exited_unexpectedly",
                    serde_json::json!({
                        "pid": pid,
                        "exit_code": exit_code,
                    }),
                );
                break;
            }
            Ok(None) => {
                let (next_guard, _) = cvar
                    .wait_timeout(guard, Duration::from_millis(250))
                    .expect("backend condvar wait poisoned");
                if next_guard.shutdown_requested {
                    break;
                }
            }
            Err(err) => {
                log_lifecycle(
                    "ERROR",
                    "backend_monitor_error",
                    serde_json::json!({ "error": err.to_string() }),
                );
                break;
            }
        }
    }
}
