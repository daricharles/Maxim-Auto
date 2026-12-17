//! Shell-free process execution, migration running, output draining, and
//! graceful-then-forced termination for the FastAPI backend child process.

use crate::backend::config::{BackendError, ChildLaunchSpec};
use crate::backend::log_lifecycle;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;

/// Abstraction over a running backend child process for clean ownership and testing.
pub trait ManagedProcess: Send {
    fn pid(&self) -> u32;
    fn try_wait(&mut self) -> Result<Option<Option<i32>>, BackendError>;
    fn signal_terminate(&mut self) -> Result<(), BackendError>;
    fn force_kill(&mut self) -> Result<(), BackendError>;
    fn wait_reap(&mut self) -> Result<Option<i32>, BackendError>;
}

/// Abstraction for executing migrations and spawning the backend child process.
pub trait ProcessLauncher: Send + Sync {
    fn run_migrations(&self, spec: &ChildLaunchSpec, timeout: Duration)
        -> Result<(), BackendError>;

    fn spawn_backend(
        &self,
        spec: &ChildLaunchSpec,
        redacted_secret: Option<Arc<String>>,
    ) -> Result<Box<dyn ManagedProcess>, BackendError>;
}

/// Real OS process handle backed by `std::process::Child`.
pub struct RealManagedProcess {
    child: Child,
    pid: u32,
}

impl ManagedProcess for RealManagedProcess {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn try_wait(&mut self) -> Result<Option<Option<i32>>, BackendError> {
        self.child
            .try_wait()
            .map(|opt| opt.map(|status| status.code()))
            .map_err(|err| BackendError::ShutdownFailed(format!("try_wait failed: {err}")))
    }

    fn signal_terminate(&mut self) -> Result<(), BackendError> {
        #[cfg(unix)]
        {
            let pid_i32 = i32::try_from(self.pid).map_err(|_| {
                BackendError::ShutdownFailed(format!("invalid PID for SIGTERM: {}", self.pid))
            })?;
            // SAFETY: Valid POSIX kill(pid, SIGTERM) targeting our direct child process.
            let rc = unsafe { libc::kill(pid_i32, libc::SIGTERM) };
            if rc != 0 {
                let os_err = std::io::Error::last_os_error();
                // ESRCH means the child has already exited; treat as non-fatal.
                if os_err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(BackendError::ShutdownFailed(format!(
                        "SIGTERM to pid {} failed: {os_err}",
                        self.pid
                    )));
                }
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            self.force_kill()
        }
    }

    fn force_kill(&mut self) -> Result<(), BackendError> {
        match self.child.kill() {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
            Err(err) => Err(BackendError::ShutdownFailed(format!(
                "force kill for pid {} failed: {err}",
                self.pid
            ))),
        }
    }

    fn wait_reap(&mut self) -> Result<Option<i32>, BackendError> {
        self.child
            .wait()
            .map(|status| status.code())
            .map_err(|err| BackendError::ShutdownFailed(format!("wait/reap failed: {err}")))
    }
}

/// Real shell-free process launcher using `std::process::Command`.
#[derive(Debug, Default, Clone)]
pub struct RealProcessLauncher;

impl RealProcessLauncher {
    fn build_command(spec: &ChildLaunchSpec) -> Command {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .current_dir(&spec.working_dir)
            .env_clear()
            .envs(&spec.env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // On Linux, instruct the kernel to send SIGTERM to the child if the parent
        // Tauri thread/process dies unexpectedly, preventing orphaned Python servers.
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGTERM)` is async-signal-safe and
            // operates strictly on the forked child prior to `exec`.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        cmd
    }
}

impl ProcessLauncher for RealProcessLauncher {
    fn run_migrations(
        &self,
        spec: &ChildLaunchSpec,
        timeout: Duration,
    ) -> Result<(), BackendError> {
        let mut cmd = Self::build_command(spec);
        let mut child = cmd.spawn().map_err(|err| {
            BackendError::MigrationFailed(format!(
                "Failed to launch Alembic process ({}): {err}",
                spec.program.display()
            ))
        })?;

        let stderr_handle = child.stderr.take().map(|stderr| {
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                let mut lines = Vec::new();
                for line in reader.lines().map_while(Result::ok).take(40) {
                    lines.push(truncate_line(&line, 300));
                }
                lines.join(" | ")
            })
        });
        let stdout_handle = child.stdout.take().map(|stdout| {
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for _ in reader.lines() {}
            })
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(exit_status)) => break exit_status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(BackendError::MigrationFailed(format!(
                            "Alembic migrations timed out after {}s",
                            timeout.as_secs()
                        )));
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(BackendError::MigrationFailed(format!(
                        "Error waiting for Alembic migrations: {err}"
                    )));
                }
            }
        };

        if let Some(h) = stdout_handle {
            let _ = h.join();
        }
        let stderr_summary = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        if !status.success() {
            return Err(BackendError::MigrationFailed(format!(
                "Alembic exited with code {:?}: {}",
                status.code(),
                if stderr_summary.is_empty() {
                    "no stderr output".to_string()
                } else {
                    stderr_summary
                }
            )));
        }

        Ok(())
    }

    fn spawn_backend(
        &self,
        spec: &ChildLaunchSpec,
        redacted_secret: Option<Arc<String>>,
    ) -> Result<Box<dyn ManagedProcess>, BackendError> {
        let mut cmd = Self::build_command(spec);
        let mut child = cmd.spawn().map_err(|err| {
            BackendError::SpawnFailed(format!(
                "Failed to spawn backend process ({}): {err}",
                spec.program.display()
            ))
        })?;

        let pid = child.id();

        // Drain stdout/stderr asynchronously so pipe buffers never block Uvicorn,
        // scrubbing the launch token defensively if it ever appeared in output.
        if let Some(stdout) = child.stdout.take() {
            let secret = redacted_secret.clone();
            let _ = thread::Builder::new()
                .name("backend-stdout".to_string())
                .spawn(move || drain_pipe(stdout, "stdout", secret));
        }
        if let Some(stderr) = child.stderr.take() {
            let secret = redacted_secret;
            let _ = thread::Builder::new()
                .name("backend-stderr".to_string())
                .spawn(move || drain_pipe(stderr, "stderr", secret));
        }

        Ok(Box::new(RealManagedProcess { child, pid }))
    }
}

/// Terminate a managed child process gracefully (`SIGTERM`), escalating to `SIGKILL`
/// if it does not exit within `graceful_timeout`, and always reaping the process.
pub fn terminate_and_reap(
    process: &mut dyn ManagedProcess,
    graceful_timeout: Duration,
) -> Result<bool, BackendError> {
    let pid = process.pid();

    // Already exited? Still ensure it is reaped.
    if process.try_wait()?.is_some() {
        let _ = process.wait_reap()?;
        return Ok(false);
    }

    process.signal_terminate()?;

    let deadline = Instant::now() + graceful_timeout;
    loop {
        if process.try_wait()?.is_some() {
            let _ = process.wait_reap()?;
            return Ok(false);
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    log_lifecycle(
        "WARN",
        "backend_shutdown_forced",
        serde_json::json!({
            "pid": pid,
            "reason": "graceful shutdown timeout exceeded",
            "graceful_timeout_ms": graceful_timeout.as_millis() as u64,
        }),
    );

    process.force_kill()?;
    let _ = process.wait_reap()?;
    Ok(true)
}

fn drain_pipe<R: std::io::Read>(pipe: R, stream_name: &str, secret: Option<Arc<String>>) {
    let reader = BufReader::new(pipe);
    for line in reader.lines().map_while(Result::ok) {
        let cleaned = sanitize_child_log_line(&line, secret.as_deref().map(String::as_str));
        log_lifecycle(
            "DEBUG",
            "backend_child_output",
            serde_json::json!({
                "stream": stream_name,
                "line": truncate_line(&cleaned, 500),
            }),
        );
    }
}

pub(crate) fn sanitize_child_log_line(line: &str, secret: Option<&str>) -> String {
    let mut sanitized = line.to_string();
    if let Some(tok) = secret {
        if !tok.is_empty() && sanitized.contains(tok) {
            sanitized = sanitized.replace(tok, "[REDACTED]");
        }
    }
    sanitized
}

fn truncate_line(line: &str, max_chars: usize) -> String {
    if line.chars().count() <= max_chars {
        line.to_string()
    } else {
        let mut s: String = line.chars().take(max_chars).collect();
        s.push_str("...[truncated]");
        s
    }
}
