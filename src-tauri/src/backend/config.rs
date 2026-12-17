//! Configuration, token generation, executable resolution, and environment
//! preparation for the Tauri-managed FastAPI backend.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// The backend is strictly constrained to IPv4 loopback and never binds `0.0.0.0`.
pub const LOOPBACK_HOST: &str = "127.0.0.1";

/// Environment variable names shared with the Phase 1 FastAPI backend (`backend/app/core/config.py`).
pub const ENV_APP_ENV: &str = "CYBERSENTINEL_ENV";
pub const ENV_LOG_LEVEL: &str = "CYBERSENTINEL_LOG_LEVEL";
pub const ENV_BACKEND_HOST: &str = "CYBERSENTINEL_BACKEND_HOST";
pub const ENV_BACKEND_PORT: &str = "CYBERSENTINEL_BACKEND_PORT";
pub const ENV_API_TOKEN: &str = "CYBERSENTINEL_API_TOKEN";
pub const ENV_DATABASE_URL: &str = "CYBERSENTINEL_DATABASE_URL";
pub const ENV_WORK_DIR: &str = "CYBERSENTINEL_WORK_DIR";
pub const ENV_CORS_ORIGINS: &str = "CYBERSENTINEL_CORS_ORIGINS";
pub const ENV_SQLITE_BUSY_TIMEOUT_MS: &str = "CYBERSENTINEL_SQLITE_BUSY_TIMEOUT_MS";

/// Default restrictive CORS origins matching Phase 1 backend configuration.
pub const DEFAULT_CORS_ORIGINS: &str =
    "http://127.0.0.1:5173,http://localhost:5173,tauri://localhost,http://tauri.localhost";

/// Cryptographically secure 256-bit launch token (64 lowercase hex characters).
///
/// Redacts itself in `Debug` and `Display` to prevent accidental log exposure.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiToken {
    secret: String,
}

impl ApiToken {
    /// Generate a fresh 256-bit cryptographically random token using the OS CSPRNG.
    pub fn generate() -> Result<Self, BackendError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|err| {
            BackendError::TokenGenerationFailed(format!("OS CSPRNG failure: {err}"))
        })?;
        Ok(Self::from_bytes(&bytes))
    }

    /// Construct a token from exact 32-byte entropy (primarily for deterministic checks).
    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        Self { secret: out }
    }

    /// Expose raw secret strictly within crate boundaries (child env & future Rust IPC proxy).
    pub(crate) fn expose_secret(&self) -> &str {
        &self.secret
    }
}

impl fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiToken([REDACTED])")
    }
}

impl fmt::Display for ApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Errors returned by backend lifecycle operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    TokenGenerationFailed(String),
    ExecutableResolutionFailed(String),
    PackagedSidecarNotImplemented(String),
    DataDirectoryFailed(String),
    PortAllocationFailed(String),
    MigrationFailed(String),
    SpawnFailed(String),
    ReadinessTimeout(String),
    ReadinessFailed(String),
    ProcessExitedEarly { exit_code: Option<i32> },
    ShutdownFailed(String),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TokenGenerationFailed(msg) => write!(f, "token generation failed: {msg}"),
            Self::ExecutableResolutionFailed(msg) => {
                write!(f, "backend executable resolution failed: {msg}")
            }
            Self::PackagedSidecarNotImplemented(msg) => {
                write!(f, "packaged backend sidecar not yet implemented: {msg}")
            }
            Self::DataDirectoryFailed(msg) => {
                write!(f, "application data directory error: {msg}")
            }
            Self::PortAllocationFailed(msg) => write!(f, "loopback port allocation failed: {msg}"),
            Self::MigrationFailed(msg) => write!(f, "database migration failed: {msg}"),
            Self::SpawnFailed(msg) => write!(f, "backend process spawn failed: {msg}"),
            Self::ReadinessTimeout(msg) => write!(f, "backend readiness timed out: {msg}"),
            Self::ReadinessFailed(msg) => write!(f, "backend readiness check failed: {msg}"),
            Self::ProcessExitedEarly { exit_code } => {
                write!(f, "backend exited prematurely (exit_code={exit_code:?})")
            }
            Self::ShutdownFailed(msg) => write!(f, "backend shutdown failed: {msg}"),
        }
    }
}

impl std::error::Error for BackendError {}

/// Execution mode distinguishing local development venv vs future packaged sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendExecutionMode {
    DevelopmentVenv,
    PackagedSidecar,
}

/// Resolved backend executable and working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendExecutable {
    pub mode: BackendExecutionMode,
    pub program: PathBuf,
    pub working_dir: PathBuf,
    pub alembic_ini: Option<PathBuf>,
}

/// Strategy for resolving the backend runtime executable.
pub struct BackendExecutableResolver;

impl BackendExecutableResolver {
    /// Resolve the backend runtime for the current build mode.
    ///
    /// - Debug builds (or explicit `CYBERSENTINEL_DEV_BACKEND=1`): resolve `backend/.venv/bin/python`.
    /// - Release builds without dev override: look for packaged sidecar seam and return an honest
    ///   `PackagedSidecarNotImplemented` error until sidecar packaging is implemented and verified.
    pub fn resolve_default() -> Result<BackendExecutable, BackendError> {
        let prefer_dev = cfg!(debug_assertions)
            || std::env::var("CYBERSENTINEL_DEV_BACKEND")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

        if prefer_dev {
            Self::resolve_development(None)
        } else {
            Self::resolve_packaged_sidecar(None)
        }
    }

    /// Resolve the development Python virtual environment (`backend/.venv/bin/python`).
    pub fn resolve_development(
        explicit_backend_dir: Option<&Path>,
    ) -> Result<BackendExecutable, BackendError> {
        let mut candidate_dirs: Vec<PathBuf> = Vec::new();

        if let Some(dir) = explicit_backend_dir {
            candidate_dirs.push(dir.to_path_buf());
        } else {
            if let Ok(env_dir) = std::env::var("CYBERSENTINEL_BACKEND_DIR") {
                if !env_dir.trim().is_empty() {
                    candidate_dirs.push(PathBuf::from(env_dir));
                }
            }

            // Compile-time manifest dir is `<repo>/src-tauri`; sibling is `<repo>/backend`.
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            if let Some(repo_root) = manifest_dir.parent() {
                candidate_dirs.push(repo_root.join("backend"));
            }

            // Also check current working directory and its parent.
            if let Ok(cwd) = std::env::current_dir() {
                candidate_dirs.push(cwd.join("backend"));
                if let Some(parent) = cwd.parent() {
                    candidate_dirs.push(parent.join("backend"));
                }
            }
        }

        for backend_dir in &candidate_dirs {
            let python_path = backend_dir.join(".venv").join("bin").join("python");
            let alembic_ini = backend_dir.join("alembic.ini");
            if python_path.is_file() && alembic_ini.is_file() {
                let canonical_dir = fs::canonicalize(backend_dir)
                    .unwrap_or_else(|_| backend_dir.to_path_buf());
                // Preserve `.venv/bin/python` path without following symlink to `/usr/bin/python3.14`
                // so Python discovers `pyvenv.cfg` and activates the virtual environment cleanly!
                let venv_python = canonical_dir.join(".venv").join("bin").join("python");
                let canonical_alembic = canonical_dir.join("alembic.ini");
                return Ok(BackendExecutable {
                    mode: BackendExecutionMode::DevelopmentVenv,
                    program: venv_python,
                    working_dir: canonical_dir,
                    alembic_ini: Some(canonical_alembic),
                });
            }
        }

        Err(BackendError::ExecutableResolutionFailed(format!(
            "Could not locate development backend virtual environment (`backend/.venv/bin/python` and `backend/alembic.ini`). Checked: {}",
            candidate_dirs
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }

    /// Seam for future packaged Tauri 2 sidecar resolution.
    ///
    /// Packaged backend bundling is intentionally not implemented in Phase 2C.1.
    pub fn resolve_packaged_sidecar(
        sidecar_dir: Option<&Path>,
    ) -> Result<BackendExecutable, BackendError> {
        let search_dir = sidecar_dir
            .map(PathBuf::from)
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(Path::to_path_buf))
            })
            .unwrap_or_else(|| PathBuf::from("."));

        let candidate = search_dir.join("cybersentinel-backend");
        Err(BackendError::PackagedSidecarNotImplemented(format!(
            "Packaged backend sidecar resolution is reserved for a later packaging phase (expected future sidecar path: {}). In development, run a debug build or set CYBERSENTINEL_DEV_BACKEND=1.",
            candidate.display()
        )))
    }
}

/// Lifecycle configuration for launching and monitoring the local backend.
#[derive(Debug, Clone)]
pub struct BackendRuntimeConfig {
    pub executable: BackendExecutable,
    pub app_data_dir: PathBuf,
    pub app_env: String,
    pub log_level: String,
    pub cors_origins: String,
    pub sqlite_busy_timeout_ms: u32,
    pub startup_timeout: Duration,
    pub migration_timeout: Duration,
    pub poll_interval: Duration,
    pub graceful_shutdown_timeout: Duration,
    pub max_port_attempts: usize,
}

impl BackendRuntimeConfig {
    pub fn new(executable: BackendExecutable, app_data_dir: PathBuf) -> Self {
        Self {
            executable,
            app_data_dir,
            app_env: if cfg!(debug_assertions) {
                "development".to_string()
            } else {
                "production".to_string()
            },
            log_level: "INFO".to_string(),
            cors_origins: DEFAULT_CORS_ORIGINS.to_string(),
            sqlite_busy_timeout_ms: 5000,
            startup_timeout: Duration::from_secs(30),
            migration_timeout: Duration::from_secs(30),
            poll_interval: Duration::from_millis(200),
            graceful_shutdown_timeout: Duration::from_secs(5),
            max_port_attempts: 3,
        }
    }

    /// Absolute SQLite database file path inside the application data directory.
    pub fn database_path(&self) -> PathBuf {
        self.app_data_dir.join("cybersentinel.db")
    }

    /// Absolute scratch/work directory path inside the application data directory.
    pub fn work_dir(&self) -> PathBuf {
        self.app_data_dir.join("work")
    }

    /// Ensure the application data directory and work directory exist with restricted permissions.
    ///
    /// Never deletes, truncates, or modifies an existing SQLite database file.
    pub fn ensure_data_directories(&self) -> Result<(), BackendError> {
        for dir in [&self.app_data_dir, &self.work_dir()] {
            fs::create_dir_all(dir).map_err(|err| {
                BackendError::DataDirectoryFailed(format!(
                    "Failed to create directory {}: {err}",
                    dir.display()
                ))
            })?;

            #[cfg(unix)]
            {
                let perms = fs::Permissions::from_mode(0o700);
                fs::set_permissions(dir, perms).map_err(|err| {
                    BackendError::DataDirectoryFailed(format!(
                        "Failed to set 0700 permissions on {}: {err}",
                        dir.display()
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// Build the SQLAlchemy async SQLite URL for the resolved absolute database path.
    pub fn database_url(&self) -> Result<String, BackendError> {
        sqlite_database_url(&self.database_path())
    }
}

/// Convert an absolute filesystem path into a SQLAlchemy `sqlite+aiosqlite://` URL.
pub fn sqlite_database_url(db_path: &Path) -> Result<String, BackendError> {
    if !db_path.is_absolute() {
        return Err(BackendError::DataDirectoryFailed(format!(
            "SQLite database path must be absolute, got: {}",
            db_path.display()
        )));
    }
    let path_str = db_path.to_str().ok_or_else(|| {
        BackendError::DataDirectoryFailed("SQLite database path is not valid UTF-8".to_string())
    })?;
    // On Unix, `path_str` starts with `/`, so `sqlite+aiosqlite:///` + `/...` produces
    // `sqlite+aiosqlite:////...`, which SQLAlchemy parses as an absolute path.
    Ok(format!("sqlite+aiosqlite:///{path_str}"))
}

/// Reserve an available ephemeral loopback port on `127.0.0.1` and release it immediately.
///
/// Callers must handle the small TOCTOU window via bounded startup retries if another local
/// process claims the port before Python binds it.
pub fn allocate_ephemeral_loopback_port() -> Result<u16, BackendError> {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let listener = TcpListener::bind(addr).map_err(|err| {
        BackendError::PortAllocationFailed(format!("Failed to bind 127.0.0.1:0: {err}"))
    })?;
    let port = listener
        .local_addr()
        .map_err(|err| {
            BackendError::PortAllocationFailed(format!("Failed to read bound loopback port: {err}"))
        })?
        .port();
    drop(listener);
    Ok(port)
}

/// Complete, shell-free specification for running either Alembic migrations or the FastAPI server.
#[derive(Clone)]
pub struct ChildLaunchSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub env: BTreeMap<String, String>,
}

impl fmt::Debug for ChildLaunchSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print raw environment values (contains CYBERSENTINEL_API_TOKEN).
        let env_keys: Vec<&String> = self.env.keys().collect();
        f.debug_struct("ChildLaunchSpec")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("working_dir", &self.working_dir)
            .field("env_keys", &env_keys)
            .finish()
    }
}

/// Build a clean base child environment containing only minimal OS vars + explicit app settings.
fn base_child_env(config: &BackendRuntimeConfig) -> Result<BTreeMap<String, String>, BackendError> {
    let mut env = BTreeMap::new();

    // Carry only non-secret minimal OS runtime vars needed by Python/SQLite.
    for key in ["PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR"] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }

    env.insert("PYTHONUNBUFFERED".to_string(), "1".to_string());
    env.insert(ENV_APP_ENV.to_string(), config.app_env.clone());
    env.insert(ENV_LOG_LEVEL.to_string(), config.log_level.clone());
    env.insert(ENV_DATABASE_URL.to_string(), config.database_url()?);
    env.insert(
        ENV_WORK_DIR.to_string(),
        config.work_dir().to_string_lossy().to_string(),
    );
    env.insert(
        ENV_SQLITE_BUSY_TIMEOUT_MS.to_string(),
        config.sqlite_busy_timeout_ms.to_string(),
    );
    env.insert(ENV_CORS_ORIGINS.to_string(), config.cors_origins.clone());

    Ok(env)
}

/// Construct the shell-free Alembic migration launch specification.
///
/// Uses the exact same database URL and configuration environment as the FastAPI server,
/// without injecting the runtime API token (least privilege).
pub fn build_migration_spec(
    config: &BackendRuntimeConfig,
) -> Result<ChildLaunchSpec, BackendError> {
    let alembic_ini = config.executable.alembic_ini.as_ref().ok_or_else(|| {
        BackendError::MigrationFailed(
            "Alembic configuration path is unavailable for this backend execution mode".to_string(),
        )
    })?;

    let env = base_child_env(config)?;
    let args = vec![
        "-m".to_string(),
        "alembic".to_string(),
        "-c".to_string(),
        alembic_ini.to_string_lossy().to_string(),
        "upgrade".to_string(),
        "head".to_string(),
    ];

    Ok(ChildLaunchSpec {
        program: config.executable.program.clone(),
        args,
        working_dir: config.executable.working_dir.clone(),
        env,
    })
}

/// Construct the shell-free FastAPI Uvicorn launch specification.
///
/// Guarantees:
/// - Always binds to `127.0.0.1` (loopback only).
/// - Never includes `CYBERSENTINEL_API_TOKEN` in CLI arguments; passes it exclusively in `env`.
pub fn build_backend_launch_spec(
    config: &BackendRuntimeConfig,
    port: u16,
    token: &ApiToken,
) -> Result<ChildLaunchSpec, BackendError> {
    if port == 0 {
        return Err(BackendError::PortAllocationFailed(
            "Backend launch port must be non-zero".to_string(),
        ));
    }

    let mut env = base_child_env(config)?;
    env.insert(ENV_BACKEND_HOST.to_string(), LOOPBACK_HOST.to_string());
    env.insert(ENV_BACKEND_PORT.to_string(), port.to_string());
    env.insert(ENV_API_TOKEN.to_string(), token.expose_secret().to_string());

    let args = vec![
        "-m".to_string(),
        "uvicorn".to_string(),
        "app.main:app".to_string(),
        "--host".to_string(),
        LOOPBACK_HOST.to_string(),
        "--port".to_string(),
        port.to_string(),
    ];

    Ok(ChildLaunchSpec {
        program: config.executable.program.clone(),
        args,
        working_dir: config.executable.working_dir.clone(),
        env,
    })
}
