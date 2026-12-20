//! Transport selection and Unix socket verification (ADR-015, ADR-016).
//!
//! `development_tcp` starts a child backend on loopback with a launch token.
//! `system_unix` talks to the installed service over its socket: no token, no
//! child process and no fallback to TCP.

use std::path::{Path, PathBuf};

pub const ENV_TRANSPORT: &str = "CYBERSENTINEL_TRANSPORT";
pub const SYSTEM_SOCKET_PATH: &str = "/run/cybersentinel/api.sock";
/// Version of the desktop/backend contract. Must match the backend's `API_CONTRACT`.
pub const API_CONTRACT: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    DevelopmentTcp,
    SystemUnix,
}

impl TransportMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DevelopmentTcp => "development_tcp",
            Self::SystemUnix => "system_unix",
        }
    }
}

/// Choose the mode from the environment. Unknown or conflicting settings are errors.
///
/// `lookup` returns the value of an environment variable.
pub fn resolve_mode(
    lookup: impl Fn(&str) -> Option<String>,
    debug_build: bool,
) -> Result<TransportMode, String> {
    let mode = match lookup(ENV_TRANSPORT).as_deref() {
        None if debug_build => TransportMode::DevelopmentTcp,
        None => TransportMode::SystemUnix,
        Some("development_tcp") => TransportMode::DevelopmentTcp,
        Some("system_unix") => TransportMode::SystemUnix,
        Some(_) => {
            return Err(format!(
                "{ENV_TRANSPORT} must be 'development_tcp' or 'system_unix'"
            ))
        }
    };
    if mode == TransportMode::SystemUnix {
        for name in ["CYBERSENTINEL_API_TOKEN", "CYBERSENTINEL_DEV_BACKEND"] {
            if lookup(name).is_some() {
                return Err(format!(
                    "{name} cannot be set with the system_unix transport"
                ));
            }
        }
    }
    Ok(mode)
}

/// Why the service socket cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketProblem {
    NotInstalled,
    PermissionDenied,
    NotListening,
    Insecure,
}

/// The installed service's socket and who must own the directory holding it.
#[derive(Debug, Clone)]
pub struct SystemSocket {
    pub path: PathBuf,
    pub parent_owner: u32,
}

impl Default for SystemSocket {
    fn default() -> Self {
        Self {
            path: PathBuf::from(SYSTEM_SOCKET_PATH),
            parent_owner: 0,
        }
    }
}

impl SystemSocket {
    /// Check the path before connecting. Nothing is followed or repaired.
    #[cfg(unix)]
    pub fn verify(&self) -> Result<(), SocketProblem> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        let inspect = |path: &Path| {
            std::fs::symlink_metadata(path).map_err(|err| match err.kind() {
                std::io::ErrorKind::PermissionDenied => SocketProblem::PermissionDenied,
                _ => SocketProblem::NotInstalled,
            })
        };
        let socket = inspect(&self.path)?;
        let parent = inspect(self.path.parent().ok_or(SocketProblem::Insecure)?)?;
        if !parent.is_dir() || parent.uid() != self.parent_owner || parent.mode() & 0o022 != 0 {
            return Err(SocketProblem::Insecure);
        }
        if !socket.file_type().is_socket() {
            return Err(SocketProblem::Insecure);
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        if socket.uid() != unsafe { libc::geteuid() } {
            return Err(SocketProblem::PermissionDenied);
        }
        if socket.mode() & 0o077 != 0 {
            return Err(SocketProblem::Insecure);
        }
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn verify(&self) -> Result<(), SocketProblem> {
        let _: &Path = &self.path;
        Err(SocketProblem::NotInstalled)
    }
}
