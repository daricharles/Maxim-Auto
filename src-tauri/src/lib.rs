//! CyberSentinelAI Tauri 2 desktop application entry library.
//!
//! Manages the local FastAPI backend lifecycle strictly inside Rust without
//! blocking the UI thread and without exposing backend secrets to frontend code.

pub mod backend;

use backend::config::BackendExecutableResolver;
use backend::{log_lifecycle, BackendManager, BackendRuntimeConfig};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use tauri::{Manager, RunEvent};

/// Tauri managed state holding the backend manager and startup worker handle.
struct ManagedBackendState {
    manager: Arc<BackendManager>,
    startup_thread: Mutex<Option<JoinHandle<()>>>,
}

impl ManagedBackendState {
    fn shutdown_and_join(&self) {
        if let Err(err) = self.manager.shutdown() {
            log_lifecycle(
                "ERROR",
                "backend_shutdown_error",
                serde_json::json!({ "error": err.to_string() }),
            );
        }
        if let Some(handle) = self
            .startup_thread
            .lock()
            .expect("startup thread mutex poisoned")
            .take()
        {
            let _ = handle.join();
        }
        // Final idempotent pass in case startup completed right as shutdown began.
        let _ = self.manager.shutdown();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .setup(|app| {
            let app_data_dir = app.path().app_data_dir().map_err(|err| {
                std::io::Error::other(format!("Failed to resolve Tauri app_data_dir: {err}"))
            })?;

            let executable = match BackendExecutableResolver::resolve_default() {
                Ok(exec) => exec,
                Err(err) => {
                    log_lifecycle(
                        "ERROR",
                        "backend_executable_resolution_failed",
                        serde_json::json!({ "error": err.to_string() }),
                    );
                    return Err(Box::new(err));
                }
            };

            let runtime_config = BackendRuntimeConfig::new(executable, app_data_dir);
            let manager = Arc::new(BackendManager::new(runtime_config));

            // Run migrations, spawn FastAPI, and poll `/api/v1/ready` on a background thread
            // so the Tauri WebView/GTK main thread is never blocked.
            let startup_manager = Arc::clone(&manager);
            let startup_handle = thread::Builder::new()
                .name("backend-startup".to_string())
                .spawn(move || {
                    if let Err(err) = startup_manager.start() {
                        log_lifecycle(
                            "ERROR",
                            "backend_startup_failed",
                            serde_json::json!({ "error": err.to_string() }),
                        );
                    }
                })
                .map_err(|err| {
                    std::io::Error::other(format!("Failed to spawn backend startup thread: {err}"))
                })?;

            app.manage(ManagedBackendState {
                manager,
                startup_thread: Mutex::new(Some(startup_handle)),
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building CyberSentinelAI desktop application");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::Exit) {
            if let Some(state) = app_handle.try_state::<ManagedBackendState>() {
                state.shutdown_and_join();
            }
        }
    });
}
