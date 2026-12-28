//! CyberSentinelAI Tauri 2 desktop application entry library.
//!
//! Manages the local FastAPI backend lifecycle and exposes narrowly scoped,
//! typed IPC commands strictly mediated by Rust without exposing backend
//! credentials to frontend JavaScript.

pub mod backend;
pub mod ipc;

use backend::client::BackendApiClient;
use backend::config::BackendExecutableResolver;
use backend::control::{
    prepare_close, CloseOutcome, SessionController, CLOSE_STOP_DEADLINE, RENEW_INTERVAL,
};
use backend::transport::{resolve_mode, SystemSocket, TransportMode};
use backend::{log_lifecycle, BackendManager, BackendRuntimeConfig, BackendState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

/// Emitted to the window when closing could not confirm that work stopped.
const CLOSE_BLOCKED_EVENT: &str = "close-blocked";

/// Set while a close request is being handled.
#[derive(Default)]
struct CloseInProgress(AtomicBool);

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

/// Start the managed development backend and return a client bound to it.
fn start_managed_backend(app: &tauri::App) -> Result<BackendApiClient, Box<dyn std::error::Error>> {
    let app_data_dir = app.path().app_data_dir().map_err(|err| {
        std::io::Error::other(format!("Failed to resolve Tauri app_data_dir: {err}"))
    })?;

    let executable = BackendExecutableResolver::resolve_default().inspect_err(|err| {
        log_lifecycle(
            "ERROR",
            "backend_executable_resolution_failed",
            serde_json::json!({ "error": err.to_string() }),
        );
    })?;

    let runtime_config = BackendRuntimeConfig::new(executable, app_data_dir);
    let manager = Arc::new(BackendManager::new(runtime_config));
    let api_client = BackendApiClient::new(Arc::clone(&manager))?;

    // Spawn the backend and poll `/api/v1/ready` on a background thread so the
    // Tauri WebView/GTK main thread is never blocked.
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
        })?;

    app.manage(ManagedBackendState {
        manager,
        startup_thread: Mutex::new(Some(startup_handle)),
    });
    Ok(api_client)
}

/// Stop active work, confirm it, and only then let the application exit.
fn handle_close(app: AppHandle) {
    if app
        .state::<CloseInProgress>()
        .0
        .swap(true, Ordering::SeqCst)
    {
        return;
    }
    thread::spawn(move || {
        // A development backend that never became ready has no work to stop.
        let never_ran = app.try_state::<ManagedBackendState>().is_some_and(|state| {
            matches!(
                state.manager.snapshot().state,
                BackendState::Starting | BackendState::Stopped | BackendState::Failed(_)
            )
        });
        let outcome = if never_ran {
            CloseOutcome::Safe
        } else {
            let controller = app.state::<SessionController>();
            tauri::async_runtime::block_on(prepare_close(
                controller.inner(),
                CLOSE_STOP_DEADLINE,
                Duration::from_millis(500),
            ))
        };
        match outcome {
            CloseOutcome::Safe => app.exit(0),
            blocked => {
                if let Err(err) = app.emit(CLOSE_BLOCKED_EVENT, blocked) {
                    log_lifecycle(
                        "ERROR",
                        "close_blocked_event_failed",
                        serde_json::json!({ "error": err.to_string() }),
                    );
                }
                app.state::<CloseInProgress>()
                    .0
                    .store(false, Ordering::SeqCst);
            }
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .setup(|app| {
            let mode = resolve_mode(|name| std::env::var(name).ok(), cfg!(debug_assertions))
                .map_err(|reason| {
                    log_lifecycle(
                        "ERROR",
                        "backend_transport_misconfigured",
                        serde_json::json!({ "error": reason }),
                    );
                    std::io::Error::other(reason)
                })?;
            log_lifecycle(
                "INFO",
                "backend_transport_selected",
                serde_json::json!({ "transport": mode.as_str() }),
            );

            // The installed service is never started, signalled or replaced from here.
            let api_client = match mode {
                TransportMode::SystemUnix => BackendApiClient::system(SystemSocket::default())?,
                TransportMode::DevelopmentTcp => start_managed_backend(app)?,
            };

            let controller = SessionController::new(api_client.clone());
            let renewing = controller.clone();
            thread::Builder::new()
                .name("backend-session".to_string())
                .spawn(move || loop {
                    tauri::async_runtime::block_on(renewing.tick());
                    thread::sleep(RENEW_INTERVAL);
                })?;

            app.manage(CloseInProgress::default());
            app.manage(controller);
            app.manage(api_client);

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                handle_close(window.app_handle().clone());
            }
        })
        .invoke_handler(tauri::generate_handler![
            ipc::commands::get_backend_status,
            ipc::control::get_control_state,
            ipc::control::emergency_stop,
            ipc::control::reset_emergency_stop,
            ipc::control::close_anyway,
            ipc::commands::get_backend_info,
            ipc::commands::get_preferences,
            ipc::commands::update_preferences,
            ipc::commands::list_audit_events,
            ipc::engagements::create_engagement,
            ipc::engagements::list_engagements,
            ipc::engagements::get_engagement,
            ipc::engagements::update_engagement,
            ipc::engagements::get_engagement_policy_settings,
            ipc::engagements::update_engagement_policy_settings,
            ipc::engagements::list_scope_exclusions,
            ipc::engagements::evaluate_engagement_policy,
            ipc::engagements::create_target,
            ipc::engagements::list_targets,
            ipc::engagements::get_target,
            ipc::engagements::update_target,
            ipc::engagements::create_authorization,
            ipc::engagements::list_authorizations,
            ipc::engagements::get_permitted_classes,
            ipc::engagements::set_permitted_classes,
            ipc::engagements::list_launch_decisions,
            ipc::engagements::create_hostname_attestation,
            ipc::engagements::list_hostname_attestations,
            ipc::engagements::revoke_hostname_attestation,
            ipc::engagements::update_authorization,
            ipc::assessments::create_assessment,
            ipc::assessments::list_assessments,
            ipc::assessments::get_assessment,
            ipc::assessments::cancel_assessment,
            ipc::assessments::delete_assessment,
            ipc::executions::prepare_execution,
            ipc::executions::get_execution,
            ipc::executions::list_execution_findings,
            ipc::executions::list_execution_evidence,
            ipc::executions::cancel_execution,
            ipc::executions::request_real_launch,
            ipc::executions::list_execution_adapters,
            ipc::executions::list_assessment_executions,
            ipc::executions::list_assessment_findings,
            ipc::executions::get_execution_logs,
            ipc::executions::verify_execution_evidence,
            ipc::executions::get_assessment_report,
            ipc::executions::get_report_destination,
            ipc::executions::update_report_destination,
            ipc::executions::export_assessment_report,
            ipc::tools::import_tool_repository,
            ipc::tools::list_tools,
            ipc::tools::get_tool,
            ipc::tools::update_tool_metadata,
            ipc::tools::retry_tool_import,
            ipc::tools::cancel_tool_import,
            ipc::tools::disable_tool,
            ipc::tools::enable_tool,
            ipc::tools::remove_tool,
            ipc::environments::create_llm_provider,
            ipc::environments::list_llm_providers,
            ipc::environments::test_llm_provider,
            ipc::environments::delete_llm_provider,
            ipc::environments::get_tool_preparation_plan,
            ipc::environments::get_tool_configuration,
            ipc::environments::save_tool_configuration,
            ipc::environments::prepare_tool_environment,
            ipc::environments::list_tool_environments,
            ipc::runs::create_assessment_run,
            ipc::runs::list_assessment_runs,
            ipc::runs::get_assessment_run,
            ipc::runs::cancel_assessment_run,
            ipc::runs::cancel_run_child_execution,
            ipc::runs::list_run_findings,
        ])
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
