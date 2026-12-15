pub mod analyzer;
pub mod commands;
pub mod config;
pub mod models;
pub mod os_adapter;
pub mod quarantine;
pub mod report;
pub mod sandbox;
pub mod torrent;

use commands::AppState;
use tauri::{Manager, RunEvent};

pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            commands::get_env_diagnostics,
            commands::get_settings,
            commands::update_settings,
            commands::precheck_torrent_file,
            commands::precheck_torrent_bytes,
            commands::precheck_magnet,
            commands::start_quarantine_download,
            commands::get_session_snapshot,
            commands::set_download_paused,
            commands::resolve_threat_decision,
            commands::emergency_abort_and_purge,
            commands::run_file_in_sandbox,
            commands::release_verified_files,
            commands::export_report,
        ])
        .build(tauri::generate_context!())
        .expect("error while building SaveTorrent Tauri application");

    // Standalone lifecycle invariant: no background daemon persists after closing SaveTorrent.
    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            let pipeline = state.pipeline.clone();
            tauri::async_runtime::block_on(async move {
                pipeline.shutdown_active_runtime().await;
            });
            let guard = state.pipeline.state_machine().read();
            if let Some(sm) = guard.as_ref() {
                let _ = state
                    .pipeline
                    .quarantine_backend()
                    .purge_session(&sm.quarantine_session_dir);
            }
        }
    });
}
