pub mod analyzer;
pub mod commands;
pub mod config;
pub mod models;
pub mod monitor;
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
        .setup(|app| {
            let state = app.state::<AppState>();
            state.attach_monitor_emitter(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_monitor_snapshot,
            commands::clear_monitor_logs,
            commands::run_local_file_in_sandbox,
            commands::take_pending_launch_inputs,
            commands::get_env_diagnostics,
            commands::get_settings,
            commands::update_settings,
            commands::toggle_alt_speed,
            commands::precheck_torrent_file,
            commands::precheck_torrent_bytes,
            commands::precheck_magnet,
            commands::start_quarantine_download,
            commands::get_session_snapshot,
            commands::list_sessions,
            commands::select_session,
            commands::remove_session,
            commands::add_category,
            commands::set_session_category,
            commands::set_session_tags,
            commands::move_queue_position,
            commands::set_session_speed_limit,
            commands::add_tracker,
            commands::remove_tracker,
            commands::set_download_paused,
            commands::resolve_threat_decision,
            commands::emergency_abort_and_purge,
            commands::run_file_in_sandbox,
            commands::release_verified_files,
            commands::export_report,
            commands::create_torrent,
        ])
        .build(tauri::generate_context!())
        .expect("error while building SaveTorrent Tauri application");

    // Standalone lifecycle invariant: no background daemon persists after closing SaveTorrent.
    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            let pipeline = state.pipeline.clone();
            tauri::async_runtime::block_on(async move {
                pipeline.shutdown_all_runtimes().await;
            });
            state.pipeline.purge_all_quarantines();
        }
    });
}
