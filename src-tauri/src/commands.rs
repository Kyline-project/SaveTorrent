use crate::analyzer::yara::YaraEngine;
use crate::config::ConfigStore;
use crate::models::{
    AppSettings, DownloadSessionSnapshot, EnvDiagnosticsReport, PrecheckReport, ReleaseResult,
    ReportExportFormat, SandboxReport, ThreatDecisionAction,
};
use crate::os_adapter::probe_environment;
use crate::quarantine::LinuxQuarantineBackend;
use crate::report::export::render_report;
use crate::report::release_verified_session;
use crate::sandbox::default_sandbox_backend;
use crate::torrent::TorrentPipelineManager;
use parking_lot::RwLock;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};

pub const SNAPSHOT_EVENT: &str = "pipeline://snapshot";

pub struct AppState {
    pub config_store: ConfigStore,
    pub settings: RwLock<AppSettings>,
    pub pipeline: Arc<TorrentPipelineManager>,
}

impl AppState {
    pub fn new() -> Self {
        let config_store = ConfigStore::new(ConfigStore::default_config_path());
        let initial_settings = config_store
            .load_or_default()
            .unwrap_or_else(|_| ConfigStore::default_settings());
        let quarantine = Arc::new(LinuxQuarantineBackend::new());
        let sandbox = default_sandbox_backend();
        let pipeline = Arc::new(TorrentPipelineManager::new(quarantine, sandbox));

        Self {
            config_store,
            settings: RwLock::new(initial_settings),
            pipeline,
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

fn err_str(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[tauri::command]
pub async fn get_env_diagnostics(state: State<'_, AppState>) -> Result<EnvDiagnosticsReport, String> {
    let settings = state.settings.read().clone();
    tokio::task::spawn_blocking(move || probe_environment(&settings))
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    Ok(state.settings.read().clone())
}

#[tauri::command]
pub fn update_settings(
    new_settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<AppSettings, String> {
    if !new_settings.custom_yara_rules.trim().is_empty() {
        YaraEngine::new(&new_settings.custom_yara_rules).map_err(err_str)?;
    }
    let saved = state.config_store.save(&new_settings).map_err(err_str)?;
    *state.settings.write() = saved.clone();
    Ok(saved)
}

#[tauri::command]
pub fn precheck_torrent_file(
    path: String,
    state: State<'_, AppState>,
) -> Result<PrecheckReport, String> {
    state
        .pipeline
        .precheck_torrent_file(&PathBuf::from(path))
        .map_err(err_str)
}

#[tauri::command]
pub fn precheck_torrent_bytes(
    bytes: Vec<u8>,
    state: State<'_, AppState>,
) -> Result<PrecheckReport, String> {
    state
        .pipeline
        .precheck_torrent_bytes(bytes)
        .map_err(err_str)
}

#[tauri::command]
pub async fn precheck_magnet(
    magnet: String,
    state: State<'_, AppState>,
) -> Result<PrecheckReport, String> {
    let settings = state.settings.read().clone();
    state
        .pipeline
        .precheck_magnet(&magnet, &settings)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn start_quarantine_download(
    app: AppHandle,
    precheck_token: String,
    selected_file_ids: Vec<usize>,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    let emitter_app = app.clone();
    let snap = state
        .pipeline
        .start_quarantine_download(&precheck_token, selected_file_ids, settings, move |updated| {
            let _ = emitter_app.emit(SNAPSHOT_EVENT, &updated);
        })
        .await
        .map_err(err_str)?;
    let _ = app.emit(SNAPSHOT_EVENT, &snap);
    Ok(snap)
}

#[tauri::command]
pub fn get_session_snapshot(
    state: State<'_, AppState>,
) -> Result<Option<DownloadSessionSnapshot>, String> {
    Ok(state.pipeline.snapshot())
}

#[tauri::command]
pub async fn set_download_paused(
    app: AppHandle,
    paused: bool,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let snap = state
        .pipeline
        .set_user_paused(paused)
        .await
        .map_err(err_str)?;
    let _ = app.emit(SNAPSHOT_EVENT, &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn resolve_threat_decision(
    app: AppHandle,
    action: ThreatDecisionAction,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    let snap = state
        .pipeline
        .resolve_threat_decision(action, &settings)
        .await
        .map_err(err_str)?;
    let _ = app.emit(SNAPSHOT_EVENT, &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn emergency_abort_and_purge(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let snap = state
        .pipeline
        .emergency_abort_and_purge()
        .await
        .map_err(err_str)?;
    let _ = app.emit(SNAPSHOT_EVENT, &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn run_file_in_sandbox(
    app: AppHandle,
    file_id: usize,
    state: State<'_, AppState>,
) -> Result<SandboxReport, String> {
    let settings = state.settings.read().clone();
    let report = state
        .pipeline
        .run_sandbox_for_file(file_id, &settings)
        .await
        .map_err(err_str)?;
    if let Some(snap) = state.pipeline.snapshot() {
        let _ = app.emit(SNAPSHOT_EVENT, &snap);
    }
    Ok(report)
}

#[tauri::command]
pub async fn release_verified_files(
    app: AppHandle,
    approved_yellow_file_ids: Vec<usize>,
    state: State<'_, AppState>,
) -> Result<ReleaseResult, String> {
    state.pipeline.shutdown_active_runtime().await;
    let settings = state.settings.read().clone();
    let q_backend = state.pipeline.quarantine_backend().clone();

    let (result, updated_snap) = {
        let mut guard = state.pipeline.state_machine().write();
        let sm = guard
            .as_mut()
            .ok_or_else(|| "Нет активной сессии для выпуска файлов".to_string())?;
        let res = release_verified_session(
            sm,
            q_backend.as_ref(),
            &settings,
            &approved_yellow_file_ids,
        )
        .map_err(err_str)?;
        (res, sm.snapshot.clone())
    };

    let _ = app.emit(SNAPSHOT_EVENT, &updated_snap);
    Ok(result)
}

#[tauri::command]
pub fn export_report(
    format: ReportExportFormat,
    destination_path: Option<String>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let snap = state
        .pipeline
        .snapshot()
        .ok_or_else(|| "Отчёт ещё не сформирован — нет активной раздачи".to_string())?;
    let rendered = render_report(&snap, format).map_err(err_str)?;
    if let Some(dest) = destination_path
        && !dest.trim().is_empty()
    {
        fs::write(&dest, rendered.as_bytes()).map_err(err_str)?;
    }
    Ok(rendered)
}
