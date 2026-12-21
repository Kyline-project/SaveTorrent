use crate::analyzer::yara::YaraEngine;
use crate::config::ConfigStore;
use crate::models::{
    AppSettings, CreateTorrentRequest, CreateTorrentResultInfo, DownloadSessionSnapshot,
    EnvDiagnosticsReport, MonitorLogLevel, MonitorSnapshot, MultiSessionSnapshot, PipelineStage,
    PrecheckReport, ReleaseResult, ReportExportFormat, SandboxReport, ThreatDecisionAction,
};
use crate::monitor::MonitorLogBus;
use crate::os_adapter::probe_environment;
use crate::quarantine::default_quarantine_backend;
use crate::report::export::render_report;
use crate::report::release_verified_session;
use crate::sandbox::default_sandbox_backend;
use crate::torrent::{TorrentPipelineManager, create_torrent_file};
use parking_lot::RwLock;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};

pub const SNAPSHOT_EVENT: &str = "pipeline://snapshot";
pub const SESSIONS_EVENT: &str = "pipeline://sessions";
pub const MONITOR_LOG_EVENT: &str = "monitor://log";
pub const MONITOR_SANDBOX_EVENT: &str = "monitor://sandbox";

pub struct AppState {
    pub config_store: ConfigStore,
    pub settings: Arc<RwLock<AppSettings>>,
    pub monitor: Arc<MonitorLogBus>,
    pub pipeline: Arc<TorrentPipelineManager>,
    pub pending_launch_inputs: RwLock<Vec<String>>,
}

impl AppState {
    pub fn new() -> Self {
        let config_store = ConfigStore::new(ConfigStore::default_config_path());
        let initial_settings = config_store
            .load_or_default()
            .unwrap_or_else(|_| ConfigStore::default_settings());
        let quarantine = default_quarantine_backend();
        let sandbox = default_sandbox_backend();
        let monitor = Arc::new(MonitorLogBus::new());
        monitor.log(
            PipelineStage::System,
            "init",
            MonitorLogLevel::Ok,
            None,
            None,
            format!(
                "SaveTorrent запущен в автономном режиме (без фонового демона). Карантин: {}",
                initial_settings.quarantine_dir.display()
            ),
        );
        let pipeline = Arc::new(TorrentPipelineManager::new(
            quarantine,
            sandbox,
            monitor.clone(),
        ));

        // Capture .torrent file paths or magnet:? URIs passed via OS launcher / file association
        let launch_inputs: Vec<String> = std::env::args()
            .skip(1)
            .map(|a| a.trim().to_string())
            .filter(|a| {
                a.starts_with("magnet:?")
                    || a.to_ascii_lowercase().ends_with(".torrent")
            })
            .collect();

        if !launch_inputs.is_empty() {
            monitor.log(
                PipelineStage::Stage0,
                "cli",
                MonitorLogLevel::Info,
                None,
                None,
                format!(
                    "Получены аргументы запуска ОС ({}): переданы на Этап 0 (Pre-check)",
                    launch_inputs.len()
                ),
            );
        }

        Self {
            config_store,
            settings: Arc::new(RwLock::new(initial_settings)),
            monitor,
            pipeline,
            pending_launch_inputs: RwLock::new(launch_inputs),
        }
    }

    pub fn attach_monitor_emitter(&self, app: AppHandle) {
        let app_log = app.clone();
        let app_sbx = app;
        self.monitor.set_listeners(
            move |entry| {
                let _ = app_log.emit(MONITOR_LOG_EVENT, &entry);
            },
            move |sbx| {
                let _ = app_sbx.emit(MONITOR_SANDBOX_EVENT, &sbx);
            },
        );
    }

    pub fn emit_all(&self, app: &AppHandle, changed_snap: Option<&DownloadSessionSnapshot>) {
        if let Some(snap) = changed_snap {
            let _ = app.emit(SNAPSHOT_EVENT, snap);
        } else if let Some(snap) = self.pipeline.snapshot() {
            let _ = app.emit(SNAPSHOT_EVENT, &snap);
        }
        let settings = self.settings.read().clone();
        let multi = self.pipeline.multi_snapshot(&settings);
        let _ = app.emit(SESSIONS_EVENT, &multi);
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
pub fn get_monitor_snapshot(state: State<'_, AppState>) -> Result<MonitorSnapshot, String> {
    Ok(state.monitor.snapshot())
}

#[tauri::command]
pub fn clear_monitor_logs(state: State<'_, AppState>) -> Result<MonitorSnapshot, String> {
    Ok(state.monitor.clear_logs())
}

#[tauri::command]
pub async fn run_local_file_in_sandbox(
    path: String,
    state: State<'_, AppState>,
) -> Result<SandboxReport, String> {
    let settings = state.settings.read().clone();
    state
        .pipeline
        .run_local_file_in_sandbox(&PathBuf::from(path), &settings)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub fn take_pending_launch_inputs(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let mut guard = state.pending_launch_inputs.write();
    Ok(std::mem::take(&mut *guard))
}

#[tauri::command]
pub async fn get_env_diagnostics(state: State<'_, AppState>) -> Result<EnvDiagnosticsReport, String> {
    let settings = state.settings.read().clone();
    let rep = tokio::task::spawn_blocking(move || probe_environment(&settings))
        .await
        .map_err(err_str)?;
    let ready = rep.items.iter().filter(|i| i.available).count();
    state.monitor.log(
        PipelineStage::System,
        "diagnostics",
        if rep.all_critical_ready {
            MonitorLogLevel::Ok
        } else {
            MonitorLogLevel::Warn
        },
        None,
        None,
        format!(
            "Диагностика среды ({}/{}): доступно инструментов {ready}/{}",
            rep.os_name,
            rep.arch,
            rep.items.len()
        ),
    );
    Ok(rep)
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    Ok(state.settings.read().clone())
}

#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    new_settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<AppSettings, String> {
    if !new_settings.custom_yara_rules.trim().is_empty() {
        YaraEngine::new(&new_settings.custom_yara_rules).map_err(err_str)?;
    }
    let saved = state.config_store.save(&new_settings).map_err(err_str)?;
    *state.settings.write() = saved.clone();
    state.pipeline.apply_speed_limits(&saved).await;
    state.monitor.log(
        PipelineStage::System,
        "settings",
        MonitorLogLevel::Info,
        None,
        None,
        format!(
            "Настройки обновлены (DHT={}, LSD={}, лимит={} КБ/с, таймаут bwrap={}с)",
            saved.enable_dht, saved.enable_lsd, saved.download_limit_kbps, saved.sandbox_timeout_secs
        ),
    );
    state.emit_all(&app, None);
    Ok(saved)
}

#[tauri::command]
pub async fn toggle_alt_speed(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppSettings, String> {
    let updated = {
        let mut s = state.settings.read().clone();
        s.alt_speed_enabled = !s.alt_speed_enabled;
        let saved = state.config_store.save(&s).map_err(err_str)?;
        *state.settings.write() = saved.clone();
        saved
    };
    state.pipeline.apply_speed_limits(&updated).await;
    state.monitor.log(
        PipelineStage::System,
        "ratelimit",
        MonitorLogLevel::Info,
        None,
        None,
        if updated.alt_speed_enabled {
            format!(
                "Включён альтернативный лимит скорости: {} КБ/с",
                updated.alt_download_limit_kbps
            )
        } else {
            format!(
                "Выключен альтернативный лимит (обычный: {} КБ/с)",
                updated.download_limit_kbps
            )
        },
    );
    state.emit_all(&app, None);
    Ok(updated)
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
    category: Option<String>,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    let emitter_app = app.clone();
    let pipeline_arc = state.pipeline.clone();
    let settings_arc = state.settings.clone();
    let snap = state
        .pipeline
        .start_quarantine_download(
            &precheck_token,
            selected_file_ids,
            category,
            settings,
            move |updated| {
                let _ = emitter_app.emit(SNAPSHOT_EVENT, &updated);
                let current_settings = settings_arc.read().clone();
                let multi = pipeline_arc.multi_snapshot(&current_settings);
                let _ = emitter_app.emit(SESSIONS_EVENT, &multi);
            },
        )
        .await
        .map_err(err_str)?;
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub fn get_session_snapshot(
    state: State<'_, AppState>,
) -> Result<Option<DownloadSessionSnapshot>, String> {
    Ok(state.pipeline.snapshot())
}

#[tauri::command]
pub fn list_sessions(state: State<'_, AppState>) -> Result<MultiSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    Ok(state.pipeline.multi_snapshot(&settings))
}

#[tauri::command]
pub fn select_session(
    app: AppHandle,
    session_id: String,
    state: State<'_, AppState>,
) -> Result<MultiSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    let multi = state
        .pipeline
        .select_session(&session_id, &settings)
        .map_err(err_str)?;
    state.emit_all(&app, None);
    Ok(multi)
}

#[tauri::command]
pub async fn remove_session(
    app: AppHandle,
    session_id: String,
    purge_quarantine: bool,
    state: State<'_, AppState>,
) -> Result<MultiSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    let multi = state
        .pipeline
        .remove_session(&session_id, purge_quarantine, &settings)
        .await
        .map_err(err_str)?;
    state.monitor.log(
        PipelineStage::Stage3,
        "session:remove",
        MonitorLogLevel::Info,
        Some(&session_id),
        None,
        format!("Раздача удалена из списка (очистка карантина={purge_quarantine})"),
    );
    state.emit_all(&app, None);
    Ok(multi)
}

#[tauri::command]
pub fn add_category(
    app: AppHandle,
    category: String,
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let cats = state.pipeline.add_category(category).map_err(err_str)?;
    state.emit_all(&app, None);
    Ok(cats)
}

#[tauri::command]
pub fn set_session_category(
    app: AppHandle,
    session_id: String,
    category: String,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let snap = state
        .pipeline
        .set_session_category(&session_id, category)
        .map_err(err_str)?;
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub fn set_session_tags(
    app: AppHandle,
    session_id: String,
    tags: Vec<String>,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let snap = state
        .pipeline
        .set_session_tags(&session_id, tags)
        .map_err(err_str)?;
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub fn move_queue_position(
    app: AppHandle,
    session_id: String,
    direction: String,
    state: State<'_, AppState>,
) -> Result<MultiSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    let multi = state
        .pipeline
        .move_queue_position(&session_id, &direction, &settings)
        .map_err(err_str)?;
    state.emit_all(&app, None);
    Ok(multi)
}

#[tauri::command]
pub async fn set_session_speed_limit(
    app: AppHandle,
    session_id: String,
    limit_kbps: u64,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    let snap = state
        .pipeline
        .set_session_speed_limit(&session_id, limit_kbps, &settings)
        .await
        .map_err(err_str)?;
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub fn add_tracker(
    app: AppHandle,
    session_id: String,
    tracker_url: String,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let snap = state
        .pipeline
        .add_tracker(&session_id, tracker_url.clone())
        .map_err(err_str)?;
    state.monitor.log(
        PipelineStage::System,
        "tracker",
        MonitorLogLevel::Info,
        Some(&session_id),
        Some(&snap.torrent_name),
        format!("Добавлен трекер: {tracker_url}"),
    );
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub fn remove_tracker(
    app: AppHandle,
    session_id: String,
    tracker_url: String,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let snap = state
        .pipeline
        .remove_tracker(&session_id, &tracker_url)
        .map_err(err_str)?;
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub async fn set_download_paused(
    app: AppHandle,
    paused: bool,
    session_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let snap = state
        .pipeline
        .set_user_paused_for(session_id.as_deref(), paused)
        .await
        .map_err(err_str)?;
    state.monitor.log(
        PipelineStage::Stage1,
        "queue",
        MonitorLogLevel::Info,
        Some(&snap.session_id),
        Some(&snap.torrent_name),
        if paused {
            "Загрузка поставлена на паузу пользователем"
        } else {
            "Загрузка возобновлена пользователем"
        },
    );
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub async fn resolve_threat_decision(
    app: AppHandle,
    action: ThreatDecisionAction,
    session_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let settings = state.settings.read().clone();
    let snap = state
        .pipeline
        .resolve_threat_decision_for(session_id.as_deref(), action, &settings)
        .await
        .map_err(err_str)?;
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub async fn emergency_abort_and_purge(
    app: AppHandle,
    session_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<DownloadSessionSnapshot, String> {
    let snap = state
        .pipeline
        .emergency_abort_and_purge_for(session_id.as_deref())
        .await
        .map_err(err_str)?;
    state.emit_all(&app, Some(&snap));
    Ok(snap)
}

#[tauri::command]
pub async fn run_file_in_sandbox(
    app: AppHandle,
    file_id: usize,
    session_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<SandboxReport, String> {
    let settings = state.settings.read().clone();
    let report = state
        .pipeline
        .run_sandbox_for_file_in(session_id.as_deref(), file_id, &settings)
        .await
        .map_err(err_str)?;
    state.emit_all(&app, None);
    Ok(report)
}

#[tauri::command]
pub async fn release_verified_files(
    app: AppHandle,
    approved_yellow_file_ids: Vec<usize>,
    session_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<ReleaseResult, String> {
    let target_arc = state
        .pipeline
        .get_session_arc(session_id.as_deref())
        .ok_or_else(|| "Нет активной сессии для выпуска файлов".to_string())?;
    let sid = target_arc.read().snapshot.session_id.clone();

    state.pipeline.shutdown_runtime_for(&sid).await;
    let settings = state.settings.read().clone();
    let q_backend = state.pipeline.quarantine_backend().clone();

    let (result, updated_snap) = {
        let mut sm = target_arc.write();
        let res = release_verified_session(
            &mut sm,
            q_backend.as_ref(),
            &settings,
            &approved_yellow_file_ids,
        )
        .map_err(err_str)?;
        (res, sm.snapshot.clone())
    };
    state.monitor.log(
        PipelineStage::Stage3,
        "release",
        MonitorLogLevel::Ok,
        Some(&sid),
        Some(&updated_snap.torrent_name),
        format!(
            "Выдача в «Загрузки» завершена: перенесено {}, пропущено {}, карантин очищен={} -> {}",
            result.released_files.len(),
            result.skipped_files.len(),
            result.quarantine_purged,
            result.target_directory
        ),
    );
    state.pipeline.persist();
    state.emit_all(&app, Some(&updated_snap));
    Ok(result)
}

#[tauri::command]
pub fn export_report(
    format: ReportExportFormat,
    destination_path: Option<String>,
    session_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let target_arc = state
        .pipeline
        .get_session_arc(session_id.as_deref())
        .ok_or_else(|| "Отчёт ещё не сформирован — нет активной раздачи".to_string())?;
    let snap = target_arc.read().snapshot.clone();
    let rendered = render_report(&snap, format).map_err(err_str)?;
    if let Some(ref dest) = destination_path
        && !dest.trim().is_empty()
    {
        fs::write(dest, rendered.as_bytes()).map_err(err_str)?;
        state.monitor.log(
            PipelineStage::Stage3,
            "export",
            MonitorLogLevel::Info,
            Some(&snap.session_id),
            Some(&snap.torrent_name),
            format!("Отчёт ({format:?}) сохранён: {dest}"),
        );
    }
    Ok(rendered)
}

#[tauri::command]
pub async fn create_torrent(
    request: CreateTorrentRequest,
    state: State<'_, AppState>,
) -> Result<CreateTorrentResultInfo, String> {
    let res = create_torrent_file(request).await.map_err(err_str)?;
    state.monitor.log(
        PipelineStage::System,
        "creator",
        MonitorLogLevel::Ok,
        None,
        Some(&res.output_path),
        format!(
            "Создан .torrent-файл (файлов: {}, infoHash: {})",
            res.files_count, res.info_hash
        ),
    );
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::torrent::SessionStore;
    use tempfile::tempdir;

    #[test]
    fn shared_settings_arc_updates_multi_snapshot_limits_immediately() {
        let tmp = tempdir().unwrap();
        let initial = ConfigStore::default_settings();
        let settings_arc = Arc::new(RwLock::new(initial));
        let pipeline = TorrentPipelineManager::with_store(
            default_quarantine_backend(),
            default_sandbox_backend(),
            Arc::new(MonitorLogBus::new()),
            SessionStore::new(tmp.path().join("sessions.json")),
        );

        let before = pipeline.multi_snapshot(&settings_arc.read());
        assert!(!before.alt_speed_enabled);
        assert_eq!(before.effective_limit_kbps, 0);

        {
            let mut s = settings_arc.write();
            s.alt_speed_enabled = true;
            s.alt_download_limit_kbps = 256;
        }

        let after = pipeline.multi_snapshot(&settings_arc.read());
        assert!(after.alt_speed_enabled);
        assert_eq!(after.effective_limit_kbps, 256);
    }
}
