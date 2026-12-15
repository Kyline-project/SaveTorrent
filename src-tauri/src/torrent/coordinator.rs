use crate::analyzer::precheck::{analyze_torrent_bytes, analyze_torrent_file, analyze_torrent_info};
use crate::analyzer::run_stage1_pipeline;
use crate::models::{
    AppSettings, DownloadSessionSnapshot, FileStageState, PipelineFileStatus, PrecheckReport,
    SandboxReport, SecurityStatus, SessionPhase, Stage1Report, ThreatDecisionAction, ThreatPrompt,
};
use crate::os_adapter::{QuarantineBackend, SandboxBackend};
use crate::quarantine::storage::QuarantineStorageFactory;
use anyhow::{Context, Result, bail};
use librqbit::storage::StorageFactoryExt;
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, DhtSessionConfig, ManagedTorrent, Session,
    SessionOptions,
};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Mutex as TokioMutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone)]
pub enum PrecheckPayload {
    TorrentBytes(Vec<u8>),
    MagnetUrl {
        magnet: String,
        torrent_bytes: Option<Vec<u8>>,
    },
}

pub struct QueueStateMachine {
    pub snapshot: DownloadSessionSnapshot,
    pub ordered_queue: Vec<usize>,
    pub raw_paths: HashMap<usize, String>,
    pub quarantine_session_dir: PathBuf,
}

impl QueueStateMachine {
    pub fn from_precheck(
        session_id: String,
        precheck: &PrecheckReport,
        selected_file_ids: &[usize],
        quarantine_session_dir: PathBuf,
    ) -> Result<Self> {
        let selected_set: HashSet<usize> = selected_file_ids.iter().copied().collect();
        let mut ordered_queue = Vec::new();
        let mut files = Vec::with_capacity(precheck.files.len());
        let mut raw_paths = HashMap::new();
        let mut total_selected_bytes = 0u64;

        for entry in &precheck.files {
            raw_paths.insert(entry.file_id, entry.raw_path.clone());
            let can_select =
                selected_set.contains(&entry.file_id) && entry.sanitized_relative_path.is_some();
            if can_select {
                ordered_queue.push(entry.file_id);
                total_selected_bytes = total_selected_bytes.saturating_add(entry.size_bytes);
            }
            files.push(PipelineFileStatus {
                file_id: entry.file_id,
                display_name: entry.display_name.clone(),
                sanitized_relative_path: entry.sanitized_relative_path.clone(),
                size_bytes: entry.size_bytes,
                downloaded_bytes: 0,
                selected: can_select,
                state: if can_select {
                    FileStageState::Queued
                } else {
                    FileStageState::Excluded
                },
                precheck_status: entry.precheck_status,
                precheck_alerts: entry.alerts.clone(),
                dependency_hint: entry.dependency_hint.clone(),
                stage1: None,
                sandbox: None,
                effective_status: entry.precheck_status,
            });
        }

        let active_file_id = ordered_queue.first().copied();
        if let Some(first_id) = active_file_id
            && let Some(f) = files.iter_mut().find(|f| f.file_id == first_id)
        {
            f.state = FileStageState::Downloading;
        }

        let phase = if active_file_id.is_some() {
            SessionPhase::Downloading
        } else {
            SessionPhase::AwaitingRelease
        };

        Ok(Self {
            snapshot: DownloadSessionSnapshot {
                session_id,
                torrent_name: precheck.torrent_name.clone(),
                info_hash: precheck.info_hash.clone(),
                phase,
                download_speed_bps: 0,
                downloaded_bytes: 0,
                total_selected_bytes,
                active_file_id,
                threat_prompt: None,
                files,
                released_to: None,
                error_message: None,
            },
            ordered_queue,
            raw_paths,
            quarantine_session_dir,
        })
    }

    pub fn next_file_to_enable(&self) -> Option<usize> {
        for &fid in &self.ordered_queue {
            if let Some(f) = self.snapshot.files.iter().find(|f| f.file_id == fid)
                && f.selected
                && f.state == FileStageState::Queued
            {
                return Some(fid);
            }
        }
        None
    }

    pub fn active_only_files_set(&self) -> Vec<usize> {
        let mut set = Vec::new();
        for &fid in &self.ordered_queue {
            if let Some(f) = self.snapshot.files.iter().find(|f| f.file_id == fid)
                && f.selected
                && matches!(
                    f.state,
                    FileStageState::Downloading
                        | FileStageState::Scanning
                        | FileStageState::Clean
                        | FileStageState::Suspicious
                        | FileStageState::Threat
                )
            {
                set.push(fid);
            }
        }
        set
    }

    pub fn mark_scanning(&mut self, file_id: usize) {
        if let Some(f) = self.snapshot.files.iter_mut().find(|f| f.file_id == file_id) {
            f.downloaded_bytes = f.size_bytes;
            f.state = FileStageState::Scanning;
        }
        self.recompute_totals();
    }

    pub fn update_progress(&mut self, per_file_bytes: &[u64], speed_bps: u64) {
        self.snapshot.download_speed_bps = speed_bps;
        for f in &mut self.snapshot.files {
            if f.selected
                && !matches!(f.state, FileStageState::DeletedInQuarantine | FileStageState::Excluded)
                && let Some(&have) = per_file_bytes.get(f.file_id)
            {
                f.downloaded_bytes = have.min(f.size_bytes);
            }
        }
        self.recompute_totals();
    }

    fn recompute_totals(&mut self) {
        self.snapshot.downloaded_bytes = self
            .snapshot
            .files
            .iter()
            .filter(|f| f.selected)
            .map(|f| f.downloaded_bytes)
            .sum();
    }

    pub fn apply_stage1_verdict(&mut self, file_id: usize, report: Stage1Report) {
        let status = report.overall_status;
        let reasons = if report.reasons.is_empty() {
            vec![report.magic.summary.clone()]
        } else {
            report.reasons.clone()
        };

        let mut prompt_to_set = None;

        if let Some(f) = self.snapshot.files.iter_mut().find(|f| f.file_id == file_id) {
            f.downloaded_bytes = f.size_bytes;
            f.effective_status = f.effective_status.max_severity(status);
            f.stage1 = Some(report);

            match status {
                SecurityStatus::Red => {
                    f.state = FileStageState::Threat;
                    prompt_to_set = Some(ThreatPrompt {
                        file_id,
                        file_name: f.display_name.clone(),
                        reasons,
                        dependency_warning: f.dependency_hint.clone(),
                    });
                }
                SecurityStatus::Yellow => {
                    f.state = FileStageState::Suspicious;
                }
                SecurityStatus::Green => {
                    if f.precheck_status == SecurityStatus::Yellow {
                        f.state = FileStageState::Suspicious;
                    } else {
                        f.state = FileStageState::Clean;
                    }
                }
            }
        }

        self.recompute_totals();

        if let Some(prompt) = prompt_to_set {
            self.snapshot.phase = SessionPhase::PausedOnThreat;
            self.snapshot.download_speed_bps = 0;
            self.snapshot.threat_prompt = Some(prompt);
            return;
        }

        self.advance_to_next_queued();
    }

    fn advance_to_next_queued(&mut self) {
        if let Some(next_id) = self.next_file_to_enable() {
            self.snapshot.active_file_id = Some(next_id);
            if let Some(nf) = self.snapshot.files.iter_mut().find(|f| f.file_id == next_id) {
                nf.state = FileStageState::Downloading;
            }
            self.snapshot.phase = SessionPhase::Downloading;
        } else {
            self.snapshot.active_file_id = None;
            self.snapshot.download_speed_bps = 0;
            self.snapshot.phase = SessionPhase::AwaitingRelease;
        }
    }

    pub fn apply_threat_decision(
        &mut self,
        action: ThreatDecisionAction,
        quarantine: &dyn QuarantineBackend,
    ) -> Result<Option<usize>> {
        let Some(prompt) = self.snapshot.threat_prompt.clone() else {
            bail!("Нет активного запроса реакции на угрозу");
        };

        match action {
            ThreatDecisionAction::AbortAndPurge => {
                quarantine.purge_session(&self.quarantine_session_dir)?;
                self.snapshot.threat_prompt = None;
                self.snapshot.active_file_id = None;
                self.snapshot.download_speed_bps = 0;
                self.snapshot.phase = SessionPhase::Aborted;
                for f in &mut self.snapshot.files {
                    if f.selected && f.state != FileStageState::Released {
                        f.state = FileStageState::DeletedInQuarantine;
                    }
                }
                Ok(None)
            }
            ThreatDecisionAction::ExcludeFileAndContinue => {
                quarantine.delete_blob(&self.quarantine_session_dir, prompt.file_id)?;
                if let Some(f) = self
                    .snapshot
                    .files
                    .iter_mut()
                    .find(|f| f.file_id == prompt.file_id)
                {
                    f.selected = false;
                    f.downloaded_bytes = 0;
                    f.state = FileStageState::DeletedInQuarantine;
                }
                self.snapshot.total_selected_bytes = self
                    .snapshot
                    .files
                    .iter()
                    .filter(|f| f.selected)
                    .map(|f| f.size_bytes)
                    .sum();
                self.recompute_totals();
                self.snapshot.threat_prompt = None;
                self.advance_to_next_queued();
                Ok(self.snapshot.active_file_id)
            }
            ThreatDecisionAction::SendToSandbox => {
                // Keep session paused while user inspects Stage 2 sandbox behavior
                Ok(None)
            }
        }
    }

    pub fn attach_sandbox_report(&mut self, file_id: usize, report: SandboxReport) {
        if let Some(f) = self.snapshot.files.iter_mut().find(|f| f.file_id == file_id) {
            f.effective_status = f.effective_status.max_severity(report.status);
            if report.status == SecurityStatus::Red
                && !matches!(
                    f.state,
                    FileStageState::Excluded
                        | FileStageState::DeletedInQuarantine
                        | FileStageState::Released
                )
            {
                f.state = FileStageState::Threat;
            } else if report.status == SecurityStatus::Yellow && f.state == FileStageState::Clean {
                f.state = FileStageState::Suspicious;
            }
            f.sandbox = Some(report);
        }
    }
}

struct LiveRuntime {
    session: Arc<Session>,
    handle: Arc<ManagedTorrent>,
    cancel: CancellationToken,
}

pub struct TorrentPipelineManager {
    quarantine: Arc<dyn QuarantineBackend>,
    sandbox: Arc<dyn SandboxBackend>,
    precheck_cache: RwLock<HashMap<String, (PrecheckReport, PrecheckPayload)>>,
    state_machine: Arc<RwLock<Option<QueueStateMachine>>>,
    live_runtime: Arc<TokioMutex<Option<LiveRuntime>>>,
}

impl TorrentPipelineManager {
    pub fn new(
        quarantine: Arc<dyn QuarantineBackend>,
        sandbox: Arc<dyn SandboxBackend>,
    ) -> Self {
        Self {
            quarantine,
            sandbox,
            precheck_cache: RwLock::new(HashMap::new()),
            state_machine: Arc::new(RwLock::new(None)),
            live_runtime: Arc::new(TokioMutex::new(None)),
        }
    }

    pub fn quarantine_backend(&self) -> &Arc<dyn QuarantineBackend> {
        &self.quarantine
    }

    pub fn state_machine(&self) -> &Arc<RwLock<Option<QueueStateMachine>>> {
        &self.state_machine
    }

    pub fn snapshot(&self) -> Option<DownloadSessionSnapshot> {
        self.state_machine.read().as_ref().map(|sm| sm.snapshot.clone())
    }

    pub fn precheck_torrent_file(&self, path: &Path) -> Result<PrecheckReport> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("Не удалось открыть .torrent-файл {}", path.display()))?;
        self.precheck_torrent_bytes(bytes)
    }

    pub fn precheck_torrent_bytes(&self, bytes: Vec<u8>) -> Result<PrecheckReport> {
        let token = Uuid::new_v4().to_string();
        let report = analyze_torrent_bytes(&bytes, token.clone())?;
        self.precheck_cache
            .write()
            .insert(token, (report.clone(), PrecheckPayload::TorrentBytes(bytes)));
        let _ = analyze_torrent_file;
        Ok(report)
    }

    pub async fn precheck_magnet(
        &self,
        magnet: &str,
        _settings: &AppSettings,
    ) -> Result<PrecheckReport> {
        let trimmed = magnet.trim();
        if !trimmed.starts_with("magnet:?") {
            bail!("Ожидалась magnet-ссылка формата magnet:?xt=urn:btih:...");
        }

        let meta_tmp = tempdir().context("failed to create isolated metadata temp dir")?;
        let sess = Session::new_with_opts(
            meta_tmp.path().to_path_buf(),
            SessionOptions {
                dht: Some(DhtSessionConfig {
                    persistence: None,
                    ..Default::default()
                }),
                fastresume: false,
                persistence: None,
                ..Default::default()
            },
        )
        .await
        .context("Не удалось инициализировать изолированную сессию метаданных BitTorrent")?;

        let add_res = tokio::time::timeout(
            Duration::from_secs(60),
            sess.add_torrent(
                AddTorrent::from_url(trimmed),
                Some(AddTorrentOptions {
                    list_only: true,
                    paused: true,
                    ..Default::default()
                }),
            ),
        )
        .await
        .context("Таймаут получения метаданных по magnet-ссылке (60 сек)")?
        .context("Ошибка получения метаданных по magnet-ссылке")?;

        sess.stop().await;

        let AddTorrentResponse::ListOnly(list_only) = add_res else {
            bail!("Неожиданный ответ движка при list_only-запросе метаданных");
        };

        let token = Uuid::new_v4().to_string();
        let info_hash = list_only.info_hash.as_string();
        let magnet_trackers_count = trimmed.matches("tr=").count();
        let report = analyze_torrent_info(
            list_only.info.info(),
            info_hash,
            token.clone(),
            magnet_trackers_count,
        );
        let torrent_bytes = Some(list_only.torrent_bytes.to_vec());

        self.precheck_cache.write().insert(
            token,
            (
                report.clone(),
                PrecheckPayload::MagnetUrl {
                    magnet: trimmed.to_string(),
                    torrent_bytes,
                },
            ),
        );

        Ok(report)
    }

    pub async fn start_quarantine_download<F>(
        &self,
        precheck_token: &str,
        selected_file_ids: Vec<usize>,
        settings: AppSettings,
        on_update: F,
    ) -> Result<DownloadSessionSnapshot>
    where
        F: Fn(DownloadSessionSnapshot) + Send + Sync + 'static,
    {
        self.shutdown_active_runtime().await;
        if let Some(prev_sm) = self.state_machine.write().take() {
            let _ = self
                .quarantine
                .purge_session(&prev_sm.quarantine_session_dir);
        }

        let (precheck, payload) = self
            .precheck_cache
            .read()
            .get(precheck_token)
            .cloned()
            .context("Сессия предварительной проверки (Pre-check) не найдена или устарела")?;

        let session_id = Uuid::new_v4().to_string();
        let session_dir = self
            .quarantine
            .create_session(&settings.quarantine_dir, &session_id)?;

        let sm = QueueStateMachine::from_precheck(
            session_id.clone(),
            &precheck,
            &selected_file_ids,
            session_dir.clone(),
        )?;
        let initial_only_files = sm.active_only_files_set();
        let initial_snapshot = sm.snapshot.clone();
        *self.state_machine.write() = Some(sm);

        if initial_only_files.is_empty() {
            on_update(initial_snapshot.clone());
            return Ok(initial_snapshot);
        }

        let storage_factory =
            QuarantineStorageFactory::new(self.quarantine.clone(), session_dir.clone()).boxed();

        let rqbit_session = Session::new_with_opts(
            session_dir.clone(),
            SessionOptions {
                dht: Some(DhtSessionConfig {
                    persistence: None,
                    ..Default::default()
                }),
                fastresume: false,
                persistence: None,
                default_storage_factory: Some(storage_factory),
                ..Default::default()
            },
        )
        .await
        .context("Не удалось создать карантинную сессию BitTorrent")?;

        let add_source = match payload {
            PrecheckPayload::TorrentBytes(bytes) => AddTorrent::from_bytes(bytes),
            PrecheckPayload::MagnetUrl {
                torrent_bytes: Some(bytes),
                ..
            } => AddTorrent::from_bytes(bytes),
            PrecheckPayload::MagnetUrl { magnet, .. } => AddTorrent::from_url(magnet),
        };

        let resp = rqbit_session
            .add_torrent(
                add_source,
                Some(AddTorrentOptions {
                    only_files: Some(initial_only_files),
                    overwrite: true,
                    ..Default::default()
                }),
            )
            .await
            .context("Не удалось запустить загрузку торрента в карантин")?;

        let handle = resp
            .into_handle()
            .context("Торрент-движок не вернул активный дескриптор загрузки")?;

        let cancel = CancellationToken::new();
        {
            let mut guard = self.live_runtime.lock().await;
            *guard = Some(LiveRuntime {
                session: rqbit_session.clone(),
                handle: handle.clone(),
                cancel: cancel.clone(),
            });
        }

        let sm_arc = self.state_machine.clone();
        let q_arc = self.quarantine.clone();
        let on_update = Arc::new(on_update);

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(350));
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let stats = handle.stats();
                        let speed_bps = stats
                            .live
                            .as_ref()
                            .map(|l| (l.download_speed.mbps * 1_000_000.0 / 8.0) as u64)
                            .unwrap_or(0);

                        let ready_to_scan = {
                            let mut guard = sm_arc.write();
                            let Some(sm) = guard.as_mut() else { break };
                            if matches!(
                                sm.snapshot.phase,
                                SessionPhase::Aborted | SessionPhase::Released | SessionPhase::Error
                            ) {
                                break;
                            }
                            sm.update_progress(&stats.file_progress, speed_bps);

                            let mut finished_file = None;
                            if sm.snapshot.phase == SessionPhase::Downloading
                                && !stats.file_progress.is_empty()
                                && let Some(active_id) = sm.snapshot.active_file_id
                                && let Some(f) = sm.snapshot.files.iter().find(|f| f.file_id == active_id)
                            {
                                let have = stats.file_progress.get(active_id).copied().unwrap_or(0);
                                if have >= f.size_bytes {
                                    let raw_name = sm
                                        .raw_paths
                                        .get(&active_id)
                                        .cloned()
                                        .unwrap_or_else(|| f.display_name.clone());
                                    let blob_path = q_arc.blob_path(&sm.quarantine_session_dir, active_id);
                                    if f.size_bytes == 0 && !blob_path.exists() {
                                        let _ = q_arc.allocate_file_blob(&sm.quarantine_session_dir, active_id, 0);
                                    }
                                    sm.mark_scanning(active_id);
                                    finished_file = Some((active_id, blob_path, raw_name));
                                }
                            }
                            on_update(sm.snapshot.clone());
                            finished_file
                        };

                        if let Some((fid, blob_path, raw_name)) = ready_to_scan {
                            match run_stage1_pipeline(&blob_path, &raw_name, &settings).await {
                                Ok(stage1_report) => {
                                    let verdict_outcome = {
                                        let mut guard = sm_arc.write();
                                        let Some(sm) = guard.as_mut() else { break };
                                        if matches!(
                                            sm.snapshot.phase,
                                            SessionPhase::Aborted
                                                | SessionPhase::Released
                                                | SessionPhase::Error
                                        ) {
                                            None
                                        } else {
                                            let was_user_paused =
                                                sm.snapshot.phase == SessionPhase::PausedByUser;
                                            sm.apply_stage1_verdict(fid, stage1_report);
                                            if was_user_paused
                                                && sm.snapshot.phase == SessionPhase::Downloading
                                            {
                                                sm.snapshot.phase = SessionPhase::PausedByUser;
                                                sm.snapshot.download_speed_bps = 0;
                                            }
                                            on_update(sm.snapshot.clone());
                                            Some((sm.snapshot.phase, sm.active_only_files_set()))
                                        }
                                    };

                                    let Some((phase, next_set)) = verdict_outcome else {
                                        break;
                                    };

                                    match phase {
                                        SessionPhase::PausedOnThreat
                                        | SessionPhase::AwaitingRelease
                                        | SessionPhase::PausedByUser => {
                                            let _ = rqbit_session.pause(&handle).await;
                                        }
                                        SessionPhase::Downloading => {
                                            let set: HashSet<usize> = next_set.into_iter().collect();
                                            let _ = rqbit_session.update_only_files(&handle, &set).await;
                                            if handle.is_paused() {
                                                let _ = rqbit_session.unpause(&handle).await;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                Err(err) => {
                                    {
                                        let mut guard = sm_arc.write();
                                        if let Some(sm) = guard.as_mut() {
                                            sm.snapshot.phase = SessionPhase::Error;
                                            sm.snapshot.error_message = Some(format!(
                                                "Ошибка конвейера проверки файла #{fid}: {err}"
                                            ));
                                            on_update(sm.snapshot.clone());
                                        }
                                    }
                                    let _ = rqbit_session.pause(&handle).await;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(initial_snapshot)
    }

    pub async fn resolve_threat_decision(
        &self,
        action: ThreatDecisionAction,
        settings: &AppSettings,
    ) -> Result<DownloadSessionSnapshot> {
        if action == ThreatDecisionAction::SendToSandbox {
            let target_id = self
                .state_machine
                .read()
                .as_ref()
                .and_then(|sm| sm.snapshot.threat_prompt.as_ref().map(|p| p.file_id))
                .context("Нет активного файла с угрозой для отправки в песочницу")?;
            let _ = self.run_sandbox_for_file(target_id, settings).await?;
            return self
                .snapshot()
                .context("Сессия отсутствует после запуска песочницы");
        }

        let (phase, only_set, snap) = {
            let mut guard = self.state_machine.write();
            let sm = guard.as_mut().context("Активная сессия отсутствует")?;
            let _ = sm.apply_threat_decision(action, self.quarantine.as_ref())?;
            (
                sm.snapshot.phase,
                sm.active_only_files_set(),
                sm.snapshot.clone(),
            )
        };

        match phase {
            SessionPhase::Aborted => {
                self.shutdown_active_runtime().await;
            }
            SessionPhase::Downloading => {
                if let Some(rt) = self.live_runtime.lock().await.as_ref() {
                    let set: HashSet<usize> = only_set.into_iter().collect();
                    let _ = rt.session.update_only_files(&rt.handle, &set).await;
                    if rt.handle.is_paused() {
                        let _ = rt.session.unpause(&rt.handle).await;
                    }
                }
            }
            SessionPhase::AwaitingRelease => {
                if let Some(rt) = self.live_runtime.lock().await.as_ref() {
                    let _ = rt.session.pause(&rt.handle).await;
                }
            }
            _ => {}
        }

        Ok(snap)
    }

    pub async fn set_user_paused(&self, paused: bool) -> Result<DownloadSessionSnapshot> {
        let (should_call_engine, snap) = {
            let mut guard = self.state_machine.write();
            let sm = guard.as_mut().context("Нет активной сессии")?;
            if paused && sm.snapshot.phase == SessionPhase::Downloading {
                sm.snapshot.phase = SessionPhase::PausedByUser;
                sm.snapshot.download_speed_bps = 0;
                (Some(true), sm.snapshot.clone())
            } else if !paused && sm.snapshot.phase == SessionPhase::PausedByUser {
                sm.snapshot.phase = SessionPhase::Downloading;
                (Some(false), sm.snapshot.clone())
            } else {
                (None, sm.snapshot.clone())
            }
        };

        if let Some(do_pause) = should_call_engine
            && let Some(rt) = self.live_runtime.lock().await.as_ref()
        {
            if do_pause {
                let _ = rt.session.pause(&rt.handle).await;
            } else {
                let _ = rt.session.unpause(&rt.handle).await;
            }
        }
        Ok(snap)
    }

    pub async fn emergency_abort_and_purge(&self) -> Result<DownloadSessionSnapshot> {
        self.shutdown_active_runtime().await;
        let mut guard = self.state_machine.write();
        let sm = guard.as_mut().context("Нет активной сессии для очистки")?;
        self.quarantine.purge_session(&sm.quarantine_session_dir)?;
        sm.snapshot.phase = SessionPhase::Aborted;
        sm.snapshot.threat_prompt = None;
        sm.snapshot.active_file_id = None;
        sm.snapshot.download_speed_bps = 0;
        for f in &mut sm.snapshot.files {
            if f.selected && f.state != FileStageState::Released {
                f.state = FileStageState::DeletedInQuarantine;
            }
        }
        Ok(sm.snapshot.clone())
    }

    pub async fn run_sandbox_for_file(
        &self,
        file_id: usize,
        settings: &AppSettings,
    ) -> Result<SandboxReport> {
        let (blob_path, raw_name) = {
            let guard = self.state_machine.read();
            let sm = guard.as_ref().context("Нет активной сессии карантина")?;
            let file = sm
                .snapshot
                .files
                .iter()
                .find(|f| f.file_id == file_id)
                .context("Файл не найден в текущей раздаче")?;
            if matches!(
                file.state,
                FileStageState::Excluded
                    | FileStageState::DeletedInQuarantine
                    | FileStageState::Queued
                    | FileStageState::Downloading
                    | FileStageState::Scanning
            ) {
                bail!("Файл ещё не прошёл первичное сканирование Этапа 1 или уже удалён");
            }
            let blob = self.quarantine.blob_path(&sm.quarantine_session_dir, file_id);
            let name = sm
                .raw_paths
                .get(&file_id)
                .cloned()
                .unwrap_or_else(|| file.display_name.clone());
            (blob, name)
        };

        let sb = self.sandbox.clone();
        let cfg = settings.clone();
        let report =
            tokio::task::spawn_blocking(move || sb.run_file(&blob_path, &raw_name, &cfg)).await??;

        {
            let mut guard = self.state_machine.write();
            if let Some(sm) = guard.as_mut() {
                sm.attach_sandbox_report(file_id, report.clone());
            }
        }
        Ok(report)
    }

    pub async fn shutdown_active_runtime(&self) {
        let prev = self.live_runtime.lock().await.take();
        if let Some(rt) = prev {
            rt.cancel.cancel();
            rt.session.stop().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::precheck::analyze_file_entry;
    use crate::models::{
        ArchiveUnpackResult, AvCheckResult, MagicCheckResult, ReputationCheckResult,
        StaticBinaryCheckResult, YaraCheckResult,
    };
    use crate::quarantine::LinuxQuarantineBackend;

    fn dummy_stage1(status: SecurityStatus, reason: &str) -> Stage1Report {
        Stage1Report {
            overall_status: status,
            reasons: if status == SecurityStatus::Green {
                vec![]
            } else {
                vec![reason.to_string()]
            },
            magic: MagicCheckResult {
                declared_extension: Some("dll".to_string()),
                detected_mime: None,
                detected_kind: "PE".to_string(),
                mismatch: false,
                status,
                summary: reason.to_string(),
            },
            static_analysis: StaticBinaryCheckResult {
                format: "PE".to_string(),
                max_section_entropy: None,
                high_entropy_packed: false,
                rwx_sections: vec![],
                suspicious_imports: vec![],
                suspicious_indicators: vec![],
                status: SecurityStatus::Green,
                summary: String::new(),
            },
            unpacker: ArchiveUnpackResult {
                is_archive_or_installer: false,
                archive_format: None,
                encrypted_or_unreadable: false,
                unpacked_files_count: 0,
                nested_findings: vec![],
                status: SecurityStatus::Green,
                summary: String::new(),
            },
            clamav: AvCheckResult {
                engine: "ClamAV".to_string(),
                scanned: true,
                infected: status == SecurityStatus::Red,
                signature: None,
                status,
                summary: reason.to_string(),
            },
            yara: YaraCheckResult {
                rules_evaluated: 6,
                matches: vec![],
                status: SecurityStatus::Green,
                summary: String::new(),
            },
            reputation: ReputationCheckResult {
                sha256: "00".repeat(32),
                online_lookup_performed: false,
                malware_bazaar_hit: None,
                virustotal_positives: None,
                virustotal_total: None,
                status: SecurityStatus::Green,
                summary: String::new(),
            },
            scanned_at: "2026-12-14T21:00:00Z".to_string(),
        }
    }

    #[test]
    fn sequential_queue_auto_pauses_on_red_threat_warns_on_dll_and_supports_exclude_or_purge() {
        let tmp = tempdir().unwrap();
        let q_backend = LinuxQuarantineBackend::new();
        let sess_dir = q_backend.create_session(tmp.path(), "s-seq").unwrap();
        q_backend.allocate_file_blob(&sess_dir, 0, 100).unwrap();
        q_backend.allocate_file_blob(&sess_dir, 1, 200).unwrap();
        q_backend.allocate_file_blob(&sess_dir, 2, 300).unwrap();

        let precheck = PrecheckReport {
            precheck_token: "t1".to_string(),
            torrent_name: "TestPack".to_string(),
            info_hash: "a".repeat(40),
            total_size_bytes: 600,
            piece_length: 16384,
            trackers_count: 1,
            is_private: false,
            tracker_warning: None,
            files: vec![
                analyze_file_entry(0, "cover.png", 100, false),
                analyze_file_entry(1, "helper.dll", 200, false),
                analyze_file_entry(2, "readme.txt", 300, false),
            ],
        };

        let mut sm = QueueStateMachine::from_precheck(
            "s-seq".to_string(),
            &precheck,
            &[0, 1, 2],
            sess_dir.clone(),
        )
        .unwrap();

        assert_eq!(sm.snapshot.active_file_id, Some(0));
        assert_eq!(sm.active_only_files_set(), vec![0]);

        sm.apply_stage1_verdict(0, dummy_stage1(SecurityStatus::Green, "Clean"));
        assert_eq!(sm.snapshot.files[0].state, FileStageState::Clean);
        assert_eq!(sm.snapshot.active_file_id, Some(1));
        assert_eq!(sm.active_only_files_set(), vec![0, 1]);

        sm.apply_stage1_verdict(1, dummy_stage1(SecurityStatus::Red, "Win.Trojan.FakeDll"));
        assert_eq!(sm.snapshot.phase, SessionPhase::PausedOnThreat);
        assert_eq!(sm.snapshot.files[1].state, FileStageState::Threat);
        let prompt = sm
            .snapshot
            .threat_prompt
            .as_ref()
            .expect("threat prompt present");
        assert_eq!(prompt.file_id, 1);
        assert!(
            prompt.dependency_warning.is_some(),
            "excluding a .dll must include dependency warning"
        );

        let next = sm
            .apply_threat_decision(ThreatDecisionAction::ExcludeFileAndContinue, &q_backend)
            .unwrap();
        assert_eq!(next, Some(2));
        assert!(
            !q_backend.blob_path(&sess_dir, 1).exists(),
            "infected blob 1 must be deleted"
        );
        assert_eq!(sm.snapshot.files[1].state, FileStageState::DeletedInQuarantine);
        assert_eq!(sm.snapshot.phase, SessionPhase::Downloading);
        assert_eq!(sm.snapshot.active_file_id, Some(2));

        sm.apply_stage1_verdict(2, dummy_stage1(SecurityStatus::Yellow, "Heuristic warning"));
        assert_eq!(sm.snapshot.files[2].state, FileStageState::Suspicious);
        assert_eq!(sm.snapshot.phase, SessionPhase::AwaitingRelease);
    }

    #[test]
    fn sandbox_red_upgrades_suspicious_file_to_threat_state() {
        let tmp = tempdir().unwrap();
        let q_backend = LinuxQuarantineBackend::new();
        let sess_dir = q_backend.create_session(tmp.path(), "s-sbx").unwrap();
        q_backend.allocate_file_blob(&sess_dir, 0, 200).unwrap();

        let precheck = PrecheckReport {
            precheck_token: "t-sbx".to_string(),
            torrent_name: "SandboxUpgrade".to_string(),
            info_hash: "d".repeat(40),
            total_size_bytes: 200,
            piece_length: 16384,
            trackers_count: 1,
            is_private: false,
            tracker_warning: None,
            files: vec![analyze_file_entry(0, "setup.exe", 200, false)],
        };

        let mut sm =
            QueueStateMachine::from_precheck("s-sbx".to_string(), &precheck, &[0], sess_dir)
                .unwrap();
        sm.apply_stage1_verdict(0, dummy_stage1(SecurityStatus::Yellow, "Unknown PE"));
        assert_eq!(sm.snapshot.files[0].state, FileStageState::Suspicious);

        let red_sbx = SandboxReport {
            backend: "Linux bubblewrap (bwrap)".to_string(),
            executed_command: "wine setup.exe".to_string(),
            timed_out: false,
            exit_code: Some(0),
            duration_ms: 120,
            spawned_processes: vec![],
            file_changes: vec![],
            network_attempts: vec![],
            stdout_preview: String::new(),
            stderr_preview: String::new(),
            risk_flags: vec!["Persistence attempt".to_string()],
            status: SecurityStatus::Red,
            executed_at: "2026-12-15T00:00:00Z".to_string(),
        };
        sm.attach_sandbox_report(0, red_sbx);
        assert_eq!(sm.snapshot.files[0].effective_status, SecurityStatus::Red);
        assert_eq!(
            sm.snapshot.files[0].state,
            FileStageState::Threat,
            "Red sandbox report on a Yellow file must transition state from Suspicious to Threat"
        );
    }
}
