use crate::analyzer::precheck::{analyze_torrent_bytes, analyze_torrent_file, analyze_torrent_info};
use crate::analyzer::run_stage1_pipeline_with_monitor;
use crate::models::{
    AppSettings, DownloadSessionSnapshot, FileStageState, MonitorLogLevel, MultiSessionSnapshot,
    PeerEntry, PipelineFileStatus, PipelineStage, PrecheckReport, SandboxReport, SecurityStatus,
    SessionPhase, SpeedSample, Stage1Report, ThreatDecisionAction, ThreatPrompt, TrackerEntry,
};
use crate::monitor::MonitorLogBus;
use crate::os_adapter::{QuarantineBackend, SandboxBackend};
use crate::quarantine::storage::QuarantineStorageFactory;
use crate::torrent::persistence::{PersistedState, SessionStore, default_categories};
use anyhow::{Context, Result, bail};
use librqbit::dht::DhtPersistenceConfig;
use librqbit::limits::LimitsConfig;
use librqbit::storage::StorageFactoryExt;
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, ConnectionOptions, DhtSessionConfig,
    ListenerMode, ListenerOptions, ManagedTorrent, Session, SessionOptions, TorrentStatsState,
};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Mutex as TokioMutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const DHT_BOOTSTRAP_NODES: &[&str] = &[
    "dht.transmissionbt.com:6881",
    "dht.libtorrent.org:25401",
    "router.bittorrent.com:6881",
    "router.utorrent.com:6881",
];

const PUBLIC_FALLBACK_TRACKERS: &[&str] = &[
    "udp://tracker.opentrackr.org:1337/announce",
    "udp://open.stealth.si:80/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://exodus.desync.com:6969/announce",
];

fn extra_public_trackers_for(
    is_private: bool,
    existing_trackers: &[String],
    settings: &AppSettings,
) -> Vec<String> {
    if is_private || !settings.enable_dht {
        return Vec::new();
    }
    PUBLIC_FALLBACK_TRACKERS
        .iter()
        .filter(|cand| {
            !existing_trackers
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(cand))
        })
        .map(|s| (*s).to_string())
        .collect()
}

#[derive(Clone)]
pub enum PrecheckPayload {
    TorrentBytes(Vec<u8>),
    MagnetUrl {
        magnet: String,
        torrent_bytes: Option<Vec<u8>>,
        seen_peers: Vec<SocketAddr>,
    },
}

pub fn effective_global_limit_kbps(settings: &AppSettings) -> u64 {
    if settings.alt_speed_enabled {
        settings.alt_download_limit_kbps
    } else {
        settings.download_limit_kbps
    }
}

pub fn effective_download_limit_bps(
    settings: &AppSettings,
    per_torrent_limit_kbps: u64,
) -> Option<NonZeroU32> {
    let global = effective_global_limit_kbps(settings);
    let chosen_kbps = match (global, per_torrent_limit_kbps) {
        (0, 0) => 0,
        (0, p) => p,
        (g, 0) => g,
        (g, p) => g.min(p),
    };
    if chosen_kbps == 0 {
        return None;
    }
    let bps = chosen_kbps.saturating_mul(1024).min(u32::MAX as u64) as u32;
    NonZeroU32::new(bps.max(1024))
}

fn parse_magnet_trackers(magnet: &str) -> Vec<String> {
    let mut trackers = Vec::new();
    let Some((_, query)) = magnet.split_once('?') else {
        return trackers;
    };
    for pair in query.split('&') {
        if let Some(raw_val) = pair.strip_prefix("tr=") {
            let decoded = percent_decode_simple(raw_val);
            if !decoded.is_empty() && !trackers.contains(&decoded) {
                trackers.push(decoded);
            }
        }
    }
    trackers
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_session_options(
    settings: &AppSettings,
    storage_factory: Option<librqbit::storage::BoxStorageFactory>,
    per_torrent_limit_kbps: u64,
) -> SessionOptions {
    let dht = if settings.enable_dht {
        let dht_cache_path = settings
            .quarantine_dir
            .parent()
            .unwrap_or(&settings.quarantine_dir)
            .join("dht.json");
        Some(DhtSessionConfig {
            bootstrap_addrs: Some(
                DHT_BOOTSTRAP_NODES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            ),
            persistence: Some(DhtPersistenceConfig {
                dump_interval: Some(Duration::from_secs(30)),
                config_filename: Some(dht_cache_path),
            }),
            ..Default::default()
        })
    } else {
        None
    };

    let listen = if settings.proxy_url.is_none() {
        Some(ListenerOptions {
            mode: ListenerMode::TcpAndUtp,
            listen_addr: (Ipv4Addr::UNSPECIFIED, settings.listen_port).into(),
            enable_upnp_port_forwarding: settings.enable_upnp,
            ipv4_only: true,
            ..Default::default()
        })
    } else {
        None
    };

    let connect = settings.proxy_url.as_ref().map(|url| ConnectionOptions {
        proxy_url: Some(url.clone()),
        enable_tcp: true,
        peer_opts: None,
    });

    SessionOptions {
        dht,
        fastresume: false,
        persistence: None,
        listen,
        connect,
        default_storage_factory: storage_factory,
        ratelimits: LimitsConfig {
            download_bps: effective_download_limit_bps(settings, per_torrent_limit_kbps),
            upload_bps: None,
        },
        peer_limit: Some(settings.max_peers_per_torrent),
        disable_upload: true,
        disable_local_service_discovery: !settings.enable_lsd,
        ..Default::default()
    }
}

pub struct QueueStateMachine {
    pub snapshot: DownloadSessionSnapshot,
    pub ordered_queue: Vec<usize>,
    pub raw_paths: HashMap<usize, String>,
    pub quarantine_session_dir: PathBuf,
    last_speed_sample_ms: i64,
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

        let trackers = precheck
            .trackers
            .iter()
            .enumerate()
            .map(|(idx, url)| TrackerEntry {
                url: url.clone(),
                tier: idx,
                status: "Активен".to_string(),
                message: "Из метаданных раздачи".to_string(),
            })
            .collect();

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
                category: String::new(),
                tags: Vec::new(),
                added_at: chrono::Utc::now().to_rfc3339(),
                eta_seconds: None,
                queue_position: 0,
                download_limit_kbps: 0,
                peers_connected: 0,
                peers_total: 0,
                trackers,
                peers: Vec::new(),
                speed_history: Vec::new(),
                piece_length: precheck.piece_length,
                is_private: precheck.is_private,
            },
            ordered_queue,
            raw_paths,
            quarantine_session_dir,
            last_speed_sample_ms: 0,
        })
    }

    pub fn from_persisted(
        snapshot: DownloadSessionSnapshot,
        quarantine_session_dir: PathBuf,
    ) -> Self {
        let ordered_queue: Vec<usize> = snapshot
            .files
            .iter()
            .filter(|f| f.selected)
            .map(|f| f.file_id)
            .collect();
        let raw_paths: HashMap<usize, String> = snapshot
            .files
            .iter()
            .map(|f| (f.file_id, f.display_name.clone()))
            .collect();
        Self {
            snapshot,
            ordered_queue,
            raw_paths,
            quarantine_session_dir,
            last_speed_sample_ms: 0,
        }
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
                && !matches!(
                    f.state,
                    FileStageState::DeletedInQuarantine | FileStageState::Excluded
                )
                && let Some(&have) = per_file_bytes.get(f.file_id)
            {
                f.downloaded_bytes = have.min(f.size_bytes);
            }
        }
        self.recompute_totals();
        let remaining = self
            .snapshot
            .total_selected_bytes
            .saturating_sub(self.snapshot.downloaded_bytes);
        self.snapshot.eta_seconds = if speed_bps > 0 && remaining > 0 {
            Some(remaining / speed_bps)
        } else {
            None
        };

        let now_ms = chrono::Utc::now().timestamp_millis();
        if now_ms - self.last_speed_sample_ms >= 900 {
            self.last_speed_sample_ms = now_ms;
            self.snapshot.speed_history.push(SpeedSample {
                timestamp_ms: now_ms,
                download_bps: speed_bps,
            });
            if self.snapshot.speed_history.len() > 60 {
                let overflow = self.snapshot.speed_history.len() - 60;
                self.snapshot.speed_history.drain(0..overflow);
            }
        }
    }

    pub fn update_peers(&mut self, peers: Vec<PeerEntry>, connected: usize, total: usize) {
        self.snapshot.peers = peers;
        self.snapshot.peers_connected = connected;
        self.snapshot.peers_total = total;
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
            self.snapshot.eta_seconds = None;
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
            self.snapshot.eta_seconds = None;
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
                self.snapshot.eta_seconds = None;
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
            ThreatDecisionAction::SendToSandbox => Ok(None),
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

fn persist_sessions_state(
    sessions: &Arc<RwLock<HashMap<String, Arc<RwLock<QueueStateMachine>>>>>,
    active_session_id: &Arc<RwLock<Option<String>>>,
    categories: &Arc<RwLock<Vec<String>>>,
    store: &SessionStore,
) {
    let mut snaps: Vec<DownloadSessionSnapshot> = sessions
        .read()
        .values()
        .map(|arc| arc.read().snapshot.clone())
        .collect();
    snaps.sort_by_key(|s| s.queue_position);
    let state = PersistedState {
        sessions: snaps,
        active_session_id: active_session_id.read().clone(),
        categories: categories.read().clone(),
    };
    let _ = store.save(&state);
}

#[allow(clippy::too_many_arguments)]
fn apply_verdict_and_notify<F>(
    sm_arc: &Arc<RwLock<QueueStateMachine>>,
    fid: usize,
    stage1_report: Stage1Report,
    sessions: &Arc<RwLock<HashMap<String, Arc<RwLock<QueueStateMachine>>>>>,
    active_session_id: &Arc<RwLock<Option<String>>>,
    categories: &Arc<RwLock<Vec<String>>>,
    store: &SessionStore,
    on_update: &F,
) -> Option<(SessionPhase, Vec<usize>)>
where
    F: Fn(DownloadSessionSnapshot),
{
    let outcome = {
        let mut sm = sm_arc.write();
        if matches!(
            sm.snapshot.phase,
            SessionPhase::Aborted | SessionPhase::Released | SessionPhase::Error
        ) {
            None
        } else {
            let was_user_paused = sm.snapshot.phase == SessionPhase::PausedByUser;
            sm.apply_stage1_verdict(fid, stage1_report);
            if was_user_paused && sm.snapshot.phase == SessionPhase::Downloading {
                sm.snapshot.phase = SessionPhase::PausedByUser;
                sm.snapshot.download_speed_bps = 0;
            }
            Some((
                sm.snapshot.phase,
                sm.active_only_files_set(),
                sm.snapshot.clone(),
            ))
        }
    };

    let (phase, next_set, snap) = outcome?;
    if matches!(
        phase,
        SessionPhase::AwaitingRelease | SessionPhase::PausedOnThreat | SessionPhase::Error
    ) {
        persist_sessions_state(sessions, active_session_id, categories, store);
    }
    on_update(snap);
    Some((phase, next_set))
}

fn apply_stage1_error_and_notify<F>(
    sm_arc: &Arc<RwLock<QueueStateMachine>>,
    err_message: String,
    sessions: &Arc<RwLock<HashMap<String, Arc<RwLock<QueueStateMachine>>>>>,
    active_session_id: &Arc<RwLock<Option<String>>>,
    categories: &Arc<RwLock<Vec<String>>>,
    store: &SessionStore,
    on_update: &F,
) where
    F: Fn(DownloadSessionSnapshot),
{
    let snap_opt = {
        let mut sm = sm_arc.write();
        if matches!(
            sm.snapshot.phase,
            SessionPhase::Aborted | SessionPhase::Released | SessionPhase::Error
        ) {
            None
        } else {
            sm.snapshot.phase = SessionPhase::Error;
            sm.snapshot.download_speed_bps = 0;
            sm.snapshot.eta_seconds = None;
            sm.snapshot.error_message = Some(err_message);
            Some(sm.snapshot.clone())
        }
    };

    if let Some(snap) = snap_opt {
        persist_sessions_state(sessions, active_session_id, categories, store);
        on_update(snap);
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
    monitor: Arc<MonitorLogBus>,
    precheck_cache: RwLock<HashMap<String, (PrecheckReport, PrecheckPayload)>>,
    sessions: Arc<RwLock<HashMap<String, Arc<RwLock<QueueStateMachine>>>>>,
    active_session_id: Arc<RwLock<Option<String>>>,
    categories: Arc<RwLock<Vec<String>>>,
    runtimes: Arc<TokioMutex<HashMap<String, LiveRuntime>>>,
    store: SessionStore,
}

impl TorrentPipelineManager {
    pub fn new(
        quarantine: Arc<dyn QuarantineBackend>,
        sandbox: Arc<dyn SandboxBackend>,
        monitor: Arc<MonitorLogBus>,
    ) -> Self {
        Self::with_store(
            quarantine,
            sandbox,
            monitor,
            SessionStore::new(SessionStore::default_path()),
        )
    }

    pub fn with_store(
        quarantine: Arc<dyn QuarantineBackend>,
        sandbox: Arc<dyn SandboxBackend>,
        monitor: Arc<MonitorLogBus>,
        store: SessionStore,
    ) -> Self {
        let persisted = store.load_or_default();
        let mut sessions_map = HashMap::new();
        for snap in persisted.sessions {
            let sid = snap.session_id.clone();
            let qdir = dirs::data_local_dir()
                .unwrap_or_else(|| PathBuf::from("/tmp"))
                .join("savetorrent")
                .join("quarantine")
                .join(&sid);
            sessions_map.insert(
                sid,
                Arc::new(RwLock::new(QueueStateMachine::from_persisted(snap, qdir))),
            );
        }
        let active_id = persisted
            .active_session_id
            .filter(|id| sessions_map.contains_key(id))
            .or_else(|| sessions_map.keys().next().cloned());

        let cats = if persisted.categories.is_empty() {
            default_categories()
        } else {
            persisted.categories
        };

        Self {
            quarantine,
            sandbox,
            monitor,
            precheck_cache: RwLock::new(HashMap::new()),
            sessions: Arc::new(RwLock::new(sessions_map)),
            active_session_id: Arc::new(RwLock::new(active_id)),
            categories: Arc::new(RwLock::new(cats)),
            runtimes: Arc::new(TokioMutex::new(HashMap::new())),
            store,
        }
    }

    pub fn quarantine_backend(&self) -> &Arc<dyn QuarantineBackend> {
        &self.quarantine
    }

    pub fn monitor(&self) -> &Arc<MonitorLogBus> {
        &self.monitor
    }

    fn log_precheck_report(&self, source_label: &str, report: &PrecheckReport) {
        self.monitor.log(
            PipelineStage::Stage0,
            "bencode",
            MonitorLogLevel::Info,
            None,
            Some(&report.torrent_name),
            format!(
                "Pre-check ({source_label}): разобрано {} файл(ов), размер {} Б, трекеров: {}, private={}",
                report.files.len(),
                report.total_size_bytes,
                report.trackers_count,
                report.is_private
            ),
        );
        if let Some(ref warn) = report.tracker_warning {
            self.monitor.log(
                PipelineStage::Stage0,
                "trackers",
                MonitorLogLevel::Warn,
                None,
                Some(&report.torrent_name),
                warn.clone(),
            );
        }
        for f in &report.files {
            for alert in &f.alerts {
                self.monitor.log_status(
                    PipelineStage::Stage0,
                    "precheck:alert",
                    alert.status,
                    None,
                    Some(&f.display_name),
                    alert.message.clone(),
                );
            }
        }
        let red_cnt = report
            .files
            .iter()
            .filter(|f| f.precheck_status == SecurityStatus::Red)
            .count();
        let yellow_cnt = report
            .files
            .iter()
            .filter(|f| f.precheck_status == SecurityStatus::Yellow)
            .count();
        self.monitor.log_status(
            PipelineStage::Stage0,
            "precheck:done",
            if red_cnt > 0 {
                SecurityStatus::Red
            } else if yellow_cnt > 0 {
                SecurityStatus::Yellow
            } else {
                SecurityStatus::Green
            },
            None,
            Some(&report.torrent_name),
            format!(
                "Этап 0 завершён: красных флагов={red_cnt}, предупреждений={yellow_cnt} — ожидание выбора файлов"
            ),
        );
    }

    fn resolve_session_id(&self, session_id: Option<&str>) -> Option<String> {
        if let Some(id) = session_id {
            if self.sessions.read().contains_key(id) {
                return Some(id.to_string());
            }
            return None;
        }
        self.active_session_id.read().clone()
    }

    pub fn get_session_arc(&self, session_id: Option<&str>) -> Option<Arc<RwLock<QueueStateMachine>>> {
        let id = self.resolve_session_id(session_id)?;
        self.sessions.read().get(&id).cloned()
    }

    pub fn persist(&self) {
        persist_sessions_state(
            &self.sessions,
            &self.active_session_id,
            &self.categories,
            &self.store,
        );
    }

    pub fn snapshot(&self) -> Option<DownloadSessionSnapshot> {
        let arc = self.get_session_arc(None)?;
        let snap = arc.read().snapshot.clone();
        Some(snap)
    }

    pub fn multi_snapshot(&self, settings: &AppSettings) -> MultiSessionSnapshot {
        let mut sessions: Vec<DownloadSessionSnapshot> = self
            .sessions
            .read()
            .values()
            .map(|arc| arc.read().snapshot.clone())
            .collect();
        sessions.sort_by(|a, b| {
            a.queue_position
                .cmp(&b.queue_position)
                .then_with(|| a.added_at.cmp(&b.added_at))
        });

        let global_download_bps = sessions.iter().map(|s| s.download_speed_bps).sum();
        let active_session_id = self.active_session_id.read().clone();
        let categories = self.categories.read().clone();

        MultiSessionSnapshot {
            sessions,
            active_session_id,
            global_download_bps,
            alt_speed_enabled: settings.alt_speed_enabled,
            effective_limit_kbps: effective_global_limit_kbps(settings),
            categories,
        }
    }

    pub fn select_session(
        &self,
        session_id: &str,
        settings: &AppSettings,
    ) -> Result<MultiSessionSnapshot> {
        if !self.sessions.read().contains_key(session_id) {
            bail!("Раздача не найдена: {session_id}");
        }
        *self.active_session_id.write() = Some(session_id.to_string());
        self.persist();
        Ok(self.multi_snapshot(settings))
    }

    pub fn add_category(&self, category: String) -> Result<Vec<String>> {
        let trimmed = category.trim().to_string();
        if trimmed.is_empty() {
            bail!("Название категории не может быть пустым");
        }
        {
            let mut cats = self.categories.write();
            if !cats.iter().any(|c| c.eq_ignore_ascii_case(&trimmed)) {
                cats.push(trimmed);
            }
        }
        self.persist();
        Ok(self.categories.read().clone())
    }

    pub fn set_session_category(
        &self,
        session_id: &str,
        category: String,
    ) -> Result<DownloadSessionSnapshot> {
        let arc = self
            .get_session_arc(Some(session_id))
            .context("Раздача не найдена")?;
        let trimmed = category.trim().to_string();
        if !trimmed.is_empty() {
            let mut cats = self.categories.write();
            if !cats.iter().any(|c| c.eq_ignore_ascii_case(&trimmed)) {
                cats.push(trimmed.clone());
            }
        }
        let snap = {
            let mut sm = arc.write();
            sm.snapshot.category = trimmed;
            sm.snapshot.clone()
        };
        self.persist();
        Ok(snap)
    }

    pub fn set_session_tags(
        &self,
        session_id: &str,
        tags: Vec<String>,
    ) -> Result<DownloadSessionSnapshot> {
        let arc = self
            .get_session_arc(Some(session_id))
            .context("Раздача не найдена")?;
        let mut clean_tags = Vec::new();
        for t in tags {
            let trimmed = t.trim().to_string();
            if !trimmed.is_empty() && !clean_tags.contains(&trimmed) {
                clean_tags.push(trimmed);
            }
        }
        let snap = {
            let mut sm = arc.write();
            sm.snapshot.tags = clean_tags;
            sm.snapshot.clone()
        };
        self.persist();
        Ok(snap)
    }

    pub fn move_queue_position(
        &self,
        session_id: &str,
        direction: &str,
        settings: &AppSettings,
    ) -> Result<MultiSessionSnapshot> {
        let mut ordered: Vec<(String, usize)> = self
            .sessions
            .read()
            .iter()
            .map(|(id, arc)| (id.clone(), arc.read().snapshot.queue_position))
            .collect();
        ordered.sort_by_key(|(_, pos)| *pos);

        let Some(idx) = ordered.iter().position(|(id, _)| id == session_id) else {
            bail!("Раздача не найдена");
        };

        let target_idx = match direction {
            "up" => idx.saturating_sub(1),
            "down" => (idx + 1).min(ordered.len().saturating_sub(1)),
            "top" => 0,
            "bottom" => ordered.len().saturating_sub(1),
            _ => bail!("Неизвестное направление очереди: {direction}"),
        };

        if target_idx != idx {
            let item = ordered.remove(idx);
            ordered.insert(target_idx, item);
            let sessions_guard = self.sessions.read();
            for (new_pos, (id, _)) in ordered.iter().enumerate() {
                if let Some(arc) = sessions_guard.get(id) {
                    arc.write().snapshot.queue_position = new_pos;
                }
            }
        }
        self.persist();
        Ok(self.multi_snapshot(settings))
    }

    pub async fn set_session_speed_limit(
        &self,
        session_id: &str,
        limit_kbps: u64,
        settings: &AppSettings,
    ) -> Result<DownloadSessionSnapshot> {
        let arc = self
            .get_session_arc(Some(session_id))
            .context("Раздача не найдена")?;
        let snap = {
            let mut sm = arc.write();
            sm.snapshot.download_limit_kbps = limit_kbps;
            sm.snapshot.clone()
        };
        let bps = effective_download_limit_bps(settings, limit_kbps);
        if let Some(rt) = self.runtimes.lock().await.get(session_id) {
            rt.session.ratelimits.set_download_bps(bps);
        }
        self.persist();
        Ok(snap)
    }

    pub async fn apply_speed_limits(&self, settings: &AppSettings) {
        let runtimes = self.runtimes.lock().await;
        let sessions = self.sessions.read();
        for (sid, rt) in runtimes.iter() {
            let per_torrent = sessions
                .get(sid)
                .map(|a| a.read().snapshot.download_limit_kbps)
                .unwrap_or(0);
            let bps = effective_download_limit_bps(settings, per_torrent);
            rt.session.ratelimits.set_download_bps(bps);
        }
    }

    pub fn add_tracker(
        &self,
        session_id: &str,
        tracker_url: String,
    ) -> Result<DownloadSessionSnapshot> {
        let trimmed = tracker_url.trim().to_string();
        if trimmed.is_empty() {
            bail!("URL трекера не может быть пустым");
        }
        if !trimmed.starts_with("http://")
            && !trimmed.starts_with("https://")
            && !trimmed.starts_with("udp://")
        {
            bail!("URL трекера должен начинаться с http://, https:// или udp://");
        }
        let arc = self
            .get_session_arc(Some(session_id))
            .context("Раздача не найдена")?;
        let snap = {
            let mut sm = arc.write();
            if !sm.snapshot.trackers.iter().any(|t| t.url == trimmed) {
                let tier = sm.snapshot.trackers.len();
                sm.snapshot.trackers.push(TrackerEntry {
                    url: trimmed,
                    tier,
                    status: "Добавлен".to_string(),
                    message: "Добавлен пользователем".to_string(),
                });
            }
            sm.snapshot.clone()
        };
        self.persist();
        Ok(snap)
    }

    pub fn remove_tracker(
        &self,
        session_id: &str,
        tracker_url: &str,
    ) -> Result<DownloadSessionSnapshot> {
        let arc = self
            .get_session_arc(Some(session_id))
            .context("Раздача не найдена")?;
        let snap = {
            let mut sm = arc.write();
            sm.snapshot.trackers.retain(|t| t.url != tracker_url);
            sm.snapshot.clone()
        };
        self.persist();
        Ok(snap)
    }

    pub async fn remove_session(
        &self,
        session_id: &str,
        purge_quarantine: bool,
        settings: &AppSettings,
    ) -> Result<MultiSessionSnapshot> {
        self.shutdown_runtime_for(session_id).await;
        let removed = self.sessions.write().remove(session_id);
        if let Some(arc) = removed
            && purge_quarantine
        {
            let dir = arc.read().quarantine_session_dir.clone();
            let _ = self.quarantine.purge_session(&dir);
        }
        {
            let mut active = self.active_session_id.write();
            if active.as_deref() == Some(session_id) {
                *active = self.sessions.read().keys().next().cloned();
            }
        }
        self.persist();
        Ok(self.multi_snapshot(settings))
    }

    pub fn precheck_torrent_file(&self, path: &Path) -> Result<PrecheckReport> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("Не удалось открыть .torrent-файл {}", path.display()))?;
        self.precheck_torrent_bytes(bytes)
    }

    pub fn precheck_torrent_bytes(&self, bytes: Vec<u8>) -> Result<PrecheckReport> {
        let token = Uuid::new_v4().to_string();
        let report = analyze_torrent_bytes(&bytes, token.clone())?;
        self.log_precheck_report(".torrent", &report);
        self.precheck_cache
            .write()
            .insert(token, (report.clone(), PrecheckPayload::TorrentBytes(bytes)));
        let _ = analyze_torrent_file;
        Ok(report)
    }

    pub async fn precheck_magnet(
        &self,
        magnet: &str,
        settings: &AppSettings,
    ) -> Result<PrecheckReport> {
        let trimmed = magnet.trim();
        if !trimmed.starts_with("magnet:?") {
            bail!("Ожидалась magnet-ссылка формата magnet:?xt=urn:btih:...");
        }

        self.monitor.log(
            PipelineStage::Stage0,
            "magnet",
            MonitorLogLevel::Info,
            None,
            None,
            "Запрос метаданных по magnet-ссылке в изолированной list_only-сессии (без записи файлов)",
        );

        let magnet_trackers = parse_magnet_trackers(trimmed);
        let magnet_for_resolve = if settings.enable_dht {
            let extra = extra_public_trackers_for(false, &magnet_trackers, settings);
            if extra.is_empty() {
                trimmed.to_string()
            } else {
                let mut m = trimmed.to_string();
                for tr in extra {
                    m.push_str("&tr=");
                    m.push_str(&tr);
                }
                m
            }
        } else {
            trimmed.to_string()
        };

        let meta_tmp = tempdir().context("failed to create isolated metadata temp dir")?;
        let sess = Session::new_with_opts(
            meta_tmp.path().to_path_buf(),
            build_session_options(settings, None, 0),
        )
        .await
        .context("Не удалось инициализировать изолированную сессию метаданных BitTorrent")?;

        let add_res = tokio::time::timeout(
            Duration::from_secs(60),
            sess.add_torrent(
                AddTorrent::from_url(&magnet_for_resolve),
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
        let report = analyze_torrent_info(
            list_only.info.info(),
            info_hash,
            token.clone(),
            magnet_trackers,
        );
        self.log_precheck_report("magnet", &report);
        let torrent_bytes = Some(list_only.torrent_bytes.to_vec());
        let seen_peers = list_only.seen_peers;

        self.precheck_cache.write().insert(
            token,
            (
                report.clone(),
                PrecheckPayload::MagnetUrl {
                    magnet: trimmed.to_string(),
                    torrent_bytes,
                    seen_peers,
                },
            ),
        );

        Ok(report)
    }

    pub async fn start_quarantine_download<F>(
        &self,
        precheck_token: &str,
        selected_file_ids: Vec<usize>,
        category: Option<String>,
        settings: AppSettings,
        on_update: F,
    ) -> Result<DownloadSessionSnapshot>
    where
        F: Fn(DownloadSessionSnapshot) + Send + Sync + 'static,
    {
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

        self.monitor.log(
            PipelineStage::Stage1,
            "quarantine",
            MonitorLogLevel::Info,
            Some(&session_id),
            Some(&precheck.torrent_name),
            format!(
                "Создан изолированный карантин (0700/0600, без +x): {}, выбрано файлов: {}",
                session_dir.display(),
                selected_file_ids.len()
            ),
        );

        let mut sm = QueueStateMachine::from_precheck(
            session_id.clone(),
            &precheck,
            &selected_file_ids,
            session_dir.clone(),
        )?;
        sm.snapshot.queue_position = self.sessions.read().len();
        if let Some(cat) = category {
            let trimmed = cat.trim().to_string();
            if !trimmed.is_empty() {
                sm.snapshot.category = trimmed;
            }
        }

        let extra_trackers =
            extra_public_trackers_for(precheck.is_private, &precheck.trackers, &settings);
        if !extra_trackers.is_empty() {
            let mut tier = sm.snapshot.trackers.len();
            for url in &extra_trackers {
                sm.snapshot.trackers.push(TrackerEntry {
                    url: url.clone(),
                    tier,
                    status: "Резервный".to_string(),
                    message: "Публичный UDP-трекер (резерв при сбое HTTP)".to_string(),
                });
                tier += 1;
            }
        }

        let initial_only_files = sm.active_only_files_set();
        let initial_snapshot = sm.snapshot.clone();
        let sm_arc = Arc::new(RwLock::new(sm));

        self.sessions
            .write()
            .insert(session_id.clone(), sm_arc.clone());
        *self.active_session_id.write() = Some(session_id.clone());
        self.persist();

        if initial_only_files.is_empty() {
            on_update(initial_snapshot.clone());
            return Ok(initial_snapshot);
        }

        let storage_factory =
            QuarantineStorageFactory::new(self.quarantine.clone(), session_dir.clone()).boxed();

        let has_active_runtime = !self.runtimes.lock().await.is_empty();
        let mut session_settings = settings.clone();
        if has_active_runtime && session_settings.listen_port > 0 {
            session_settings.listen_port = 0;
        }

        let rqbit_session = Session::new_with_opts(
            session_dir.clone(),
            build_session_options(&session_settings, Some(storage_factory), 0),
        )
        .await
        .context("Не удалось создать карантинную сессию BitTorrent")?;

        let (add_source, initial_peers) = match payload {
            PrecheckPayload::TorrentBytes(bytes) => (AddTorrent::from_bytes(bytes), Vec::new()),
            PrecheckPayload::MagnetUrl {
                torrent_bytes: Some(bytes),
                seen_peers,
                ..
            } => (AddTorrent::from_bytes(bytes), seen_peers),
            PrecheckPayload::MagnetUrl {
                magnet, seen_peers, ..
            } => (AddTorrent::from_url(magnet), seen_peers),
        };

        let resp = rqbit_session
            .add_torrent(
                add_source,
                Some(AddTorrentOptions {
                    only_files: Some(initial_only_files),
                    overwrite: true,
                    trackers: (!extra_trackers.is_empty()).then_some(extra_trackers),
                    initial_peers: (!initial_peers.is_empty()).then_some(initial_peers),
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
            self.runtimes.lock().await.insert(
                session_id.clone(),
                LiveRuntime {
                    session: rqbit_session.clone(),
                    handle: handle.clone(),
                    cancel: cancel.clone(),
                },
            );
        }

        let q_arc = self.quarantine.clone();
        let mon_arc = self.monitor.clone();
        let sid_loop = session_id.clone();
        let torrent_name_loop = precheck.torrent_name.clone();
        let sessions_arc = self.sessions.clone();
        let active_arc = self.active_session_id.clone();
        let categories_arc = self.categories.clone();
        let store_clone = self.store.clone();
        let on_update = Arc::new(on_update);

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(350));
            let mut last_engine_state: Option<&'static str> = None;
            let mut last_engine_error: Option<String> = None;
            let mut live_started_at: Option<std::time::Instant> = None;
            let mut logged_dht_ready = false;
            let mut last_logged_seen: u32 = 0;
            let mut logged_first_live_peer = false;
            let mut logged_first_bytes = false;
            let mut logged_no_peers_warn = false;
            let mut logged_no_live_warn = false;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let stats = handle.stats();

                        let (state_key, state_level, state_label) = match stats.state {
                            TorrentStatsState::Initializing { paused: true } => (
                                "initializing_paused",
                                MonitorLogLevel::Info,
                                "инициализация (на паузе)",
                            ),
                            TorrentStatsState::Initializing { paused: false } => (
                                "initializing",
                                MonitorLogLevel::Info,
                                "инициализация метаданных и проверки файлов",
                            ),
                            TorrentStatsState::Live => (
                                "live",
                                MonitorLogLevel::Ok,
                                "активна (Live — загрузка из сети пиров)",
                            ),
                            TorrentStatsState::Paused => (
                                "paused",
                                MonitorLogLevel::Info,
                                "приостановлена (Paused)",
                            ),
                            TorrentStatsState::Error => (
                                "error",
                                MonitorLogLevel::Threat,
                                "ошибка движка (Error)",
                            ),
                        };
                        if last_engine_state != Some(state_key) {
                            last_engine_state = Some(state_key);
                            mon_arc.log(
                                PipelineStage::Stage1,
                                "engine:state",
                                state_level,
                                Some(&sid_loop),
                                Some(&torrent_name_loop),
                                format!("Состояние движка librqbit: {state_label}"),
                            );
                        }
                        if let Some(ref err_msg) = stats.error
                            && last_engine_error.as_deref() != Some(err_msg.as_str())
                        {
                            last_engine_error = Some(err_msg.clone());
                            mon_arc.log(
                                PipelineStage::Stage1,
                                "engine:error",
                                MonitorLogLevel::Threat,
                                Some(&sid_loop),
                                Some(&torrent_name_loop),
                                format!("Ошибка движка librqbit: {err_msg}"),
                            );
                        }
                        if matches!(stats.state, TorrentStatsState::Error) {
                            let msg = format!(
                                "Ошибка движка BitTorrent: {}",
                                stats.error.as_deref().unwrap_or("неизвестная ошибка")
                            );
                            apply_stage1_error_and_notify(
                                &sm_arc,
                                msg,
                                &sessions_arc,
                                &active_arc,
                                &categories_arc,
                                &store_clone,
                                on_update.as_ref(),
                            );
                            break;
                        }

                        let speed_bps = stats
                            .live
                            .as_ref()
                            .map(|l| l.download_speed.as_bytes())
                            .unwrap_or(0);

                        if matches!(stats.state, TorrentStatsState::Live) {
                            let started = live_started_at.get_or_insert_with(std::time::Instant::now);
                            let dht_nodes = rqbit_session
                                .get_dht()
                                .map(|d| d.stats().routing_table_size)
                                .unwrap_or(0);
                            if !logged_dht_ready && dht_nodes > 0 {
                                logged_dht_ready = true;
                                mon_arc.log(
                                    PipelineStage::Stage1,
                                    "engine:dht",
                                    MonitorLogLevel::Info,
                                    Some(&sid_loop),
                                    Some(&torrent_name_loop),
                                    format!(
                                        "DHT подключён: узлов в таблице маршрутизации = {dht_nodes}"
                                    ),
                                );
                            }
                            if let Some(ref l) = stats.live {
                                let ps = &l.snapshot.peer_stats;
                                let fetched = l.snapshot.fetched_bytes;
                                if ps.seen > 0
                                    && (last_logged_seen == 0
                                        || ps.seen >= last_logged_seen.saturating_add(15))
                                {
                                    last_logged_seen = ps.seen;
                                    mon_arc.log(
                                        PipelineStage::Stage1,
                                        "engine:peers",
                                        MonitorLogLevel::Info,
                                        Some(&sid_loop),
                                        Some(&torrent_name_loop),
                                        format!(
                                            "Обнаружены пиры: всего={}, live={} (TCP={}, uTP={}, сиды={}), подключаются={}, в очереди={}",
                                            ps.seen,
                                            ps.live,
                                            ps.live_tcp,
                                            ps.live_utp,
                                            ps.live_seeders,
                                            ps.connecting,
                                            ps.queued
                                        ),
                                    );
                                }
                                if !logged_first_live_peer && ps.live > 0 {
                                    logged_first_live_peer = true;
                                    mon_arc.log(
                                        PipelineStage::Stage1,
                                        "engine:peers",
                                        MonitorLogLevel::Ok,
                                        Some(&sid_loop),
                                        Some(&torrent_name_loop),
                                        format!(
                                            "Подключено к пирам: {} (TCP={}, uTP={}, сиды={})",
                                            ps.live, ps.live_tcp, ps.live_utp, ps.live_seeders
                                        ),
                                    );
                                }
                                if !logged_first_bytes && fetched > 0 {
                                    logged_first_bytes = true;
                                    mon_arc.log(
                                        PipelineStage::Stage1,
                                        "engine:traffic",
                                        MonitorLogLevel::Ok,
                                        Some(&sid_loop),
                                        Some(&torrent_name_loop),
                                        format!(
                                            "Начат приём трафика от пиров: получено {fetched} Б (скорость {speed_bps} Б/с)"
                                        ),
                                    );
                                }
                                if started.elapsed() >= Duration::from_secs(15) {
                                    if !logged_no_peers_warn && ps.seen == 0 {
                                        logged_no_peers_warn = true;
                                        mon_arc.log(
                                            PipelineStage::Stage1,
                                            "engine:peers",
                                            MonitorLogLevel::Warn,
                                            Some(&sid_loop),
                                            Some(&torrent_name_loop),
                                            format!(
                                                "За 15 с пиры не найдены (DHT-узлов: {dht_nodes}). Проверьте трекеры, доступность UDP/DHT или настройте SOCKS5-прокси."
                                            ),
                                        );
                                    } else if !logged_no_live_warn
                                        && ps.seen > 0
                                        && ps.live == 0
                                    {
                                        logged_no_live_warn = true;
                                        mon_arc.log(
                                            PipelineStage::Stage1,
                                            "engine:peers",
                                            MonitorLogLevel::Warn,
                                            Some(&sid_loop),
                                            Some(&torrent_name_loop),
                                            format!(
                                                "Найдено {} пир(ов), но активных подключений нет (connecting={}, dead={}). Возможны ограничения сети или отсутствие активных сидов.",
                                                ps.seen, ps.connecting, ps.dead
                                            ),
                                        );
                                    }
                                }
                            }
                        }

                        let (peers_list, peers_conn, peers_tot) = if let Some(live) = handle.live() {
                            let all_filter = serde_json::from_str(r#"{"state":"all"}"#)
                                .unwrap_or_default();
                            let snap = live.per_peer_stats_snapshot(all_filter);
                            let mut list: Vec<PeerEntry> = snap
                                .peers
                                .into_iter()
                                .map(|(addr, ps)| PeerEntry {
                                    address: addr,
                                    client: ps.client_name.unwrap_or_else(|| "—".to_string()),
                                    state: ps.state.to_string(),
                                    conn_kind: ps
                                        .conn_kind
                                        .map(|k| format!("{k:?}"))
                                        .unwrap_or_else(|| "—".to_string()),
                                    downloaded_bytes: ps.counters.fetched_bytes,
                                })
                                .collect();
                            list.sort_by(|a, b| {
                                let prio = |st: &str| match st {
                                    "live" => 0u8,
                                    "connecting" => 1,
                                    "queued" => 2,
                                    "dead" => 3,
                                    _ => 4,
                                };
                                prio(&a.state)
                                    .cmp(&prio(&b.state))
                                    .then_with(|| b.downloaded_bytes.cmp(&a.downloaded_bytes))
                            });
                            let (connected, total) = if let Some(l) = stats.live.as_ref() {
                                let ps = &l.snapshot.peer_stats;
                                (ps.live as usize, (ps.seen as usize).max(list.len()))
                            } else {
                                (
                                    list.iter().filter(|p| p.state == "live").count(),
                                    list.len(),
                                )
                            };
                            list.truncate(120);
                            (list, connected, total)
                        } else {
                            (Vec::new(), 0, 0)
                        };

                        let tick_outcome = {
                            let mut sm = sm_arc.write();
                            if matches!(
                                sm.snapshot.phase,
                                SessionPhase::Aborted
                                    | SessionPhase::Released
                                    | SessionPhase::Error
                                    | SessionPhase::AwaitingRelease
                            ) {
                                None
                            } else {
                                sm.update_progress(&stats.file_progress, speed_bps);
                                sm.update_peers(peers_list, peers_conn, peers_tot);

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
                                Some((sm.snapshot.clone(), finished_file))
                            }
                        };

                        let Some((tick_snap, ready_to_scan)) = tick_outcome else {
                            break;
                        };
                        on_update(tick_snap);

                        if let Some((fid, blob_path, raw_name)) = ready_to_scan {
                            mon_arc.log(
                                PipelineStage::Stage1,
                                "download:done",
                                MonitorLogLevel::Info,
                                Some(&sid_loop),
                                Some(&raw_name),
                                format!("Файл #{fid} полностью загружен в карантин, передан на проверку Этапа 1"),
                            );
                            match run_stage1_pipeline_with_monitor(
                                &blob_path,
                                &raw_name,
                                &settings,
                                Some(mon_arc.clone()),
                                Some(sid_loop.clone()),
                            )
                            .await
                            {
                                Ok(stage1_report) => {
                                    let verdict_outcome = apply_verdict_and_notify(
                                        &sm_arc,
                                        fid,
                                        stage1_report,
                                        &sessions_arc,
                                        &active_arc,
                                        &categories_arc,
                                        &store_clone,
                                        on_update.as_ref(),
                                    );

                                    let Some((phase, next_set)) = verdict_outcome else {
                                        break;
                                    };

                                    match phase {
                                        SessionPhase::PausedOnThreat => {
                                            mon_arc.log(
                                                PipelineStage::Stage1,
                                                "threat:pause",
                                                MonitorLogLevel::Threat,
                                                Some(&sid_loop),
                                                Some(&raw_name),
                                                "Обнаружена красная угроза — загрузка автоматически поставлена на паузу до решения пользователя",
                                            );
                                            let _ = rqbit_session.pause(&handle).await;
                                        }
                                        SessionPhase::AwaitingRelease => {
                                            mon_arc.log(
                                                PipelineStage::Stage1,
                                                "stage1:complete",
                                                MonitorLogLevel::Ok,
                                                Some(&sid_loop),
                                                None,
                                                "Все выбранные файлы проверены в карантине — раздача готова к выдаче (Этап 3)",
                                            );
                                            let _ = rqbit_session.pause(&handle).await;
                                            break;
                                        }
                                        SessionPhase::PausedByUser => {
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
                                    let msg = format!("Ошибка конвейера проверки файла #{fid}: {err}");
                                    mon_arc.log(
                                        PipelineStage::Stage1,
                                        "stage1:error",
                                        MonitorLogLevel::Threat,
                                        Some(&sid_loop),
                                        Some(&raw_name),
                                        msg.clone(),
                                    );
                                    apply_stage1_error_and_notify(
                                        &sm_arc,
                                        msg,
                                        &sessions_arc,
                                        &active_arc,
                                        &categories_arc,
                                        &store_clone,
                                        on_update.as_ref(),
                                    );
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

    pub async fn resolve_threat_decision_for(
        &self,
        session_id: Option<&str>,
        action: ThreatDecisionAction,
        settings: &AppSettings,
    ) -> Result<DownloadSessionSnapshot> {
        let sid = self
            .resolve_session_id(session_id)
            .context("Активная сессия отсутствует")?;
        let sm_arc = self
            .get_session_arc(Some(&sid))
            .context("Активная сессия отсутствует")?;

        if action == ThreatDecisionAction::SendToSandbox {
            let target_id = sm_arc
                .read()
                .snapshot
                .threat_prompt
                .as_ref()
                .map(|p| p.file_id)
                .context("Нет активного файла с угрозой для отправки в песочницу")?;
            let _ = self
                .run_sandbox_for_file_in(Some(&sid), target_id, settings)
                .await?;
            let snap = sm_arc.read().snapshot.clone();
            self.persist();
            return Ok(snap);
        }

        let (prompt_name, phase, only_set, snap) = {
            let mut sm = sm_arc.write();
            let prompt_name = sm.snapshot.threat_prompt.as_ref().map(|p| p.file_name.clone());
            let _ = sm.apply_threat_decision(action, self.quarantine.as_ref())?;
            (
                prompt_name,
                sm.snapshot.phase,
                sm.active_only_files_set(),
                sm.snapshot.clone(),
            )
        };
        self.monitor.log(
            PipelineStage::Stage1,
            "threat:decision",
            match action {
                ThreatDecisionAction::AbortAndPurge => MonitorLogLevel::Warn,
                ThreatDecisionAction::ExcludeFileAndContinue => MonitorLogLevel::Ok,
                ThreatDecisionAction::SendToSandbox => MonitorLogLevel::Info,
            },
            Some(&sid),
            prompt_name.as_deref(),
            format!("Решение по угрозе: {action:?} -> фаза {phase:?}"),
        );

        match phase {
            SessionPhase::Aborted => {
                self.shutdown_runtime_for(&sid).await;
            }
            SessionPhase::Downloading => {
                if let Some(rt) = self.runtimes.lock().await.get(&sid) {
                    let set: HashSet<usize> = only_set.into_iter().collect();
                    let _ = rt.session.update_only_files(&rt.handle, &set).await;
                    if rt.handle.is_paused() {
                        let _ = rt.session.unpause(&rt.handle).await;
                    }
                }
            }
            SessionPhase::AwaitingRelease => {
                if let Some(rt) = self.runtimes.lock().await.get(&sid) {
                    let _ = rt.session.pause(&rt.handle).await;
                }
            }
            _ => {}
        }

        self.persist();
        Ok(snap)
    }

    pub async fn set_user_paused_for(
        &self,
        session_id: Option<&str>,
        paused: bool,
    ) -> Result<DownloadSessionSnapshot> {
        let sid = self
            .resolve_session_id(session_id)
            .context("Нет активной сессии")?;
        let sm_arc = self
            .get_session_arc(Some(&sid))
            .context("Нет активной сессии")?;

        let (should_call_engine, snap) = {
            let mut sm = sm_arc.write();
            if paused && sm.snapshot.phase == SessionPhase::Downloading {
                sm.snapshot.phase = SessionPhase::PausedByUser;
                sm.snapshot.download_speed_bps = 0;
                sm.snapshot.eta_seconds = None;
                (Some(true), sm.snapshot.clone())
            } else if !paused && sm.snapshot.phase == SessionPhase::PausedByUser {
                sm.snapshot.phase = SessionPhase::Downloading;
                (Some(false), sm.snapshot.clone())
            } else {
                (None, sm.snapshot.clone())
            }
        };

        if let Some(do_pause) = should_call_engine
            && let Some(rt) = self.runtimes.lock().await.get(&sid)
        {
            if do_pause {
                let _ = rt.session.pause(&rt.handle).await;
            } else {
                let _ = rt.session.unpause(&rt.handle).await;
            }
        }
        self.persist();
        Ok(snap)
    }

    pub async fn emergency_abort_and_purge_for(
        &self,
        session_id: Option<&str>,
    ) -> Result<DownloadSessionSnapshot> {
        let sid = self
            .resolve_session_id(session_id)
            .context("Нет активной сессии для очистки")?;
        self.shutdown_runtime_for(&sid).await;
        let sm_arc = self
            .get_session_arc(Some(&sid))
            .context("Нет активной сессии для очистки")?;

        let snap = {
            let mut sm = sm_arc.write();
            self.quarantine.purge_session(&sm.quarantine_session_dir)?;
            sm.snapshot.phase = SessionPhase::Aborted;
            sm.snapshot.threat_prompt = None;
            sm.snapshot.active_file_id = None;
            sm.snapshot.download_speed_bps = 0;
            sm.snapshot.eta_seconds = None;
            for f in &mut sm.snapshot.files {
                if f.selected && f.state != FileStageState::Released {
                    f.state = FileStageState::DeletedInQuarantine;
                }
            }
            sm.snapshot.clone()
        };
        self.monitor.log(
            PipelineStage::Stage3,
            "purge",
            MonitorLogLevel::Warn,
            Some(&sid),
            Some(&snap.torrent_name),
            "Экстренная остановка: все временные файлы в карантине уничтожены",
        );
        self.persist();
        Ok(snap)
    }

    pub async fn run_sandbox_for_file_in(
        &self,
        session_id: Option<&str>,
        file_id: usize,
        settings: &AppSettings,
    ) -> Result<SandboxReport> {
        let sid = self
            .resolve_session_id(session_id)
            .context("Нет активной сессии карантина")?;
        let sm_arc = self
            .get_session_arc(Some(&sid))
            .context("Нет активной сессии карантина")?;

        let (blob_path, raw_name) = {
            let sm = sm_arc.read();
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
        let mon = self.monitor.clone();
        let sid_owned = sid.clone();
        let report = tokio::task::spawn_blocking(move || {
            sb.run_file_with_monitor(
                &blob_path,
                &raw_name,
                &cfg,
                Some(mon),
                Some(sid_owned),
                Some(file_id),
            )
        })
        .await??;

        {
            let mut sm = sm_arc.write();
            sm.attach_sandbox_report(file_id, report.clone());
        }
        self.persist();
        Ok(report)
    }

    pub async fn run_local_file_in_sandbox(
        &self,
        path: &Path,
        settings: &AppSettings,
    ) -> Result<SandboxReport> {
        if !path.is_file() {
            bail!("Файл не найден: {}", path.display());
        }
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sample.bin".to_string());
        let p_owned = path.to_path_buf();
        let sb = self.sandbox.clone();
        let cfg = settings.clone();
        let mon = self.monitor.clone();
        tokio::task::spawn_blocking(move || {
            sb.run_file_with_monitor(&p_owned, &file_name, &cfg, Some(mon), None, None)
        })
        .await?
    }

    pub async fn shutdown_runtime_for(&self, session_id: &str) {
        let prev = self.runtimes.lock().await.remove(session_id);
        if let Some(rt) = prev {
            rt.cancel.cancel();
            rt.session.stop().await;
        }
    }

    pub async fn shutdown_all_runtimes(&self) {
        let drained: Vec<LiveRuntime> = {
            let mut map = self.runtimes.lock().await;
            map.drain().map(|(_, rt)| rt).collect()
        };
        for rt in drained {
            rt.cancel.cancel();
            rt.session.stop().await;
        }
    }

    pub fn purge_all_quarantines(&self) {
        let dirs: Vec<PathBuf> = self
            .sessions
            .read()
            .values()
            .map(|a| a.read().quarantine_session_dir.clone())
            .collect();
        for dir in dirs {
            let _ = self.quarantine.purge_session(&dir);
        }
        self.persist();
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
            trackers: vec!["udp://tracker.example:6969".to_string()],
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
            trackers: vec!["udp://tracker.example:6969".to_string()],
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

    #[test]
    fn speed_limit_prefers_tighter_of_global_alt_and_per_torrent() {
        let mut settings = crate::config::ConfigStore::default_settings();
        settings.download_limit_kbps = 0;
        settings.alt_download_limit_kbps = 256;
        settings.alt_speed_enabled = false;
        assert_eq!(effective_download_limit_bps(&settings, 0), None);
        assert_eq!(
            effective_download_limit_bps(&settings, 100).map(|n| n.get()),
            Some(100 * 1024)
        );
        settings.alt_speed_enabled = true;
        assert_eq!(
            effective_download_limit_bps(&settings, 500).map(|n| n.get()),
            Some(256 * 1024)
        );
        assert_eq!(
            effective_download_limit_bps(&settings, 128).map(|n| n.get()),
            Some(128 * 1024)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tick_loop_on_update_calling_multi_snapshot_does_not_deadlock() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let tmp = tempdir().unwrap();
        let src_file = tmp.path().join("sample.txt");
        std::fs::write(&src_file, vec![b'A'; 64]).unwrap();
        let torrent_path = tmp.path().join("sample.torrent");

        crate::torrent::creator::create_torrent_file(crate::models::CreateTorrentRequest {
            source_path: src_file.to_string_lossy().into_owned(),
            output_path: torrent_path.to_string_lossy().into_owned(),
            name: Some("DeadlockRegression".to_string()),
            trackers: vec![],
            piece_length_kb: Some(16),
        })
        .await
        .unwrap();

        let mut settings = crate::config::ConfigStore::default_settings();
        settings.quarantine_dir = tmp.path().join("quarantine");
        settings.downloads_dir = tmp.path().join("downloads");
        settings.enable_dht = false;
        settings.enable_lsd = false;
        settings.enable_upnp = false;
        settings.listen_port = 0;
        settings.enable_hash_reputation = false;
        settings.proxy_url = None;

        let monitor = Arc::new(MonitorLogBus::new());
        let manager = Arc::new(TorrentPipelineManager::with_store(
            crate::quarantine::default_quarantine_backend(),
            crate::sandbox::default_sandbox_backend(),
            monitor.clone(),
            SessionStore::new(tmp.path().join("sessions.json")),
        ));

        let precheck = manager.precheck_torrent_file(&torrent_path).unwrap();
        let tick_count = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());

        let mgr_cb = manager.clone();
        let settings_cb = settings.clone();
        let count_cb = tick_count.clone();
        let notify_cb = notify.clone();

        let snap = manager
            .start_quarantine_download(
                &precheck.precheck_token,
                vec![0],
                None,
                settings.clone(),
                move |_snap| {
                    let multi = mgr_cb.multi_snapshot(&settings_cb);
                    assert_eq!(multi.sessions.len(), 1);
                    if count_cb.fetch_add(1, Ordering::SeqCst) + 1 >= 2 {
                        notify_cb.notify_one();
                    }
                },
            )
            .await
            .unwrap();
        let sid = snap.session_id;

        tokio::time::timeout(Duration::from_secs(4), notify.notified())
            .await
            .expect("on_update calling multi_snapshot deadlocked!");

        let pause_res =
            tokio::time::timeout(Duration::from_secs(2), manager.set_user_paused_for(Some(&sid), true))
                .await;
        assert!(matches!(pause_res, Ok(Ok(_))), "pause should not deadlock: {pause_res:?}");

        let abort_res = tokio::time::timeout(
            Duration::from_secs(2),
            manager.emergency_abort_and_purge_for(Some(&sid)),
        )
        .await;
        assert!(matches!(abort_res, Ok(Ok(_))), "abort should not deadlock: {abort_res:?}");

        manager.shutdown_all_runtimes().await;

        let logs = monitor.snapshot().logs;
        assert!(
            logs.iter().any(|l| l.substage == "engine:state"),
            "expected engine:state transition log entry, got: {logs:?}"
        );
    }

    #[test]
    fn stage1_verdict_and_error_callbacks_do_not_deadlock_and_persist_phase_transitions() {
        let tmp = tempdir().unwrap();
        let store = SessionStore::new(tmp.path().join("sessions.json"));
        let settings = crate::config::ConfigStore::default_settings();
        let q_backend = Arc::new(LinuxQuarantineBackend::new());
        let monitor = Arc::new(MonitorLogBus::new());
        let manager = Arc::new(TorrentPipelineManager::with_store(
            q_backend.clone(),
            crate::sandbox::default_sandbox_backend(),
            monitor,
            store.clone(),
        ));

        let precheck = PrecheckReport {
            precheck_token: "t-cb".to_string(),
            torrent_name: "PersistPack".to_string(),
            info_hash: "c".repeat(40),
            total_size_bytes: 100,
            piece_length: 16384,
            trackers_count: 0,
            trackers: vec![],
            is_private: false,
            tracker_warning: None,
            files: vec![analyze_file_entry(0, "file.bin", 100, false)],
        };

        let insert_session = |sid: &str| {
            let sess_dir = q_backend.create_session(tmp.path(), sid).unwrap();
            let sm = QueueStateMachine::from_precheck(sid.to_string(), &precheck, &[0], sess_dir)
                .unwrap();
            let sm_arc = Arc::new(RwLock::new(sm));
            manager.sessions.write().insert(sid.to_string(), sm_arc.clone());
            *manager.active_session_id.write() = Some(sid.to_string());
            sm_arc
        };

        let mgr_cb = manager.clone();
        let settings_cb = settings.clone();
        let on_update = move |_snap: DownloadSessionSnapshot| {
            let multi = mgr_cb.multi_snapshot(&settings_cb);
            assert!(!multi.sessions.is_empty());
        };

        // 1. Red verdict -> PausedOnThreat persisted
        let sm_red = insert_session("s-red");
        let res_red = apply_verdict_and_notify(
            &sm_red,
            0,
            dummy_stage1(SecurityStatus::Red, "Malware"),
            &manager.sessions,
            &manager.active_session_id,
            &manager.categories,
            &store,
            &on_update,
        );
        assert_eq!(res_red.unwrap().0, SessionPhase::PausedOnThreat);
        let persisted = store.load_or_default();
        assert_eq!(
            persisted
                .sessions
                .iter()
                .find(|s| s.session_id == "s-red")
                .unwrap()
                .phase,
            SessionPhase::PausedOnThreat
        );

        // 2. Green verdict on single-file session -> AwaitingRelease persisted
        let sm_green = insert_session("s-green");
        let res_green = apply_verdict_and_notify(
            &sm_green,
            0,
            dummy_stage1(SecurityStatus::Green, "Clean"),
            &manager.sessions,
            &manager.active_session_id,
            &manager.categories,
            &store,
            &on_update,
        );
        assert_eq!(res_green.unwrap().0, SessionPhase::AwaitingRelease);
        let persisted = store.load_or_default();
        assert_eq!(
            persisted
                .sessions
                .iter()
                .find(|s| s.session_id == "s-green")
                .unwrap()
                .phase,
            SessionPhase::AwaitingRelease
        );

        // 3. Stage 1 error -> Error + message persisted
        let sm_err = insert_session("s-err");
        apply_stage1_error_and_notify(
            &sm_err,
            "Boom".to_string(),
            &manager.sessions,
            &manager.active_session_id,
            &manager.categories,
            &store,
            &on_update,
        );
        let persisted = store.load_or_default();
        let err_snap = persisted
            .sessions
            .iter()
            .find(|s| s.session_id == "s-err")
            .unwrap();
        assert_eq!(err_snap.phase, SessionPhase::Error);
        assert_eq!(err_snap.error_message.as_deref(), Some("Boom"));
    }

    #[test]
    fn public_fallback_trackers_respect_private_flag_and_offline_mode() {
        let mut settings = crate::config::ConfigStore::default_settings();
        settings.enable_dht = true;
        assert!(extra_public_trackers_for(true, &[], &settings).is_empty());

        settings.enable_dht = false;
        assert!(extra_public_trackers_for(false, &[], &settings).is_empty());

        settings.enable_dht = true;
        let existing = vec!["UDP://TRACKER.OPENTRACKR.ORG:1337/ANNOUNCE".to_string()];
        let extra = extra_public_trackers_for(false, &existing, &settings);
        assert_eq!(extra.len(), PUBLIC_FALLBACK_TRACKERS.len() - 1);
        assert!(
            !extra
                .iter()
                .any(|u| u.eq_ignore_ascii_case("udp://tracker.opentrackr.org:1337/announce"))
        );
    }

    #[test]
    fn session_options_enable_tcp_and_utp_and_dht_persistence_when_direct() {
        let mut settings = crate::config::ConfigStore::default_settings();
        settings.proxy_url = None;
        settings.enable_dht = true;
        settings.listen_port = 0;

        let opts = build_session_options(&settings, None, 0);
        let listen = opts.listen.expect("direct mode must enable TCP+uTP listener");
        assert!(matches!(listen.mode, ListenerMode::TcpAndUtp));
        assert!(listen.ipv4_only);

        let dht = opts.dht.expect("DHT enabled");
        assert_eq!(dht.bootstrap_addrs.as_ref().unwrap().len(), 4);
        assert!(dht.persistence.is_some());

        settings.proxy_url = Some("socks5://127.0.0.1:9050".to_string());
        let proxied_opts = build_session_options(&settings, None, 0);
        assert!(
            proxied_opts.listen.is_none(),
            "SOCKS5 proxy mode must not expose an unproxied listener"
        );
    }

    #[tokio::test]
    async fn tcp_and_utp_session_binds_ephemeral_port_offline() {
        let tmp = tempdir().unwrap();
        let mut settings = crate::config::ConfigStore::default_settings();
        settings.quarantine_dir = tmp.path().join("quarantine");
        settings.enable_dht = false;
        settings.enable_lsd = false;
        settings.enable_upnp = false;
        settings.listen_port = 0;
        settings.proxy_url = None;

        let session = Session::new_with_opts(
            tmp.path().to_path_buf(),
            build_session_options(&settings, None, 0),
        )
        .await
        .expect("TCP+uTP session should bind ephemeral ports");

        assert!(session.listen_addr().is_some());
        assert!(session.announce_port().is_some_and(|p| p > 0));
        session.stop().await;
    }
}
