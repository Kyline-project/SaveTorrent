use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecurityStatus {
    Green,
    Yellow,
    Red,
}

impl SecurityStatus {
    pub fn max_severity(self, other: Self) -> Self {
        std::cmp::max(self, other)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiagnosticStatus {
    Ready,
    Degraded,
    Missing,
    Optional,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvDiagnosticItem {
    pub id: String,
    pub name: String,
    pub available: bool,
    pub status: DiagnosticStatus,
    pub version_or_detail: String,
    pub install_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvDiagnosticsReport {
    pub os_name: String,
    pub arch: String,
    pub all_critical_ready: bool,
    pub items: Vec<EnvDiagnosticItem>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PrecheckAlertKind {
    DangerousExtension,
    DoubleExtension,
    UnicodeRtlOrSpoof,
    SizeAnomaly,
    UnsafePath,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrecheckAlert {
    pub kind: PrecheckAlertKind,
    pub status: SecurityStatus,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrecheckFileEntry {
    pub file_id: usize,
    pub raw_path: String,
    pub sanitized_relative_path: Option<String>,
    pub display_name: String,
    pub size_bytes: u64,
    pub extension: Option<String>,
    pub precheck_status: SecurityStatus,
    pub recommended_selected: bool,
    pub dependency_hint: Option<String>,
    pub alerts: Vec<PrecheckAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrecheckReport {
    pub precheck_token: String,
    pub torrent_name: String,
    pub info_hash: String,
    pub total_size_bytes: u64,
    pub piece_length: u64,
    pub trackers_count: usize,
    pub is_private: bool,
    pub tracker_warning: Option<String>,
    pub files: Vec<PrecheckFileEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FileStageState {
    Excluded,
    Queued,
    Downloading,
    Scanning,
    Clean,
    Suspicious,
    Threat,
    DeletedInQuarantine,
    Released,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MagicCheckResult {
    pub declared_extension: Option<String>,
    pub detected_mime: Option<String>,
    pub detected_kind: String,
    pub mismatch: bool,
    pub status: SecurityStatus,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticBinaryCheckResult {
    pub format: String,
    pub max_section_entropy: Option<f64>,
    pub high_entropy_packed: bool,
    pub rwx_sections: Vec<String>,
    pub suspicious_imports: Vec<String>,
    pub suspicious_indicators: Vec<String>,
    pub status: SecurityStatus,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedFileFinding {
    pub inner_path: String,
    pub size_bytes: u64,
    pub status: SecurityStatus,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveUnpackResult {
    pub is_archive_or_installer: bool,
    pub archive_format: Option<String>,
    pub encrypted_or_unreadable: bool,
    pub unpacked_files_count: usize,
    pub nested_findings: Vec<NestedFileFinding>,
    pub status: SecurityStatus,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AvCheckResult {
    pub engine: String,
    pub scanned: bool,
    pub infected: bool,
    pub signature: Option<String>,
    pub status: SecurityStatus,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YaraMatchInfo {
    pub rule_name: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YaraCheckResult {
    pub rules_evaluated: usize,
    pub matches: Vec<YaraMatchInfo>,
    pub status: SecurityStatus,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReputationCheckResult {
    pub sha256: String,
    pub online_lookup_performed: bool,
    pub malware_bazaar_hit: Option<String>,
    pub virustotal_positives: Option<u32>,
    pub virustotal_total: Option<u32>,
    pub status: SecurityStatus,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Stage1Report {
    pub overall_status: SecurityStatus,
    pub reasons: Vec<String>,
    pub magic: MagicCheckResult,
    pub static_analysis: StaticBinaryCheckResult,
    pub unpacker: ArchiveUnpackResult,
    pub clamav: AvCheckResult,
    pub yara: YaraCheckResult,
    pub reputation: ReputationCheckResult,
    pub scanned_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SandboxChangeKind {
    Created,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxFileChange {
    pub path: String,
    pub change_kind: SandboxChangeKind,
    pub persistence_suspect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxReport {
    pub backend: String,
    pub executed_command: String,
    pub timed_out: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub spawned_processes: Vec<String>,
    pub file_changes: Vec<SandboxFileChange>,
    pub network_attempts: Vec<String>,
    pub stdout_preview: String,
    pub stderr_preview: String,
    pub risk_flags: Vec<String>,
    pub status: SecurityStatus,
    pub executed_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SessionPhase {
    Precheck,
    Downloading,
    PausedOnThreat,
    PausedByUser,
    AwaitingRelease,
    Released,
    Aborted,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ThreatDecisionAction {
    AbortAndPurge,
    ExcludeFileAndContinue,
    SendToSandbox,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatPrompt {
    pub file_id: usize,
    pub file_name: String,
    pub reasons: Vec<String>,
    pub dependency_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineFileStatus {
    pub file_id: usize,
    pub display_name: String,
    pub sanitized_relative_path: Option<String>,
    pub size_bytes: u64,
    pub downloaded_bytes: u64,
    pub selected: bool,
    pub state: FileStageState,
    pub precheck_status: SecurityStatus,
    pub precheck_alerts: Vec<PrecheckAlert>,
    pub dependency_hint: Option<String>,
    pub stage1: Option<Stage1Report>,
    pub sandbox: Option<SandboxReport>,
    pub effective_status: SecurityStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadSessionSnapshot {
    pub session_id: String,
    pub torrent_name: String,
    pub info_hash: String,
    pub phase: SessionPhase,
    pub download_speed_bps: u64,
    pub downloaded_bytes: u64,
    pub total_selected_bytes: u64,
    pub active_file_id: Option<usize>,
    pub threat_prompt: Option<ThreatPrompt>,
    pub files: Vec<PipelineFileStatus>,
    pub released_to: Option<String>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseResult {
    pub target_directory: String,
    pub released_files: Vec<String>,
    pub skipped_files: Vec<String>,
    pub quarantine_purged: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReportExportFormat {
    Json,
    Markdown,
    Html,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub quarantine_dir: PathBuf,
    pub downloads_dir: PathBuf,
    pub sandbox_timeout_secs: u64,
    pub sandbox_memory_limit_mb: u64,
    pub enable_hash_reputation: bool,
    pub allow_file_cloud_upload: bool,
    pub virustotal_api_key: Option<String>,
    pub custom_yara_rules: String,
}
