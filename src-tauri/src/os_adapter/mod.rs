pub mod linux;
pub mod windows;

use crate::models::{AppSettings, AvCheckResult, EnvDiagnosticItem, EnvDiagnosticsReport, SandboxReport};
use crate::monitor::MonitorLogBus;
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Cross-platform abstraction for isolated per-session quarantine storage.
/// Linux uses 0700/0600 permissions + O_NOFOLLOW; Windows uses FILE_FLAG_OPEN_REPARSE_POINT + MOTW + restricted ACLs.
pub trait QuarantineBackend: Send + Sync {
    fn create_session(&self, root_dir: &Path, session_id: &str) -> Result<PathBuf>;
    fn allocate_file_blob(&self, session_dir: &Path, file_id: usize, length: u64) -> Result<PathBuf>;
    fn pread_blob(&self, session_dir: &Path, file_id: usize, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn pwrite_blob(&self, session_dir: &Path, file_id: usize, offset: u64, data: &[u8]) -> Result<()>;
    fn blob_path(&self, session_dir: &Path, file_id: usize) -> PathBuf;
    fn delete_blob(&self, session_dir: &Path, file_id: usize) -> Result<()>;
    fn release_file(
        &self,
        session_dir: &Path,
        file_id: usize,
        release_root: &Path,
        relative_target: &Path,
    ) -> Result<PathBuf>;
    fn purge_session(&self, session_dir: &Path) -> Result<()>;
}

/// Cross-platform abstraction for local signature antivirus engine.
/// Linux: ClamAV (`clamdscan` / `clamscan`). Windows: Microsoft Defender (`MpCmdRun.exe`) with ClamAV fallback.
pub trait AvScanner: Send + Sync {
    fn engine_name(&self) -> &'static str;
    fn health_check(&self) -> EnvDiagnosticItem;
    fn scan_file(&self, path: &Path) -> Result<AvCheckResult>;
}

/// Cross-platform abstraction for Stage 2 dynamic behavioral sandbox.
/// Linux: bubblewrap (`bwrap`) + optional Wine. Windows: Isolated Profile Sandbox + tree-kill timeout.
pub trait SandboxBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn run_file(
        &self,
        file_path: &Path,
        original_file_name: &str,
        settings: &AppSettings,
    ) -> Result<SandboxReport>;

    fn run_file_with_monitor(
        &self,
        file_path: &Path,
        original_file_name: &str,
        settings: &AppSettings,
        _monitor: Option<Arc<MonitorLogBus>>,
        _session_id: Option<String>,
        _file_id: Option<usize>,
    ) -> Result<SandboxReport> {
        self.run_file(file_path, original_file_name, settings)
    }
}

pub fn find_executable(name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        windows::find_windows_executable(name)
    }
    #[cfg(not(windows))]
    {
        linux::find_executable(name)
    }
}

pub fn probe_environment(settings: &AppSettings) -> EnvDiagnosticsReport {
    #[cfg(windows)]
    {
        windows::probe_windows_environment(settings)
    }
    #[cfg(not(windows))]
    {
        linux::probe_linux_environment(settings)
    }
}
