import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppSettings,
  DownloadSessionSnapshot,
  EnvDiagnosticsReport,
  PrecheckReport,
  ReleaseResult,
  ReportExportFormat,
  SandboxReport,
  ThreatDecisionAction,
} from "../types/models";

export const api = {
  getEnvDiagnostics: () => invoke<EnvDiagnosticsReport>("get_env_diagnostics"),

  getSettings: () => invoke<AppSettings>("get_settings"),

  updateSettings: (newSettings: AppSettings) =>
    invoke<AppSettings>("update_settings", { newSettings }),

  precheckTorrentFile: (path: string) =>
    invoke<PrecheckReport>("precheck_torrent_file", { path }),

  precheckTorrentBytes: (bytes: number[]) =>
    invoke<PrecheckReport>("precheck_torrent_bytes", { bytes }),

  precheckMagnet: (magnet: string) =>
    invoke<PrecheckReport>("precheck_magnet", { magnet }),

  startQuarantineDownload: (precheckToken: string, selectedFileIds: number[]) =>
    invoke<DownloadSessionSnapshot>("start_quarantine_download", {
      precheckToken,
      selectedFileIds,
    }),

  getSessionSnapshot: () =>
    invoke<DownloadSessionSnapshot | null>("get_session_snapshot"),

  setDownloadPaused: (paused: boolean) =>
    invoke<DownloadSessionSnapshot>("set_download_paused", { paused }),

  resolveThreatDecision: (action: ThreatDecisionAction) =>
    invoke<DownloadSessionSnapshot>("resolve_threat_decision", { action }),

  emergencyAbortAndPurge: () =>
    invoke<DownloadSessionSnapshot>("emergency_abort_and_purge"),

  runFileInSandbox: (fileId: number) =>
    invoke<SandboxReport>("run_file_in_sandbox", { fileId }),

  releaseVerifiedFiles: (approvedYellowFileIds: number[]) =>
    invoke<ReleaseResult>("release_verified_files", { approvedYellowFileIds }),

  exportReport: (format: ReportExportFormat, destinationPath?: string | null) =>
    invoke<string>("export_report", {
      format,
      destinationPath: destinationPath ?? null,
    }),

  onSessionSnapshot: (
    handler: (snapshot: DownloadSessionSnapshot) => void
  ): Promise<UnlistenFn> =>
    listen<DownloadSessionSnapshot>("pipeline://snapshot", (event) => {
      handler(event.payload);
    }),
};

export function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 Б";
  const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  const idx = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1
  );
  const val = bytes / Math.pow(1024, idx);
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}
