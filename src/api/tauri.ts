import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppSettings,
  CreateTorrentRequest,
  CreateTorrentResultInfo,
  DownloadSessionSnapshot,
  EnvDiagnosticsReport,
  LiveSandboxState,
  MonitorLogEntry,
  MonitorSnapshot,
  MultiSessionSnapshot,
  PrecheckReport,
  ReleaseResult,
  ReportExportFormat,
  SandboxReport,
  ThreatDecisionAction,
} from "../types/models";

export const api = {
  getMonitorSnapshot: () => invoke<MonitorSnapshot>("get_monitor_snapshot"),

  clearMonitorLogs: () => invoke<MonitorSnapshot>("clear_monitor_logs"),

  runLocalFileInSandbox: (path: string) =>
    invoke<SandboxReport>("run_local_file_in_sandbox", { path }),

  takePendingLaunchInputs: () =>
    invoke<string[]>("take_pending_launch_inputs"),

  getEnvDiagnostics: () => invoke<EnvDiagnosticsReport>("get_env_diagnostics"),

  getSettings: () => invoke<AppSettings>("get_settings"),

  updateSettings: (newSettings: AppSettings) =>
    invoke<AppSettings>("update_settings", { newSettings }),

  toggleAltSpeed: () => invoke<AppSettings>("toggle_alt_speed"),

  precheckTorrentFile: (path: string) =>
    invoke<PrecheckReport>("precheck_torrent_file", { path }),

  precheckTorrentBytes: (bytes: number[]) =>
    invoke<PrecheckReport>("precheck_torrent_bytes", { bytes }),

  precheckMagnet: (magnet: string) =>
    invoke<PrecheckReport>("precheck_magnet", { magnet }),

  startQuarantineDownload: (
    precheckToken: string,
    selectedFileIds: number[],
    category?: string | null
  ) =>
    invoke<DownloadSessionSnapshot>("start_quarantine_download", {
      precheckToken,
      selectedFileIds,
      category: category ?? null,
    }),

  getSessionSnapshot: () =>
    invoke<DownloadSessionSnapshot | null>("get_session_snapshot"),

  listSessions: () => invoke<MultiSessionSnapshot>("list_sessions"),

  selectSession: (sessionId: string) =>
    invoke<MultiSessionSnapshot>("select_session", { sessionId }),

  removeSession: (sessionId: string, purgeQuarantine: boolean) =>
    invoke<MultiSessionSnapshot>("remove_session", {
      sessionId,
      purgeQuarantine,
    }),

  addCategory: (category: string) =>
    invoke<string[]>("add_category", { category }),

  setSessionCategory: (sessionId: string, category: string) =>
    invoke<DownloadSessionSnapshot>("set_session_category", {
      sessionId,
      category,
    }),

  setSessionTags: (sessionId: string, tags: string[]) =>
    invoke<DownloadSessionSnapshot>("set_session_tags", { sessionId, tags }),

  moveQueuePosition: (
    sessionId: string,
    direction: "up" | "down" | "top" | "bottom"
  ) =>
    invoke<MultiSessionSnapshot>("move_queue_position", {
      sessionId,
      direction,
    }),

  setSessionSpeedLimit: (sessionId: string, limitKbps: number) =>
    invoke<DownloadSessionSnapshot>("set_session_speed_limit", {
      sessionId,
      limitKbps,
    }),

  addTracker: (sessionId: string, trackerUrl: string) =>
    invoke<DownloadSessionSnapshot>("add_tracker", { sessionId, trackerUrl }),

  removeTracker: (sessionId: string, trackerUrl: string) =>
    invoke<DownloadSessionSnapshot>("remove_tracker", {
      sessionId,
      trackerUrl,
    }),

  setDownloadPaused: (paused: boolean, sessionId?: string | null) =>
    invoke<DownloadSessionSnapshot>("set_download_paused", {
      paused,
      sessionId: sessionId ?? null,
    }),

  resolveThreatDecision: (
    action: ThreatDecisionAction,
    sessionId?: string | null
  ) =>
    invoke<DownloadSessionSnapshot>("resolve_threat_decision", {
      action,
      sessionId: sessionId ?? null,
    }),

  emergencyAbortAndPurge: (sessionId?: string | null) =>
    invoke<DownloadSessionSnapshot>("emergency_abort_and_purge", {
      sessionId: sessionId ?? null,
    }),

  runFileInSandbox: (fileId: number, sessionId?: string | null) =>
    invoke<SandboxReport>("run_file_in_sandbox", {
      fileId,
      sessionId: sessionId ?? null,
    }),

  releaseVerifiedFiles: (
    approvedYellowFileIds: number[],
    sessionId?: string | null
  ) =>
    invoke<ReleaseResult>("release_verified_files", {
      approvedYellowFileIds,
      sessionId: sessionId ?? null,
    }),

  exportReport: (
    format: ReportExportFormat,
    destinationPath?: string | null,
    sessionId?: string | null
  ) =>
    invoke<string>("export_report", {
      format,
      destinationPath: destinationPath ?? null,
      sessionId: sessionId ?? null,
    }),

  createTorrent: (request: CreateTorrentRequest) =>
    invoke<CreateTorrentResultInfo>("create_torrent", { request }),

  onSessionSnapshot: (
    handler: (snapshot: DownloadSessionSnapshot) => void
  ): Promise<UnlistenFn> =>
    listen<DownloadSessionSnapshot>("pipeline://snapshot", (event) => {
      handler(event.payload);
    }),

  onSessionsSnapshot: (
    handler: (multi: MultiSessionSnapshot) => void
  ): Promise<UnlistenFn> =>
    listen<MultiSessionSnapshot>("pipeline://sessions", (event) => {
      handler(event.payload);
    }),

  onMonitorLog: (
    handler: (entry: MonitorLogEntry) => void
  ): Promise<UnlistenFn> =>
    listen<MonitorLogEntry>("monitor://log", (event) => {
      handler(event.payload);
    }),

  onMonitorSandbox: (
    handler: (sandbox: LiveSandboxState) => void
  ): Promise<UnlistenFn> =>
    listen<LiveSandboxState>("monitor://sandbox", (event) => {
      handler(event.payload);
    }),
};

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 Б";
  const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  const idx = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1
  );
  const val = bytes / Math.pow(1024, idx);
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function formatEta(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds <= 0) return "∞";
  if (seconds < 60) return `${Math.round(seconds)}с`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  if (m < 60) return `${m}м ${s}с`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  if (h < 24) return `${h}ч ${rm}м`;
  const d = Math.floor(h / 24);
  return `${d}д ${h % 24}ч`;
}
