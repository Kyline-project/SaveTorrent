export type SecurityStatus = "green" | "yellow" | "red";

export type DiagnosticStatus = "ready" | "degraded" | "missing" | "optional";

export interface EnvDiagnosticItem {
  id: string;
  name: string;
  available: boolean;
  status: DiagnosticStatus;
  versionOrDetail: string;
  installHint: string | null;
}

export interface EnvDiagnosticsReport {
  osName: string;
  arch: string;
  allCriticalReady: boolean;
  items: EnvDiagnosticItem[];
}

export type PrecheckAlertKind =
  | "dangerousExtension"
  | "doubleExtension"
  | "unicodeRtlOrSpoof"
  | "sizeAnomaly"
  | "unsafePath";

export interface PrecheckAlert {
  kind: PrecheckAlertKind;
  status: SecurityStatus;
  message: string;
}

export interface PrecheckFileEntry {
  fileId: number;
  rawPath: string;
  sanitizedRelativePath: string | null;
  displayName: string;
  sizeBytes: number;
  extension: string | null;
  precheckStatus: SecurityStatus;
  recommendedSelected: boolean;
  dependencyHint: string | null;
  alerts: PrecheckAlert[];
}

export interface PrecheckReport {
  precheckToken: string;
  torrentName: string;
  infoHash: string;
  totalSizeBytes: number;
  pieceLength: number;
  trackersCount: number;
  trackers?: string[];
  isPrivate: boolean;
  trackerWarning: string | null;
  files: PrecheckFileEntry[];
}

export type FileStageState =
  | "excluded"
  | "queued"
  | "downloading"
  | "scanning"
  | "clean"
  | "suspicious"
  | "threat"
  | "deletedInQuarantine"
  | "released";

export interface MagicCheckResult {
  declaredExtension: string | null;
  detectedMime: string | null;
  detectedKind: string;
  mismatch: boolean;
  status: SecurityStatus;
  summary: string;
}

export interface StaticBinaryCheckResult {
  format: string;
  maxSectionEntropy: number | null;
  highEntropyPacked: boolean;
  rwxSections: string[];
  suspiciousImports: string[];
  suspiciousIndicators: string[];
  status: SecurityStatus;
  summary: string;
}

export interface NestedFileFinding {
  innerPath: string;
  sizeBytes: number;
  status: SecurityStatus;
  reasons: string[];
}

export interface ArchiveUnpackResult {
  isArchiveOrInstaller: boolean;
  archiveFormat: string | null;
  encryptedOrUnreadable: boolean;
  unpackedFilesCount: number;
  nestedFindings: NestedFileFinding[];
  status: SecurityStatus;
  summary: string;
}

export interface AvCheckResult {
  engine: string;
  scanned: boolean;
  infected: boolean;
  signature: string | null;
  status: SecurityStatus;
  summary: string;
}

export interface YaraMatchInfo {
  ruleName: string;
  severity: string;
  description: string;
}

export interface YaraCheckResult {
  rulesEvaluated: number;
  matches: YaraMatchInfo[];
  status: SecurityStatus;
  summary: string;
}

export interface ReputationCheckResult {
  sha256: string;
  onlineLookupPerformed: boolean;
  malwareBazaarHit: string | null;
  virustotalPositives: number | null;
  virustotalTotal: number | null;
  status: SecurityStatus;
  summary: string;
}

export interface Stage1Report {
  overallStatus: SecurityStatus;
  reasons: string[];
  magic: MagicCheckResult;
  staticAnalysis: StaticBinaryCheckResult;
  unpacker: ArchiveUnpackResult;
  clamav: AvCheckResult;
  yara: YaraCheckResult;
  reputation: ReputationCheckResult;
  scannedAt: string;
}

export type SandboxChangeKind = "created" | "modified" | "deleted";

export interface SandboxFileChange {
  path: string;
  changeKind: SandboxChangeKind;
  persistenceSuspect: boolean;
}

export interface SandboxReport {
  backend: string;
  executedCommand: string;
  timedOut: boolean;
  exitCode: number | null;
  durationMs: number;
  spawnedProcesses: string[];
  fileChanges: SandboxFileChange[];
  networkAttempts: string[];
  stdoutPreview: string;
  stderrPreview: string;
  riskFlags: string[];
  status: SecurityStatus;
  executedAt: string;
}

export type SessionPhase =
  | "precheck"
  | "downloading"
  | "pausedOnThreat"
  | "pausedByUser"
  | "awaitingRelease"
  | "released"
  | "aborted"
  | "error";

export type ThreatDecisionAction =
  | "abortAndPurge"
  | "excludeFileAndContinue"
  | "sendToSandbox";

export interface ThreatPrompt {
  fileId: number;
  fileName: string;
  reasons: string[];
  dependencyWarning: string | null;
}

export interface PipelineFileStatus {
  fileId: number;
  displayName: string;
  sanitizedRelativePath: string | null;
  sizeBytes: number;
  downloadedBytes: number;
  selected: boolean;
  state: FileStageState;
  precheckStatus: SecurityStatus;
  precheckAlerts: PrecheckAlert[];
  dependencyHint: string | null;
  stage1: Stage1Report | null;
  sandbox: SandboxReport | null;
  effectiveStatus: SecurityStatus;
}

export interface TrackerEntry {
  url: string;
  tier: number;
  status: string;
  message: string;
}

export interface PeerEntry {
  address: string;
  client: string;
  state: string;
  connKind: string;
  downloadedBytes: number;
}

export interface SpeedSample {
  timestampMs: number;
  downloadBps: number;
}

export interface DownloadSessionSnapshot {
  sessionId: string;
  torrentName: string;
  infoHash: string;
  phase: SessionPhase;
  downloadSpeedBps: number;
  downloadedBytes: number;
  totalSelectedBytes: number;
  activeFileId: number | null;
  threatPrompt: ThreatPrompt | null;
  files: PipelineFileStatus[];
  releasedTo: string | null;
  errorMessage: string | null;
  category?: string;
  tags?: string[];
  addedAt?: string;
  etaSeconds?: number | null;
  queuePosition?: number;
  downloadLimitKbps?: number;
  peersConnected?: number;
  peersTotal?: number;
  trackers?: TrackerEntry[];
  peers?: PeerEntry[];
  speedHistory?: SpeedSample[];
  pieceLength?: number;
  isPrivate?: boolean;
}

export interface MultiSessionSnapshot {
  sessions: DownloadSessionSnapshot[];
  activeSessionId: string | null;
  globalDownloadBps: number;
  altSpeedEnabled: boolean;
  effectiveLimitKbps: number;
  categories: string[];
}

export type PipelineStage = "system" | "stage0" | "stage1" | "stage2" | "stage3";

export type MonitorLogLevel = "info" | "ok" | "warn" | "threat" | "stream";

export interface MonitorLogEntry {
  id: number;
  timestamp: string;
  stage: PipelineStage;
  substage: string;
  level: MonitorLogLevel;
  sessionId: string | null;
  fileName: string | null;
  message: string;
}

export interface LiveSandboxState {
  running: boolean;
  sessionId: string | null;
  fileId: number | null;
  fileName: string | null;
  backend: string;
  runnerCommand: string | null;
  isolationFlags: string[];
  startedAt: string | null;
  durationMs: number;
  exitCode: number | null;
  timedOut: boolean;
  status: SecurityStatus | null;
  spawnedProcesses: string[];
  fileChanges: SandboxFileChange[];
  networkAttempts: string[];
  riskFlags: string[];
}

export interface MonitorSnapshot {
  logs: MonitorLogEntry[];
  sandbox: LiveSandboxState;
}

export interface CreateTorrentRequest {
  sourcePath: string;
  outputPath: string;
  name: string | null;
  trackers: string[];
  pieceLengthKb: number | null;
}

export interface CreateTorrentResultInfo {
  outputPath: string;
  infoHash: string;
  totalSizeBytes: number;
  filesCount: number;
}

export interface ReleaseResult {
  targetDirectory: string;
  releasedFiles: string[];
  skippedFiles: string[];
  quarantinePurged: boolean;
}

export type ReportExportFormat = "json" | "markdown" | "html";

export interface AppSettings {
  quarantineDir: string;
  downloadsDir: string;
  sandboxTimeoutSecs: number;
  sandboxMemoryLimitMb: number;
  enableHashReputation: boolean;
  allowFileCloudUpload: boolean;
  virustotalApiKey: string | null;
  customYaraRules: string;
  downloadLimitKbps?: number;
  altDownloadLimitKbps?: number;
  altSpeedEnabled?: boolean;
  enableDht?: boolean;
  enableLsd?: boolean;
  enableUpnp?: boolean;
  listenPort?: number;
  maxPeersPerTorrent?: number;
  proxyUrl?: string | null;
}
