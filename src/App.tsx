import { useCallback, useEffect, useState } from "react";
import { api } from "./api/tauri";
import type {
  AppSettings,
  DownloadSessionSnapshot,
  EnvDiagnosticsReport,
  PrecheckReport,
  ReleaseResult,
  ReportExportFormat,
  ThreatDecisionAction,
} from "./types/models";
import { EnvDiagnosticsPanel } from "./components/EnvDiagnosticsPanel";
import { PrecheckPanel } from "./components/PrecheckPanel";
import { DownloadScanMonitor } from "./components/DownloadScanMonitor";
import { FileReportCards } from "./components/FileReportCards";
import { ReleaseSummaryPanel } from "./components/ReleaseSummaryPanel";
import { SettingsView } from "./components/SettingsView";
import {
  FolderIcon,
  SettingsIcon,
  ShieldIcon,
  TerminalIcon,
} from "./components/Icons";

type TabKey = "overview" | "pipeline" | "reports" | "release" | "settings";

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>("overview");
  const [diagnostics, setDiagnostics] = useState<EnvDiagnosticsReport | null>(
    null
  );
  const [diagLoading, setDiagLoading] = useState(false);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [precheck, setPrecheck] = useState<PrecheckReport | null>(null);
  const [snapshot, setSnapshot] = useState<DownloadSessionSnapshot | null>(null);
  const [lastRelease, setLastRelease] = useState<ReleaseResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [sandboxBusyFileId, setSandboxBusyFileId] = useState<number | null>(
    null
  );
  const [uiError, setUiError] = useState<string | null>(null);

  const refreshDiagnostics = useCallback(async () => {
    setDiagLoading(true);
    try {
      const rep = await api.getEnvDiagnostics();
      setDiagnostics(rep);
    } catch (err) {
      setUiError(`Не удалось выполнить диагностику окружения: ${String(err)}`);
    } finally {
      setDiagLoading(false);
    }
  }, []);

  useEffect(() => {
    let unlisten: (() => void) | undefined;

    const bootstrap = async () => {
      void refreshDiagnostics();
      try {
        const [cfg, existingSnap] = await Promise.all([
          api.getSettings(),
          api.getSessionSnapshot(),
        ]);
        setSettings(cfg);
        if (existingSnap) {
          setSnapshot(existingSnap);
          if (
            existingSnap.phase === "pausedOnThreat" ||
            existingSnap.phase === "downloading"
          ) {
            setActiveTab("pipeline");
          }
        }
      } catch (err) {
        setUiError(String(err));
      }

      unlisten = await api.onSessionSnapshot((updated) => {
        setSnapshot(updated);
      });
    };

    void bootstrap();
    return () => {
      if (unlisten) unlisten();
    };
  }, [refreshDiagnostics]);

  const runAction = async (fn: () => Promise<void>) => {
    setBusy(true);
    setUiError(null);
    try {
      await fn();
    } catch (err) {
      setUiError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleOpenTorrentPath = (path: string) =>
    runAction(async () => {
      const rep = await api.precheckTorrentFile(path);
      setPrecheck(rep);
      setLastRelease(null);
    });

  const handleOpenTorrentBytes = (bytes: number[]) =>
    runAction(async () => {
      const rep = await api.precheckTorrentBytes(bytes);
      setPrecheck(rep);
      setLastRelease(null);
    });

  const handleResolveMagnet = (magnet: string) =>
    runAction(async () => {
      const rep = await api.precheckMagnet(magnet);
      setPrecheck(rep);
      setLastRelease(null);
    });

  const handleStartDownload = (token: string, selectedFileIds: number[]) =>
    runAction(async () => {
      const snap = await api.startQuarantineDownload(token, selectedFileIds);
      setSnapshot(snap);
      setLastRelease(null);
      setActiveTab("pipeline");
    });

  const handleTogglePause = (paused: boolean) =>
    runAction(async () => {
      const snap = await api.setDownloadPaused(paused);
      setSnapshot(snap);
    });

  const handleEmergencyAbort = () =>
    runAction(async () => {
      const snap = await api.emergencyAbortAndPurge();
      setSnapshot(snap);
    });

  const handleThreatDecision = (action: ThreatDecisionAction) =>
    runAction(async () => {
      const snap = await api.resolveThreatDecision(action);
      setSnapshot(snap);
      if (action === "sendToSandbox") {
        setActiveTab("reports");
      }
    });

  const handleRunSandbox = async (fileId: number) => {
    setSandboxBusyFileId(fileId);
    setUiError(null);
    try {
      await api.runFileInSandbox(fileId);
      const updated = await api.getSessionSnapshot();
      if (updated) setSnapshot(updated);
    } catch (err) {
      setUiError(`Ошибка песочницы: ${String(err)}`);
    } finally {
      setSandboxBusyFileId(null);
    }
  };

  const handleRelease = (approvedYellowIds: number[]) =>
    runAction(async () => {
      const res = await api.releaseVerifiedFiles(approvedYellowIds);
      setLastRelease(res);
      const updated = await api.getSessionSnapshot();
      if (updated) setSnapshot(updated);
    });

  const handleExport = (
    format: ReportExportFormat,
    destinationPath?: string | null
  ) => api.exportReport(format, destinationPath);

  const handleSaveSettings = async (updated: AppSettings) => {
    const saved = await api.updateSettings(updated);
    setSettings(saved);
    void refreshDiagnostics();
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <ShieldIcon size={28} color="#10b981" />
          <div>
            <div className="brand-title">SaveTorrent <span className="badge badge-neutral" style={{ marginLeft: "0.35rem", fontSize: "0.72rem" }}>beta 0.1.2</span></div>
            <div className="brand-sub">
              Карантинный BitTorrent-менеджер с двухэтапной проверкой (Linux + Wine/Proton Threat Model)
            </div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Разделы SaveTorrent">
          <button
            type="button"
            className={`nav-tab ${activeTab === "overview" ? "active" : ""}`}
            onClick={() => setActiveTab("overview")}
          >
            <FolderIcon size={16} />
            Диагностика и Pre-check
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "pipeline" ? "active" : ""}`}
            onClick={() => setActiveTab("pipeline")}
          >
            <ShieldIcon size={16} />
            Монитор карантина
            {snapshot?.phase === "pausedOnThreat" && (
              <span className="badge badge-red">УГРОЗА</span>
            )}
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "reports" ? "active" : ""}`}
            onClick={() => setActiveTab("reports")}
          >
            <TerminalIcon size={16} />
            Отчёт и песочница
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "release" ? "active" : ""}`}
            onClick={() => setActiveTab("release")}
          >
            Выдача в «Загрузки»
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "settings" ? "active" : ""}`}
            onClick={() => setActiveTab("settings")}
          >
            <SettingsIcon size={16} />
            Настройки
          </button>
        </nav>
      </header>

      <main className="main-content">
        {uiError && (
          <div className="threat-banner" role="alert">
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
              }}
            >
              <span>{uiError}</span>
              <button
                type="button"
                className="btn"
                onClick={() => setUiError(null)}
              >
                Закрыть
              </button>
            </div>
          </div>
        )}

        {activeTab === "overview" && (
          <>
            <PrecheckPanel
              precheck={precheck}
              busy={busy}
              onOpenTorrentPath={handleOpenTorrentPath}
              onOpenTorrentBytes={handleOpenTorrentBytes}
              onResolveMagnet={handleResolveMagnet}
              onStartDownload={handleStartDownload}
            />
            <EnvDiagnosticsPanel
              report={diagnostics}
              loading={diagLoading}
              onRefresh={() => void refreshDiagnostics()}
            />
          </>
        )}

        {activeTab === "pipeline" &&
          (snapshot ? (
            <DownloadScanMonitor
              snapshot={snapshot}
              busy={busy}
              onTogglePause={handleTogglePause}
              onEmergencyAbort={handleEmergencyAbort}
              onThreatDecision={handleThreatDecision}
            />
          ) : (
            <section className="panel">
              Активной загрузки в карантин пока нет. Откройте{" "}
              <code>.torrent</code> или magnet-ссылку во вкладке «Диагностика и
              Pre-check».
            </section>
          ))}

        {activeTab === "reports" &&
          (snapshot ? (
            <FileReportCards
              snapshot={snapshot}
              sandboxBusyFileId={sandboxBusyFileId}
              onRunSandbox={handleRunSandbox}
            />
          ) : (
            <section className="panel">
              Детальный отчёт по файлам появится после запуска загрузки раздачи в
              карантин.
            </section>
          ))}

        {activeTab === "release" &&
          (snapshot ? (
            <ReleaseSummaryPanel
              snapshot={snapshot}
              busy={busy}
              lastRelease={lastRelease}
              onRelease={handleRelease}
              onExport={handleExport}
            />
          ) : (
            <section className="panel">
              Нет проверенных файлов для выдачи в «Загрузки».
            </section>
          ))}

        {activeTab === "settings" && settings && (
          <SettingsView settings={settings} onSave={handleSaveSettings} />
        )}
      </main>
    </div>
  );
}
