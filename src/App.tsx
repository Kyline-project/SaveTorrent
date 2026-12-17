import { useCallback, useEffect, useState } from "react";
import { api, formatBytes } from "./api/tauri";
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

const TAB_TITLES: Record<TabKey, string> = {
  overview: "Загрузка и предварительная проверка (Pre-check)",
  pipeline: "Очередь карантина и автоскан",
  reports: "Инспектор файлов и песочница (bwrap)",
  release: "Выдача в «Загрузки» и экспорт",
  settings: "Настройки",
};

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

  const clamItem = diagnostics?.items.find((i) => i.id === "clamav");
  const bwrapItem = diagnostics?.items.find((i) => i.id === "bwrap");
  const wineItem = diagnostics?.items.find((i) => i.id === "wine");

  return (
    <div className="desktop-shell">
      <div className="desktop-body">
        <aside className="sidebar" aria-label="Навигация SaveTorrent">
          <div className="sidebar-brand">
            <ShieldIcon size={24} color="#3fb950" />
            <div>
              <div className="sidebar-brand-name">SaveTorrent</div>
              <div className="sidebar-brand-ver">beta 0.1.2 · linux</div>
            </div>
          </div>

          <nav className="sidebar-nav">
            <div className="sidebar-section-label">Конвейер</div>
            <button
              type="button"
              className={`nav-item ${activeTab === "overview" ? "active" : ""}`}
              onClick={() => setActiveTab("overview")}
            >
              <span className="nav-item-left">
                <FolderIcon size={15} />
                <span>Pre-check и среда</span>
              </span>
            </button>

            <button
              type="button"
              className={`nav-item ${activeTab === "pipeline" ? "active" : ""}`}
              onClick={() => setActiveTab("pipeline")}
            >
              <span className="nav-item-left">
                <ShieldIcon size={15} />
                <span>Карантин</span>
              </span>
              {snapshot?.phase === "pausedOnThreat" && (
                <span className="dot dot-red" title="Обнаружена угроза" />
              )}
            </button>

            <button
              type="button"
              className={`nav-item ${activeTab === "reports" ? "active" : ""}`}
              onClick={() => setActiveTab("reports")}
            >
              <span className="nav-item-left">
                <TerminalIcon size={15} />
                <span>Отчёт и bwrap</span>
              </span>
              {snapshot && (
                <span className="mono tabular" style={{ fontSize: "11px", color: "var(--text-muted)" }}>
                  {snapshot.files.length}
                </span>
              )}
            </button>

            <button
              type="button"
              className={`nav-item ${activeTab === "release" ? "active" : ""}`}
              onClick={() => setActiveTab("release")}
            >
              <span className="nav-item-left">
                <FolderIcon size={15} />
                <span>Выдача в «Загрузки»</span>
              </span>
            </button>

            <div className="nav-divider" />
            <div className="sidebar-section-label">Система</div>

            <button
              type="button"
              className={`nav-item ${activeTab === "settings" ? "active" : ""}`}
              onClick={() => setActiveTab("settings")}
            >
              <span className="nav-item-left">
                <SettingsIcon size={15} />
                <span>Настройки</span>
              </span>
            </button>
          </nav>

          <div className="sidebar-footer">
            <div className="sidebar-footer-title">Движки защиты</div>
            <div className="env-mini-list">
              <div className="env-mini-row">
                <span>ClamAV</span>
                <span className={`dot ${clamItem?.available ? "dot-green" : "dot-yellow"}`} />
              </div>
              <div className="env-mini-row">
                <span>bubblewrap</span>
                <span className={`dot ${bwrapItem?.available ? "dot-green" : "dot-yellow"}`} />
              </div>
              <div className="env-mini-row">
                <span>Wine (PE/MSI)</span>
                <span className={`dot ${wineItem?.available ? "dot-green" : "dot-neutral"}`} />
              </div>
            </div>
          </div>
        </aside>

        <div className="workspace">
          <header className="toolbar">
            <div className="toolbar-left">
              <h1 className="toolbar-title">{TAB_TITLES[activeTab]}</h1>
              {snapshot && (
                <span className="toolbar-meta mono">
                  · {snapshot.torrentName} ({snapshot.infoHash.slice(0, 10)})
                </span>
              )}
            </div>
            <div className="toolbar-actions">
              {snapshot?.phase === "pausedOnThreat" && (
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => setActiveTab("pipeline")}
                >
                  Угроза: требуется решение
                </button>
              )}
            </div>
          </header>

          {uiError && (
            <div style={{ padding: "10px 16px 0" }}>
              <div className="notice-bar notice-danger" role="alert" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px" }}>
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

          {activeTab === "reports" && snapshot ? (
            <div className="workspace-split-host">
              <FileReportCards
                snapshot={snapshot}
                sandboxBusyFileId={sandboxBusyFileId}
                onRunSandbox={handleRunSandbox}
              />
            </div>
          ) : (
            <main className="workspace-scroll">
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
                  <section className="surface">
                    <div className="empty-state">
                      Нет активной загрузки. Откройте <code>.torrent</code> или magnet-ссылку в разделе «Pre-check и среда».
                    </div>
                  </section>
                ))}

              {activeTab === "reports" && !snapshot && (
                <section className="surface">
                  <div className="empty-state">
                    Инспектор файлов и песочница станут доступны после старта загрузки в карантин.
                  </div>
                </section>
              )}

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
                  <section className="surface">
                    <div className="empty-state">
                      Нет проверенных файлов для выдачи в «Загрузки».
                    </div>
                  </section>
                ))}

              {activeTab === "settings" && settings && (
                <SettingsView settings={settings} onSave={handleSaveSettings} />
              )}
            </main>
          )}
        </div>
      </div>

      <footer className="statusbar mono tabular">
        <div className="statusbar-group">
          <span className="statusbar-item">
            <span className="dot dot-green" />
            Карантин: 0600 (no-exec)
          </span>
          <span className="statusbar-item">Песочница: --unshare-net</span>
          <span className="statusbar-item">Загрузка файлов в облако: выкл</span>
        </div>
        <div className="statusbar-group">
          {snapshot ? (
            <span>
              {formatBytes(snapshot.downloadSpeedBps)}/с · {formatBytes(snapshot.downloadedBytes)} / {formatBytes(snapshot.totalSelectedBytes)}
            </span>
          ) : (
            <span>Ожидание раздачи</span>
          )}
        </div>
      </footer>
    </div>
  );
}
