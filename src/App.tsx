import React, { useEffect, useMemo, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { api, formatBytes, formatEta } from "./api/tauri";
import type {
  AppSettings,
  DownloadSessionSnapshot,
  EnvDiagnosticsReport,
  MonitorSnapshot,
  MultiSessionSnapshot,
  PipelineStage,
  PrecheckReport,
  ReleaseResult,
  ReportExportFormat,
  SessionPhase,
  ThreatDecisionAction,
} from "./types/models";
import { EnvDiagnosticsPanel } from "./components/EnvDiagnosticsPanel";
import {
  EnvironmentMonitor,
  type StageFilter,
} from "./components/EnvironmentMonitor";
import { PrecheckPanel } from "./components/PrecheckPanel";
import { SettingsView } from "./components/SettingsView";
import {
  TorrentInspector,
  type InspectorTab,
} from "./components/TorrentInspector";
import { CreateTorrentModal } from "./components/CreateTorrentModal";
import {
  SettingsIcon,
  ShieldIcon,
  TerminalIcon,
} from "./components/Icons";

type WorkspaceView = "transfers" | "monitor" | "environment" | "settings";
type StatusFilter =
  | "all"
  | "downloading"
  | "scanning"
  | "threat"
  | "awaitingRelease"
  | "paused"
  | "completed";

const PHASE_LABEL: Record<SessionPhase, string> = {
  precheck: "Pre-check",
  downloading: "Загрузка",
  pausedOnThreat: "Угроза · Пауза",
  pausedByUser: "Пауза",
  awaitingRelease: "Ожидает выдачи",
  released: "Выпущено",
  aborted: "Очищено",
  error: "Ошибка",
};

function matchesStatusFilter(
  s: DownloadSessionSnapshot,
  filter: StatusFilter
): boolean {
  switch (filter) {
    case "all":
      return true;
    case "downloading":
      return s.phase === "downloading";
    case "scanning":
      return s.files.some((f) => f.state === "scanning");
    case "threat":
      return (
        s.phase === "pausedOnThreat" ||
        s.files.some((f) => f.state === "threat")
      );
    case "awaitingRelease":
      return s.phase === "awaitingRelease";
    case "paused":
      return s.phase === "pausedByUser";
    case "completed":
      return s.phase === "released" || s.phase === "aborted";
  }
}

function sessionSecurityBadge(s: DownloadSessionSnapshot): {
  label: string;
  cls: string;
} {
  if (
    s.phase === "pausedOnThreat" ||
    s.files.some((f) => f.state === "threat" || f.effectiveStatus === "red")
  ) {
    return { label: "Угроза", cls: "pill pill-red" };
  }
  if (
    s.files.some((f) => f.state === "suspicious" || f.effectiveStatus === "yellow")
  ) {
    return { label: "Внимание", cls: "pill pill-yellow" };
  }
  if (s.phase === "released") {
    return { label: "Чисто", cls: "pill pill-green" };
  }
  return { label: "Карантин", cls: "pill pill-neutral" };
}

export function App() {
  const [view, setView] = useState<WorkspaceView>("transfers");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [categoryFilter, setCategoryFilter] = useState<string>("__all__");
  const [tagFilter, setTagFilter] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("general");

  const [diagnostics, setDiagnostics] = useState<EnvDiagnosticsReport | null>(
    null
  );
  const [diagLoading, setDiagLoading] = useState(false);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [precheck, setPrecheck] = useState<PrecheckReport | null>(null);
  const [precheckOpen, setPrecheckOpen] = useState(false);
  const [precheckCategory, setPrecheckCategory] = useState("");
  const [multi, setMulti] = useState<MultiSessionSnapshot>({
    sessions: [],
    activeSessionId: null,
    globalDownloadBps: 0,
    altSpeedEnabled: false,
    effectiveLimitKbps: 0,
    categories: ["Игры", "Фильмы", "Софт", "Документы"],
  });
  const [lastRelease, setLastRelease] = useState<ReleaseResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [sandboxBusyFileId, setSandboxBusyFileId] = useState<number | null>(
    null
  );
  const [uiError, setUiError] = useState<string | null>(null);
  const [showCreator, setShowCreator] = useState(false);
  const [newCategoryName, setNewCategoryName] = useState("");
  const [addingCategory, setAddingCategory] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [monitorStageFilter, setMonitorStageFilter] =
    useState<StageFilter>("all");
  const [monitor, setMonitor] = useState<MonitorSnapshot>({
    logs: [],
    sandbox: {
      running: false,
      sessionId: null,
      fileId: null,
      fileName: null,
      backend: "Linux bubblewrap (bwrap)",
      runnerCommand: null,
      isolationFlags: [
        "--unshare-all",
        "--unshare-net",
        "--ro-bind /work",
        "tmpfs /tmp,/var,/run",
        "FD-9 telemetry",
      ],
      startedAt: null,
      durationMs: 0,
      exitCode: null,
      timedOut: false,
      status: null,
      spawnedProcesses: [],
      fileChanges: [],
      networkAttempts: [],
      riskFlags: [],
    },
  });

  const selectedSession: DownloadSessionSnapshot | null = useMemo(() => {
    if (multi.sessions.length === 0) return null;
    if (multi.activeSessionId) {
      const found = multi.sessions.find(
        (s) => s.sessionId === multi.activeSessionId
      );
      if (found) return found;
    }
    return multi.sessions[0] ?? null;
  }, [multi]);

  const allTags = useMemo(() => {
    const set = new Set<string>();
    for (const s of multi.sessions) {
      for (const t of s.tags ?? []) set.add(t);
    }
    return Array.from(set).sort();
  }, [multi.sessions]);

  const filteredSessions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return multi.sessions.filter((s) => {
      if (!matchesStatusFilter(s, statusFilter)) return false;
      if (categoryFilter === "__none__" && (s.category ?? "") !== "") {
        return false;
      }
      if (
        categoryFilter !== "__all__" &&
        categoryFilter !== "__none__" &&
        (s.category ?? "") !== categoryFilter
      ) {
        return false;
      }
      if (tagFilter && !(s.tags ?? []).includes(tagFilter)) return false;
      if (q) {
        const hay = `${s.torrentName} ${s.infoHash} ${s.category ?? ""} ${(s.tags ?? []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [multi.sessions, statusFilter, categoryFilter, tagFilter, searchQuery]);

  const refreshDiagnostics = async () => {
    setDiagLoading(true);
    try {
      const rep = await api.getEnvDiagnostics();
      setDiagnostics(rep);
    } catch (err) {
      setUiError(`Не удалось проверить окружение: ${String(err)}`);
    } finally {
      setDiagLoading(false);
    }
  };

  const refreshSessions = async () => {
    try {
      if (typeof api.listSessions === "function") {
        const m = await api.listSessions();
        if (m) {
          setMulti(m);
          const active =
            m.sessions.find((s) => s.sessionId === m.activeSessionId) ??
            m.sessions[0];
          if (active?.phase === "pausedOnThreat") {
            setInspectorTab("files");
          }
          return;
        }
      }
      const single = await api.getSessionSnapshot();
      if (single) {
        setMulti((prev) => ({
          ...prev,
          sessions: [single],
          activeSessionId: single.sessionId,
          globalDownloadBps: single.downloadSpeedBps,
        }));
        if (single.phase === "pausedOnThreat") {
          setInspectorTab("files");
        }
      }
    } catch {
      // ignore initial empty state
    }
  };

  useEffect(() => {
    let unlistenSingle: (() => void) | null = null;
    let unlistenMulti: (() => void) | null = null;
    let unlistenMonLog: (() => void) | null = null;
    let unlistenMonSbx: (() => void) | null = null;

    (async () => {
      try {
        const cfg = await api.getSettings();
        setSettings(cfg);
      } catch (err) {
        setUiError(`Ошибка загрузки настроек: ${String(err)}`);
      }
      await refreshDiagnostics();
      await refreshSessions();

      try {
        if (typeof api.getMonitorSnapshot === "function") {
          const mon = await api.getMonitorSnapshot();
          if (mon) setMonitor(mon);
        }
      } catch {
        // ignore in mock env
      }

      // Handle .torrent / magnet:? passed via OS launcher / file association
      try {
        if (typeof api.takePendingLaunchInputs === "function") {
          const inputs = await api.takePendingLaunchInputs();
          if (inputs && inputs.length > 0) {
            const first = inputs[0];
            setPrecheckOpen(true);
            setView("transfers");
            if (first.startsWith("magnet:?")) {
              const rep = await api.precheckMagnet(first);
              setPrecheck(rep);
            } else {
              const rep = await api.precheckTorrentFile(first);
              setPrecheck(rep);
            }
          }
        }
      } catch (err) {
        setUiError(`Ошибка открытия переданного торрента: ${String(err)}`);
      }

      try {
        unlistenSingle = await api.onSessionSnapshot((snap) => {
          setMulti((prev) => {
            const idx = prev.sessions.findIndex(
              (s) => s.sessionId === snap.sessionId
            );
            const nextSessions =
              idx >= 0
                ? prev.sessions.map((s) =>
                    s.sessionId === snap.sessionId ? snap : s
                  )
                : [...prev.sessions, snap];
            return {
              ...prev,
              sessions: nextSessions,
              activeSessionId: prev.activeSessionId ?? snap.sessionId,
              globalDownloadBps: nextSessions.reduce(
                (acc, s) => acc + s.downloadSpeedBps,
                0
              ),
            };
          });
          if (snap.phase === "pausedOnThreat") {
            setInspectorTab("files");
          }
        });
      } catch {
        // Running in jsdom / browser preview
      }

      try {
        if (typeof api.onSessionsSnapshot === "function") {
          unlistenMulti = await api.onSessionsSnapshot((m) => {
            setMulti(m);
          });
        }
      } catch {
        // Running in jsdom / browser preview
      }

      try {
        if (typeof api.onMonitorLog === "function") {
          unlistenMonLog = await api.onMonitorLog((entry) => {
            setMonitor((prev) => {
              if (prev.logs.some((l) => l.id === entry.id)) return prev;
              const nextLogs = [...prev.logs, entry];
              if (nextLogs.length > 1500) {
                nextLogs.splice(0, nextLogs.length - 1500);
              }
              return { ...prev, logs: nextLogs };
            });
          });
        }
      } catch {
        // Running in jsdom / browser preview
      }

      try {
        if (typeof api.onMonitorSandbox === "function") {
          unlistenMonSbx = await api.onMonitorSandbox((sbx) => {
            setMonitor((prev) => ({ ...prev, sandbox: sbx }));
          });
        }
      } catch {
        // Running in jsdom / browser preview
      }
    })();

    return () => {
      if (unlistenSingle) unlistenSingle();
      if (unlistenMulti) unlistenMulti();
      if (unlistenMonLog) unlistenMonLog();
      if (unlistenMonSbx) unlistenMonSbx();
    };
  }, []);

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

  const handlePrecheckFile = (path: string) =>
    runAction(async () => {
      const rep = await api.precheckTorrentFile(path);
      setPrecheck(rep);
      setPrecheckOpen(true);
      setView("transfers");
    });

  const handlePrecheckBytes = (bytes: number[]) =>
    runAction(async () => {
      const rep = await api.precheckTorrentBytes(bytes);
      setPrecheck(rep);
      setPrecheckOpen(true);
      setView("transfers");
    });

  const handlePrecheckMagnet = (magnet: string) =>
    runAction(async () => {
      const rep = await api.precheckMagnet(magnet);
      setPrecheck(rep);
      setPrecheckOpen(true);
      setView("transfers");
    });

  const handleQuickOpenTorrent = async () => {
    try {
      const selected = await openDialog({
        multiple: false,
        filters: [{ name: "BitTorrent", extensions: ["torrent"] }],
      });
      if (typeof selected === "string" && selected) {
        await handlePrecheckFile(selected);
      }
    } catch {
      setPrecheckOpen(true);
      setView("transfers");
    }
  };

  const handleStartDownload = (
    precheckToken: string,
    selectedFileIds: number[]
  ) =>
    runAction(async () => {
      const snap = await api.startQuarantineDownload(
        precheckToken,
        selectedFileIds,
        precheckCategory || null
      );
      setMulti((prev) => {
        const exists = prev.sessions.some(
          (s) => s.sessionId === snap.sessionId
        );
        const sessions = exists
          ? prev.sessions.map((s) =>
              s.sessionId === snap.sessionId ? snap : s
            )
          : [...prev.sessions, snap];
        return {
          ...prev,
          sessions,
          activeSessionId: snap.sessionId,
        };
      });
      setPrecheck(null);
      setPrecheckOpen(false);
      setLastRelease(null);
      setView("transfers");
      setInspectorTab("files");
    });

  const handleSelectSession = (sessionId: string) => {
    setLastRelease(null);
    setMulti((prev) => ({ ...prev, activeSessionId: sessionId }));
    if (typeof api.selectSession === "function") {
      void api.selectSession(sessionId).then(setMulti).catch(() => {});
    }
  };

  const handleTogglePause = (paused: boolean) =>
    runAction(async () => {
      const sid = selectedSession?.sessionId ?? null;
      const snap = await api.setDownloadPaused(paused, sid);
      setMulti((prev) => ({
        ...prev,
        sessions: prev.sessions.map((s) =>
          s.sessionId === snap.sessionId ? snap : s
        ),
      }));
    });

  const handleEmergencyAbort = () =>
    runAction(async () => {
      const sid = selectedSession?.sessionId ?? null;
      const snap = await api.emergencyAbortAndPurge(sid);
      setMulti((prev) => ({
        ...prev,
        sessions: prev.sessions.map((s) =>
          s.sessionId === snap.sessionId ? snap : s
        ),
      }));
    });

  const handleRemoveSelected = () =>
    runAction(async () => {
      if (!selectedSession) return;
      const m = await api.removeSession(selectedSession.sessionId, true);
      setMulti(m);
      setLastRelease(null);
    });

  const handleMoveQueue = (direction: "up" | "down" | "top" | "bottom") =>
    runAction(async () => {
      if (!selectedSession) return;
      const m = await api.moveQueuePosition(
        selectedSession.sessionId,
        direction
      );
      setMulti(m);
    });

  const handleThreatDecision = (action: ThreatDecisionAction) =>
    runAction(async () => {
      const sid = selectedSession?.sessionId ?? null;
      const snap = await api.resolveThreatDecision(action, sid);
      setMulti((prev) => ({
        ...prev,
        sessions: prev.sessions.map((s) =>
          s.sessionId === snap.sessionId ? snap : s
        ),
      }));
      if (action === "sendToSandbox") {
        setInspectorTab("reports");
      }
    });

  const handleRunSandbox = async (fileId: number) => {
    setSandboxBusyFileId(fileId);
    setUiError(null);
    try {
      await api.runFileInSandbox(fileId, selectedSession?.sessionId ?? null);
      await refreshSessions();
      if (typeof api.getMonitorSnapshot === "function") {
        const mon = await api.getMonitorSnapshot();
        if (mon) setMonitor(mon);
      }
    } catch (err) {
      setUiError(`Ошибка песочницы: ${String(err)}`);
    } finally {
      setSandboxBusyFileId(null);
    }
  };

  const handleRunLocalFileInSandbox = async (path: string) => {
    setSandboxBusyFileId(-1);
    setUiError(null);
    try {
      await api.runLocalFileInSandbox(path);
      if (typeof api.getMonitorSnapshot === "function") {
        const mon = await api.getMonitorSnapshot();
        if (mon) setMonitor(mon);
      }
    } catch (err) {
      setUiError(`Ошибка запуска в песочнице: ${String(err)}`);
    } finally {
      setSandboxBusyFileId(null);
    }
  };

  const handleClearMonitorLogs = async () => {
    if (typeof api.clearMonitorLogs === "function") {
      const snap = await api.clearMonitorLogs();
      setMonitor(snap);
    }
  };

  const openMonitorForStage = (stage: StageFilter) => {
    setMonitorStageFilter(stage);
    setView("monitor");
  };

  const handleRelease = (approvedYellowIds: number[]) =>
    runAction(async () => {
      const sid = selectedSession?.sessionId ?? null;
      const res = await api.releaseVerifiedFiles(approvedYellowIds, sid);
      setLastRelease(res);
      await refreshSessions();
    });

  const handleExport = (
    format: ReportExportFormat,
    destinationPath?: string | null
  ) =>
    api.exportReport(
      format,
      destinationPath,
      selectedSession?.sessionId ?? null
    );

  const handleSaveSettings = async (updated: AppSettings) => {
    const saved = await api.updateSettings(updated);
    setSettings(saved);
    void refreshDiagnostics();
  };

  const handleToggleAltSpeed = () =>
    runAction(async () => {
      const saved = await api.toggleAltSpeed();
      setSettings(saved);
      await refreshSessions();
    });

  const handleAddCategory = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newCategoryName.trim();
    if (!trimmed) return;
    await runAction(async () => {
      const cats = await api.addCategory(trimmed);
      setMulti((prev) => ({ ...prev, categories: cats }));
      setNewCategoryName("");
      setAddingCategory(false);
    });
  };

  const handleDropFile = async (e: React.DragEvent) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".torrent")) {
      setUiError("Перетаскивание поддерживает только файлы .torrent");
      return;
    }
    const buf = await file.arrayBuffer();
    await handlePrecheckBytes(Array.from(new Uint8Array(buf)));
  };

  const clamItem = diagnostics?.items.find((i) => i.id === "clamav");
  const bwrapItem = diagnostics?.items.find((i) => i.id === "bwrap");
  const wineItem = diagnostics?.items.find((i) => i.id === "wine");

  const counts = useMemo(
    () => ({
      all: multi.sessions.length,
      downloading: multi.sessions.filter((s) =>
        matchesStatusFilter(s, "downloading")
      ).length,
      scanning: multi.sessions.filter((s) => matchesStatusFilter(s, "scanning"))
        .length,
      threat: multi.sessions.filter((s) => matchesStatusFilter(s, "threat"))
        .length,
      awaitingRelease: multi.sessions.filter((s) =>
        matchesStatusFilter(s, "awaitingRelease")
      ).length,
      paused: multi.sessions.filter((s) => matchesStatusFilter(s, "paused"))
        .length,
      completed: multi.sessions.filter((s) =>
        matchesStatusFilter(s, "completed")
      ).length,
    }),
    [multi.sessions]
  );

  const effectiveLimitKbps = settings?.altSpeedEnabled
    ? (settings.altDownloadLimitKbps ?? 512)
    : (settings?.downloadLimitKbps ?? 0);

  const stageCounts = useMemo(() => {
    const c: Record<PipelineStage, { total: number; threats: number; warns: number }> = {
      stage0: { total: 0, threats: 0, warns: 0 },
      stage1: { total: 0, threats: 0, warns: 0 },
      stage2: { total: 0, threats: 0, warns: 0 },
      stage3: { total: 0, threats: 0, warns: 0 },
      system: { total: 0, threats: 0, warns: 0 },
    };
    for (const l of monitor.logs) {
      c[l.stage].total += 1;
      if (l.level === "threat") c[l.stage].threats += 1;
      if (l.level === "warn") c[l.stage].warns += 1;
    }
    return c;
  }, [monitor.logs]);

  const latestLog = monitor.logs.length > 0 ? monitor.logs[monitor.logs.length - 1] : null;
  const totalThreatLogs =
    stageCounts.stage0.threats +
    stageCounts.stage1.threats +
    stageCounts.stage2.threats +
    stageCounts.stage3.threats;

  const stageDotClass = (stage: PipelineStage): string => {
    if (stage === "stage2" && (monitor.sandbox.running || sandboxBusyFileId !== null)) {
      return "dot dot-yellow dot-pulse";
    }
    if (stage === "stage1" && selectedSession?.phase === "downloading") {
      return "dot dot-green dot-pulse";
    }
    if (stageCounts[stage].threats > 0) return "dot dot-red";
    if (stageCounts[stage].warns > 0) return "dot dot-yellow";
    if (stageCounts[stage].total > 0) return "dot dot-green";
    return "dot dot-neutral";
  };

  return (
    <div
      className="desktop-shell"
      onDragOver={(e) => {
        e.preventDefault();
        setDragActive(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragActive(false);
      }}
      onDrop={(e) => void handleDropFile(e)}
    >
      {dragActive && (
        <div className="drop-overlay">
          <div className="drop-overlay-box">
            <ShieldIcon size={32} color="#3fb950" />
            <div>Отпустите .torrent-файл для запуска предварительной проверки (Этап 0)</div>
          </div>
        </div>
      )}

      {/* Top qBittorrent-style Action Toolbar */}
      <header className="top-toolbar" role="toolbar" aria-label="Панель действий">
        <div className="toolbar-group">
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={() => void handleQuickOpenTorrent()}
            disabled={busy}
          >
            + Торрент
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setView("transfers");
              setPrecheckOpen((v) => !v);
            }}
            disabled={busy}
          >
            + Magnet / Pre-check
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setShowCreator(true)}
            disabled={busy}
          >
            Создать .torrent
          </button>
        </div>

        <span className="toolbar-sep" />

        <div className="toolbar-group">
          <button
            type="button"
            className="btn btn-sm"
            disabled={
              busy ||
              !selectedSession ||
              selectedSession.phase !== "pausedByUser"
            }
            onClick={() => void handleTogglePause(false)}
            title="Возобновить выбранную раздачу"
          >
            ▶ Старт
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={
              busy ||
              !selectedSession ||
              selectedSession.phase !== "downloading"
            }
            onClick={() => void handleTogglePause(true)}
            title="Поставить на паузу"
          >
            ⏸ Пауза
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || !selectedSession}
            onClick={() => void handleMoveQueue("up")}
            title="Поднять в очереди"
          >
            ↑
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || !selectedSession}
            onClick={() => void handleMoveQueue("down")}
            title="Опустить в очереди"
          >
            ↓
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || !selectedSession}
            onClick={() => void handleRemoveSelected()}
            title="Удалить из списка и очистить карантин раздачи"
          >
            ✕ Удалить
          </button>
          <button
            type="button"
            className="btn btn-sm btn-danger"
            disabled={busy || !selectedSession}
            onClick={() => void handleEmergencyAbort()}
            title="Экстренно прервать и удалить все файлы в карантине"
          >
            Очистить карантин
          </button>
        </div>

        <div className="toolbar-spacer" />

        <button
          type="button"
          className={`btn btn-sm monitor-toggle-btn ${
            view === "monitor" ? "active" : ""
          }`}
          onClick={() =>
            setView((v) => (v === "monitor" ? "transfers" : "monitor"))
          }
          title="Открыть монитор изолированной среды и логи этапов"
        >
          <span
            className={`dot ${
              monitor.sandbox.running || sandboxBusyFileId !== null
                ? "dot-yellow dot-pulse"
                : totalThreatLogs > 0
                  ? "dot-red"
                  : "dot-green"
            }`}
          />
          <span>Монитор среды</span>
          <span className="mono tabular nav-count">{monitor.logs.length}</span>
        </button>

        <input
          type="search"
          className="input input-sm toolbar-search"
          placeholder="Поиск по раздачам, хэшу, тегам..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
      </header>

      {/* Top Stage Pipeline & Live Environment Telemetry Bar */}
      <div
        className="top-stage-bar"
        role="navigation"
        aria-label="Этапы безопасности и монитор среды"
      >
        <div className="stage-pills-group">
          {(
            [
              ["stage0", "Этап 0 · Pre-check"],
              ["stage1", "Этап 1 · Карантин/Скан"],
              ["stage2", "Этап 2 · Песочница bwrap"],
              ["stage3", "Этап 3 · Выдача"],
            ] as Array<[PipelineStage, string]>
          ).map(([stageKey, label], idx) => (
            <React.Fragment key={stageKey}>
              {idx > 0 && <span className="stage-arrow">→</span>}
              <button
                type="button"
                className={`stage-pill ${
                  view === "monitor" && monitorStageFilter === stageKey
                    ? "active"
                    : ""
                }`}
                onClick={() => openMonitorForStage(stageKey)}
                title={`Открыть логи этапа: ${label}`}
              >
                <span className={stageDotClass(stageKey)} />
                <span>{label}</span>
                <span className="mono tabular stage-pill-cnt">
                  {stageCounts[stageKey].total}
                </span>
              </button>
            </React.Fragment>
          ))}
        </div>

        <button
          type="button"
          className="stage-live-ticker mono"
          onClick={() => openMonitorForStage("all")}
          title="Нажмите, чтобы открыть полный живой журнал монитора среды"
        >
          {monitor.sandbox.running ? (
            <span className="ticker-active">
              ● bwrap: {monitor.sandbox.fileName ?? "выполнение"} (процессов:{" "}
              {monitor.sandbox.spawnedProcesses.length}, сеть:{" "}
              {monitor.sandbox.networkAttempts.length})
            </span>
          ) : latestLog ? (
            <span>
              [{latestLog.substage}]{" "}
              {latestLog.fileName ? `${latestLog.fileName}: ` : ""}
              {latestLog.message}
            </span>
          ) : (
            <span className="text-muted">
              Изолированная среда готова · нажмите для просмотра логов
            </span>
          )}
        </button>
      </div>

      <div className="desktop-body">
        {/* Left qBittorrent-style Sidebar */}
        <aside className="sidebar" aria-label="Навигация и фильтры SaveTorrent">
          <div className="sidebar-brand">
            <ShieldIcon size={24} color="#3fb950" />
            <div>
              <div className="sidebar-brand-name">SaveTorrent</div>
              <div className="sidebar-brand-ver">
                beta 0.1.3 · {diagnostics?.osName ?? "desktop"}
              </div>
            </div>
          </div>

          <div className="sidebar-scroll">
            <div className="sidebar-section-label">Статус</div>
            <nav className="sidebar-nav">
              {(
                [
                  ["all", "Все раздачи", counts.all],
                  ["downloading", "Загружаются", counts.downloading],
                  ["scanning", "Сканируются", counts.scanning],
                  ["threat", "Угрозы", counts.threat],
                  ["awaitingRelease", "Ожидают выдачи", counts.awaitingRelease],
                  ["paused", "На паузе", counts.paused],
                  ["completed", "Завершённые", counts.completed],
                ] as Array<[StatusFilter, string, number]>
              ).map(([key, label, count]) => (
                <button
                  key={key}
                  type="button"
                  className={`nav-item ${
                    view === "transfers" && statusFilter === key ? "active" : ""
                  }`}
                  onClick={() => {
                    setView("transfers");
                    setStatusFilter(key);
                  }}
                >
                  <span className="nav-item-left">
                    {key === "threat" && count > 0 && (
                      <span className="dot dot-red" />
                    )}
                    <span>{label}</span>
                  </span>
                  <span className="nav-count mono tabular">{count}</span>
                </button>
              ))}
            </nav>

            <div className="sidebar-section-row">
              <span className="sidebar-section-label" style={{ padding: 0 }}>
                Категории
              </span>
              <button
                type="button"
                className="sidebar-mini-btn"
                onClick={() => setAddingCategory((v) => !v)}
                title="Добавить категорию"
              >
                +
              </button>
            </div>
            {addingCategory && (
              <form
                className="sidebar-cat-form"
                onSubmit={(e) => void handleAddCategory(e)}
              >
                <input
                  type="text"
                  className="input input-sm"
                  placeholder="Новая категория..."
                  value={newCategoryName}
                  onChange={(e) => setNewCategoryName(e.target.value)}
                />
                <button type="submit" className="btn btn-sm">
                  OK
                </button>
              </form>
            )}
            <nav className="sidebar-nav">
              <button
                type="button"
                className={`nav-item ${
                  view === "transfers" && categoryFilter === "__all__"
                    ? "active"
                    : ""
                }`}
                onClick={() => {
                  setView("transfers");
                  setCategoryFilter("__all__");
                }}
              >
                <span>Все категории</span>
                <span className="nav-count mono tabular">
                  {multi.sessions.length}
                </span>
              </button>
              <button
                type="button"
                className={`nav-item ${
                  view === "transfers" && categoryFilter === "__none__"
                    ? "active"
                    : ""
                }`}
                onClick={() => {
                  setView("transfers");
                  setCategoryFilter("__none__");
                }}
              >
                <span>Без категории</span>
                <span className="nav-count mono tabular">
                  {multi.sessions.filter((s) => !(s.category ?? "")).length}
                </span>
              </button>
              {multi.categories.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  className={`nav-item ${
                    view === "transfers" && categoryFilter === cat
                      ? "active"
                      : ""
                  }`}
                  onClick={() => {
                    setView("transfers");
                    setCategoryFilter(cat);
                  }}
                >
                  <span>{cat}</span>
                  <span className="nav-count mono tabular">
                    {
                      multi.sessions.filter((s) => (s.category ?? "") === cat)
                        .length
                    }
                  </span>
                </button>
              ))}
            </nav>

            {allTags.length > 0 && (
              <>
                <div className="sidebar-section-label">Теги</div>
                <div className="sidebar-tags">
                  {allTags.map((tag) => (
                    <button
                      key={tag}
                      type="button"
                      className={`tag-chip ${tagFilter === tag ? "active" : ""}`}
                      onClick={() => {
                        setView("transfers");
                        setTagFilter((prev) => (prev === tag ? null : tag));
                      }}
                    >
                      #{tag}
                    </button>
                  ))}
                </div>
              </>
            )}

            <div className="sidebar-section-label">Система</div>
            <nav className="sidebar-nav">
              <button
                type="button"
                className={`nav-item ${view === "environment" ? "active" : ""}`}
                onClick={() => setView("environment")}
              >
                <span className="nav-item-left">
                  <TerminalIcon size={14} />
                  <span>Среда и диагностика</span>
                </span>
              </button>
              <button
                type="button"
                className={`nav-item ${view === "settings" ? "active" : ""}`}
                onClick={() => setView("settings")}
              >
                <span className="nav-item-left">
                  <SettingsIcon size={14} />
                  <span>Настройки</span>
                </span>
              </button>
            </nav>
          </div>

          <div className="sidebar-engines">
            <div className="engine-row">
              <span
                className={`dot ${
                  clamItem?.available ? "dot-green" : "dot-yellow"
                }`}
              />
              <span>{diagnostics?.osName === "windows" ? "Defender" : "ClamAV"}</span>
            </div>
            <div className="engine-row">
              <span
                className={`dot ${
                  bwrapItem?.available ? "dot-green" : "dot-yellow"
                }`}
              />
              <span>{diagnostics?.osName === "windows" ? "Sandbox" : "bwrap"}</span>
            </div>
            <div className="engine-row">
              <span
                className={`dot ${
                  wineItem?.available ? "dot-green" : "dot-neutral"
                }`}
              />
              <span>{diagnostics?.osName === "windows" ? "WinPE" : "Wine"}</span>
            </div>
          </div>
        </aside>

        {/* Main Content Workspace */}
        <main className="main-workspace">
          {uiError && (
            <div className="banner banner-red" style={{ margin: "8px 12px 0" }}>
              <span>{uiError}</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setUiError(null)}
              >
                Скрыть
              </button>
            </div>
          )}

          {view === "transfers" && (
            <div className="qbt-split">
              {/* Top pane: Pre-check (when open) + Multi-Torrent Transfer Table */}
              <section className="qbt-top-pane" aria-label="Список раздач">
                {(precheckOpen || precheck || multi.sessions.length === 0) && (
                  <div className="precheck-inline-wrap">
                    <PrecheckPanel
                      precheck={precheck}
                      onOpenTorrentPath={handlePrecheckFile}
                      onOpenTorrentBytes={handlePrecheckBytes}
                      onResolveMagnet={handlePrecheckMagnet}
                      onStartDownload={handleStartDownload}
                      busy={busy}
                    />
                    {precheck && (
                      <div className="precheck-cat-bar">
                        <label htmlFor="precheckCat">Категория раздачи:</label>
                        <select
                          id="precheckCat"
                          className="input input-sm"
                          value={precheckCategory}
                          onChange={(e) => setPrecheckCategory(e.target.value)}
                        >
                          <option value="">Без категории</option>
                          {multi.categories.map((c) => (
                            <option key={c} value={c}>
                              {c}
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setPrecheck(null);
                            setPrecheckOpen(false);
                          }}
                        >
                          Отменить Pre-check
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {multi.sessions.length > 0 && (
                  <div className="transfer-table-wrap">
                    <table className="data-table transfer-table">
                      <thead>
                        <tr>
                          <th style={{ width: 34 }}>#</th>
                          <th>Имя раздачи</th>
                          <th style={{ width: 92 }}>Размер</th>
                          <th style={{ width: 130 }}>Прогресс</th>
                          <th style={{ width: 120 }}>Статус</th>
                          <th style={{ width: 96 }}>Защита</th>
                          <th style={{ width: 100 }}>Скорость</th>
                          <th style={{ width: 70 }}>ETA</th>
                          <th style={{ width: 70 }}>Пиры</th>
                          <th style={{ width: 105 }}>Категория</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredSessions.length === 0 ? (
                          <tr>
                            <td colSpan={10} className="empty-cell">
                              Нет раздач, подходящих под текущий фильтр или поиск.
                            </td>
                          </tr>
                        ) : (
                          filteredSessions.map((s, idx) => {
                            const pct =
                              s.totalSelectedBytes > 0
                                ? Math.min(
                                    100,
                                    Math.round(
                                      (s.downloadedBytes /
                                        s.totalSelectedBytes) *
                                        100
                                    )
                                  )
                                : 100;
                            const sec = sessionSecurityBadge(s);
                            const isSelected =
                              selectedSession?.sessionId === s.sessionId;
                            return (
                              <tr
                                key={s.sessionId}
                                className={`transfer-row ${
                                  isSelected ? "selected" : ""
                                }`}
                                onClick={() => handleSelectSession(s.sessionId)}
                              >
                                <td className="mono tabular text-muted">
                                  {(s.queuePosition ?? idx) + 1}
                                </td>
                                <td className="torrent-name-cell">
                                  <div className="torrent-title-line">
                                    {s.torrentName}
                                  </div>
                                  {(s.tags ?? []).length > 0 && (
                                    <div className="mini-tags">
                                      {(s.tags ?? []).map((t) => (
                                        <span key={t} className="mini-tag">
                                          #{t}
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </td>
                                <td className="mono tabular">
                                  {formatBytes(s.totalSelectedBytes)}
                                </td>
                                <td>
                                  <div className="progress-cell">
                                    <div className="progress-track">
                                      <div
                                        className={`progress-fill ${
                                          s.phase === "pausedOnThreat"
                                            ? "fill-red"
                                            : s.phase === "released"
                                              ? "fill-green"
                                              : ""
                                        }`}
                                        style={{ width: `${pct}%` }}
                                      />
                                    </div>
                                    <span className="mono tabular progress-pct">
                                      {pct}%
                                    </span>
                                  </div>
                                </td>
                                <td>{PHASE_LABEL[s.phase]}</td>
                                <td>
                                  <span className={sec.cls}>{sec.label}</span>
                                </td>
                                <td className="mono tabular">
                                  {s.downloadSpeedBps > 0
                                    ? `${formatBytes(s.downloadSpeedBps)}/с`
                                    : "—"}
                                </td>
                                <td className="mono tabular">
                                  {s.phase === "downloading"
                                    ? formatEta(s.etaSeconds)
                                    : "—"}
                                </td>
                                <td className="mono tabular">
                                  {s.peersConnected ?? 0}/{s.peersTotal ?? 0}
                                </td>
                                <td className="text-muted">
                                  {s.category || "—"}
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                )}

                {multi.sessions.length === 0 && diagnostics && (
                  <div style={{ padding: "0 12px 12px" }}>
                    <EnvDiagnosticsPanel
                      report={diagnostics}
                      onRefresh={() => void refreshDiagnostics()}
                      loading={diagLoading}
                    />
                  </div>
                )}
              </section>

              {/* Bottom pane: qBittorrent-style Tabbed Inspector */}
              {multi.sessions.length > 0 && (
                <section
                  className="qbt-bottom-pane"
                  aria-label="Инспектор выбранной раздачи"
                >
                  <TorrentInspector
                    snapshot={selectedSession}
                    categories={multi.categories}
                    activeTab={inspectorTab}
                    onTabChange={setInspectorTab}
                    busy={busy}
                    sandboxBusyFileId={sandboxBusyFileId}
                    lastRelease={lastRelease}
                    onTogglePause={handleTogglePause}
                    onEmergencyAbort={handleEmergencyAbort}
                    onThreatDecision={handleThreatDecision}
                    onRunSandbox={handleRunSandbox}
                    onRelease={handleRelease}
                    onExport={handleExport}
                    onChangeCategory={(cat) => {
                      if (!selectedSession) return;
                      void runAction(async () => {
                        const snap = await api.setSessionCategory(
                          selectedSession.sessionId,
                          cat
                        );
                        setMulti((prev) => ({
                          ...prev,
                          sessions: prev.sessions.map((s) =>
                            s.sessionId === snap.sessionId ? snap : s
                          ),
                        }));
                      });
                    }}
                    onChangeTags={(tags) => {
                      if (!selectedSession) return;
                      void runAction(async () => {
                        const snap = await api.setSessionTags(
                          selectedSession.sessionId,
                          tags
                        );
                        setMulti((prev) => ({
                          ...prev,
                          sessions: prev.sessions.map((s) =>
                            s.sessionId === snap.sessionId ? snap : s
                          ),
                        }));
                      });
                    }}
                    onChangeSpeedLimit={(limitKbps) => {
                      if (!selectedSession) return;
                      void runAction(async () => {
                        const snap = await api.setSessionSpeedLimit(
                          selectedSession.sessionId,
                          limitKbps
                        );
                        setMulti((prev) => ({
                          ...prev,
                          sessions: prev.sessions.map((s) =>
                            s.sessionId === snap.sessionId ? snap : s
                          ),
                        }));
                      });
                    }}
                    onAddTracker={(url) => {
                      if (!selectedSession) return;
                      void runAction(async () => {
                        const snap = await api.addTracker(
                          selectedSession.sessionId,
                          url
                        );
                        setMulti((prev) => ({
                          ...prev,
                          sessions: prev.sessions.map((s) =>
                            s.sessionId === snap.sessionId ? snap : s
                          ),
                        }));
                      });
                    }}
                    onRemoveTracker={(url) => {
                      if (!selectedSession) return;
                      void runAction(async () => {
                        const snap = await api.removeTracker(
                          selectedSession.sessionId,
                          url
                        );
                        setMulti((prev) => ({
                          ...prev,
                          sessions: prev.sessions.map((s) =>
                            s.sessionId === snap.sessionId ? snap : s
                          ),
                        }));
                      });
                    }}
                  />
                </section>
              )}
            </div>
          )}

          {view === "monitor" && (
            <EnvironmentMonitor
              monitor={monitor}
              selectedSession={selectedSession}
              stageFilter={monitorStageFilter}
              onStageFilterChange={setMonitorStageFilter}
              sandboxBusy={sandboxBusyFileId !== null}
              onRunQuarantineFileInSandbox={handleRunSandbox}
              onRunLocalFileInSandbox={handleRunLocalFileInSandbox}
              onClearLogs={handleClearMonitorLogs}
              onBackToTransfers={() => setView("transfers")}
            />
          )}

          {view === "environment" && (
            <div className="scroll-pane">
              <EnvDiagnosticsPanel
                report={diagnostics}
                onRefresh={() => void refreshDiagnostics()}
                loading={diagLoading}
              />
            </div>
          )}

          {view === "settings" && settings && (
            <div className="scroll-pane">
              <SettingsView settings={settings} onSave={handleSaveSettings} />
            </div>
          )}
        </main>
      </div>

      {/* Bottom qBittorrent-style Status Bar */}
      <footer className="statusbar">
        <div className="statusbar-left">
          <span>Раздач: {multi.sessions.length}</span>
          <span className="status-sep">·</span>
          <span>
            DHT: {settings?.enableDht ?? true ? "вкл" : "выкл"} · LSD:{" "}
            {settings?.enableLsd ?? true ? "вкл" : "выкл"}
            {settings?.proxyUrl ? " · SOCKS5" : ""}
          </span>
          <span className="status-sep">·</span>
          <span className="mono tabular">
            ↓ {formatBytes(multi.globalDownloadBps)}/с
          </span>
        </div>

        <div className="statusbar-right">
          <button
            type="button"
            className={`alt-speed-btn ${
              settings?.altSpeedEnabled ? "active" : ""
            }`}
            onClick={() => void handleToggleAltSpeed()}
            title="Переключить альтернативный лимит скорости загрузки"
          >
            {settings?.altSpeedEnabled
              ? `Альт. лимит: ${settings.altDownloadLimitKbps ?? 512} КБ/с`
              : effectiveLimitKbps > 0
                ? `Лимит: ${effectiveLimitKbps} КБ/с`
                : "Лимит: ∞"}
          </button>
          <span className="status-sep">·</span>
          <span>Только загрузка · Карантин 0600</span>
        </div>
      </footer>

      {showCreator && (
        <CreateTorrentModal onClose={() => setShowCreator(false)} />
      )}
    </div>
  );
}

export default App;
