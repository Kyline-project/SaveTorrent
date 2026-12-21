import React, { useEffect, useMemo, useRef, useState } from "react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import type {
  DownloadSessionSnapshot,
  MonitorLogEntry,
  MonitorLogLevel,
  MonitorSnapshot,
  PipelineStage,
} from "../types/models";

export type StageFilter = "all" | PipelineStage;

interface EnvironmentMonitorProps {
  monitor: MonitorSnapshot;
  selectedSession: DownloadSessionSnapshot | null;
  stageFilter: StageFilter;
  onStageFilterChange: (stage: StageFilter) => void;
  sandboxBusy: boolean;
  onRunQuarantineFileInSandbox: (fileId: number) => Promise<void>;
  onRunLocalFileInSandbox: (path: string) => Promise<void>;
  onClearLogs: () => Promise<void>;
  onBackToTransfers: () => void;
}

const STAGE_META: Record<PipelineStage, { short: string; label: string }> = {
  stage0: { short: "ЭТАП 0", label: "Pre-check" },
  stage1: { short: "ЭТАП 1", label: "Карантин / Скан" },
  stage2: { short: "ЭТАП 2", label: "Песочница bwrap" },
  stage3: { short: "ЭТАП 3", label: "Выдача" },
  system: { short: "СИСТЕМА", label: "Движок / Среда" },
};

function formatTime(iso: string): string {
  try {
    const d = new Date(iso);
    const pad = (n: number, w = 2) => String(n).padStart(w, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
  } catch {
    return iso.slice(11, 23);
  }
}

function levelClass(level: MonitorLogLevel): string {
  switch (level) {
    case "ok":
      return "log-lvl-ok";
    case "warn":
      return "log-lvl-warn";
    case "threat":
      return "log-lvl-threat";
    case "stream":
      return "log-lvl-stream";
    default:
      return "log-lvl-info";
  }
}

export const EnvironmentMonitor: React.FC<EnvironmentMonitorProps> = ({
  monitor,
  selectedSession,
  stageFilter,
  onStageFilterChange,
  sandboxBusy,
  onRunQuarantineFileInSandbox,
  onRunLocalFileInSandbox,
  onClearLogs,
  onBackToTransfers,
}) => {
  const [levelFilter, setLevelFilter] = useState<"all" | "alerts" | "stream">(
    "all"
  );
  const [query, setQuery] = useState("");
  const [autoScroll, setAutoScroll] = useState(true);
  const [selectedFileId, setSelectedFileId] = useState<string>("");
  const logEndRef = useRef<HTMLDivElement | null>(null);

  const testableFiles = useMemo(() => {
    if (!selectedSession) return [];
    return selectedSession.files.filter(
      (f) =>
        f.state === "clean" ||
        f.state === "suspicious" ||
        f.state === "threat"
    );
  }, [selectedSession]);

  useEffect(() => {
    if (
      testableFiles.length > 0 &&
      !testableFiles.some((f) => String(f.fileId) === selectedFileId)
    ) {
      setSelectedFileId(String(testableFiles[0].fileId));
    }
  }, [testableFiles, selectedFileId]);

  const stageCounts = useMemo(() => {
    const c: Record<StageFilter, number> = {
      all: monitor.logs.length,
      stage0: 0,
      stage1: 0,
      stage2: 0,
      stage3: 0,
      system: 0,
    };
    for (const l of monitor.logs) {
      c[l.stage] = (c[l.stage] ?? 0) + 1;
    }
    return c;
  }, [monitor.logs]);

  const filteredLogs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return monitor.logs.filter((entry: MonitorLogEntry) => {
      if (stageFilter !== "all" && entry.stage !== stageFilter) return false;
      if (
        levelFilter === "alerts" &&
        entry.level !== "warn" &&
        entry.level !== "threat"
      ) {
        return false;
      }
      if (levelFilter === "stream" && entry.level !== "stream") return false;
      if (q) {
        const hay = `${entry.substage} ${entry.fileName ?? ""} ${entry.message}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [monitor.logs, stageFilter, levelFilter, query]);

  useEffect(() => {
    if (autoScroll && logEndRef.current && typeof logEndRef.current.scrollIntoView === "function") {
      logEndRef.current.scrollIntoView({ behavior: "auto" });
    }
  }, [filteredLogs.length, autoScroll]);

  const handlePickLocalFile = async () => {
    try {
      const picked = await openDialog({ multiple: false, directory: false });
      if (typeof picked === "string" && picked) {
        onStageFilterChange("stage2");
        await onRunLocalFileInSandbox(picked);
      }
    } catch {
      // dialog cancelled
    }
  };

  const sbx = monitor.sandbox;

  return (
    <div className="monitor-shell" aria-label="Монитор изолированной среды и этапов">
      {/* Header Controls */}
      <div className="monitor-header-bar">
        <div className="monitor-title-group">
          <button
            type="button"
            className="btn btn-sm"
            onClick={onBackToTransfers}
          >
            ← К раздачам
          </button>
          <span className="monitor-title">Монитор изолированной среды и этапов</span>
          {sbx.running ? (
            <span className="pill pill-yellow">● bwrap выполняется…</span>
          ) : sbx.status === "red" ? (
            <span className="pill pill-red">Вердикт среды: Угроза</span>
          ) : sbx.status === "yellow" ? (
            <span className="pill pill-yellow">Вердикт среды: Внимание</span>
          ) : sbx.status === "green" ? (
            <span className="pill pill-green">Вердикт среды: Чисто</span>
          ) : (
            <span className="pill pill-neutral">Ожидание запуска</span>
          )}
        </div>

        <div className="monitor-actions">
          {testableFiles.length > 0 && (
            <>
              <select
                className="input input-sm"
                aria-label="Файл из карантина для проверки в песочнице"
                value={selectedFileId}
                onChange={(e) => setSelectedFileId(e.target.value)}
                disabled={sandboxBusy || sbx.running}
              >
                {testableFiles.map((f) => (
                  <option key={f.fileId} value={String(f.fileId)}>
                    {f.displayName}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={sandboxBusy || sbx.running || !selectedFileId}
                onClick={() => {
                  onStageFilterChange("stage2");
                  void onRunQuarantineFileInSandbox(Number(selectedFileId));
                }}
              >
                ▶ Запустить в bwrap
              </button>
            </>
          )}
          <button
            type="button"
            className="btn btn-sm"
            disabled={sandboxBusy || sbx.running}
            onClick={() => void handlePickLocalFile()}
          >
            Проверить локальный файл в bwrap…
          </button>
        </div>
      </div>

      {/* Live Sandbox Telemetry Panel */}
      <section className="monitor-sandbox-panel" aria-label="Поведение процесса в песочнице">
        <div className="sandbox-meta-strip">
          <div className="sandbox-meta-main">
            <span className="kv-label">Объект:</span>
            <span className="mono">{sbx.fileName ?? "Не выбран"}</span>
            <span className="status-sep">·</span>
            <span className="kv-label">Среда:</span>
            <span>{sbx.backend || "Linux bubblewrap (bwrap)"}</span>
            {sbx.runnerCommand && (
              <>
                <span className="status-sep">·</span>
                <span className="mono text-muted">{sbx.runnerCommand}</span>
              </>
            )}
          </div>
          <div className="sandbox-meta-stats mono tabular">
            {sbx.durationMs > 0 && <span>{sbx.durationMs} мс</span>}
            {sbx.exitCode !== null && <span>exit={sbx.exitCode}</span>}
            {sbx.timedOut && <span className="pill pill-yellow">TIMEOUT</span>}
          </div>
        </div>

        <div className="isolation-flags-row">
          {(sbx.isolationFlags ?? []).map((flag) => (
            <span key={flag} className="iso-badge mono">
              {flag}
            </span>
          ))}
        </div>

        <div className="sandbox-quad-grid">
          <div className="sbx-pane">
            <div className="sbx-pane-head">
              <span>Процессы (exec / /proc)</span>
              <span className="mono tabular">{sbx.spawnedProcesses.length}</span>
            </div>
            <div className="sbx-pane-list mono">
              {sbx.spawnedProcesses.length === 0 ? (
                <div className="sbx-empty">Нет зафиксированных дочерних процессов</div>
              ) : (
                sbx.spawnedProcesses.map((p, idx) => (
                  <div key={`${p}-${idx}`} className="sbx-row">
                    {p}
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="sbx-pane">
            <div className="sbx-pane-head">
              <span>Файлы в tmpfs (ФС / автозагрузка)</span>
              <span className="mono tabular">{sbx.fileChanges.length}</span>
            </div>
            <div className="sbx-pane-list mono">
              {sbx.fileChanges.length === 0 ? (
                <div className="sbx-empty">Запись файлов не зафиксирована</div>
              ) : (
                sbx.fileChanges.map((fc, idx) => (
                  <div
                    key={`${fc.path}-${idx}`}
                    className={`sbx-row ${fc.persistenceSuspect ? "sbx-row-danger" : ""}`}
                  >
                    {fc.persistenceSuspect && (
                      <span className="pill pill-red" style={{ marginRight: 5 }}>
                        PERSIST
                      </span>
                    )}
                    {fc.path}
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="sbx-pane">
            <div className="sbx-pane-head">
              <span>Сетевые попытки (--unshare-net)</span>
              <span className="mono tabular">{sbx.networkAttempts.length}</span>
            </div>
            <div className="sbx-pane-list mono">
              {sbx.networkAttempts.length === 0 ? (
                <div className="sbx-empty">Сетевые обращения не зафиксированы</div>
              ) : (
                sbx.networkAttempts.map((n, idx) => (
                  <div key={`${n}-${idx}`} className="sbx-row sbx-row-warn">
                    {n}
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="sbx-pane">
            <div className="sbx-pane-head">
              <span>Флаги риска поведения</span>
              <span className="mono tabular">{sbx.riskFlags.length}</span>
            </div>
            <div className="sbx-pane-list">
              {sbx.riskFlags.length === 0 ? (
                <div className="sbx-empty">Поведенческих флагов риска нет</div>
              ) : (
                sbx.riskFlags.map((rf, idx) => (
                  <div key={`${rf}-${idx}`} className="sbx-row sbx-row-warn">
                    {rf}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Stage Filter Bar + Live Log Console */}
      <section className="monitor-logs-panel" aria-label="Живые логи этапов">
        <div className="monitor-filter-bar">
          <div className="monitor-stage-tabs" role="tablist" aria-label="Фильтр логов по этапам">
            {(
              [
                ["all", "Все этапы"],
                ["stage0", "Этап 0: Pre-check"],
                ["stage1", "Этап 1: Карантин/Скан"],
                ["stage2", "Этап 2: Песочница"],
                ["stage3", "Этап 3: Выдача"],
                ["system", "Система"],
              ] as Array<[StageFilter, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={stageFilter === key}
                className={`monitor-stage-tab ${stageFilter === key ? "active" : ""}`}
                onClick={() => onStageFilterChange(key)}
              >
                <span>{label}</span>
                <span className="mono tabular nav-count">{stageCounts[key]}</span>
              </button>
            ))}
          </div>

          <div className="monitor-log-tools">
            <select
              className="input input-sm"
              aria-label="Фильтр уровня логов"
              value={levelFilter}
              onChange={(e) =>
                setLevelFilter(e.target.value as "all" | "alerts" | "stream")
              }
            >
              <option value="all">Все уровни</option>
              <option value="alerts">Только угрозы / внимание</option>
              <option value="stream">Только поток bwrap (stdout/stderr)</option>
            </select>

            <input
              type="search"
              className="input input-sm"
              style={{ width: "min(185px, 100%)", minWidth: 120 }}
              placeholder="Фильтр по модулю/тексту..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />

            <label className="autoscroll-toggle">
              <input
                type="checkbox"
                checked={autoScroll}
                onChange={(e) => setAutoScroll(e.target.checked)}
              />
              <span>Автоскролл</span>
            </label>

            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void onClearLogs()}
            >
              Очистить
            </button>
          </div>
        </div>

        <div className="monitor-log-console mono">
          {filteredLogs.length === 0 ? (
            <div className="sbx-empty" style={{ padding: 18 }}>
              Логов для выбранного этапа пока нет. Откройте торрент, запустите сканирование или проверку в bwrap — события появятся здесь в реальном времени.
            </div>
          ) : (
            filteredLogs.map((entry) => (
              <div
                key={entry.id}
                className={`log-line ${levelClass(entry.level)}`}
              >
                <span className="log-time tabular">
                  {formatTime(entry.timestamp)}
                </span>
                <span className={`log-stage stage-${entry.stage}`}>
                  {STAGE_META[entry.stage].short}
                </span>
                <span className="log-substage">[{entry.substage}]</span>
                {entry.fileName && (
                  <span className="log-file" title={entry.fileName}>
                    {entry.fileName}
                  </span>
                )}
                <span className="log-msg">{entry.message}</span>
              </div>
            ))
          )}
          <div ref={logEndRef} />
        </div>
      </section>
    </div>
  );
};
