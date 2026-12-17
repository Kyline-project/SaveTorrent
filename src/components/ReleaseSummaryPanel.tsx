import React, { useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import type {
  DownloadSessionSnapshot,
  ReleaseResult,
  ReportExportFormat,
} from "../types/models";
import { formatBytes } from "../api/tauri";

interface Props {
  snapshot: DownloadSessionSnapshot;
  busy: boolean;
  lastRelease: ReleaseResult | null;
  onRelease: (approvedYellowIds: number[]) => Promise<void>;
  onExport: (format: ReportExportFormat, path?: string | null) => Promise<string>;
}

export const ReleaseSummaryPanel: React.FC<Props> = ({
  snapshot,
  busy,
  lastRelease,
  onRelease,
  onExport,
}) => {
  const [approvedYellow, setApprovedYellow] = useState<Record<number, boolean>>({});
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const cleanFiles = snapshot.files.filter(
    (f) => f.selected && f.effectiveStatus === "green"
  );
  const yellowFiles = snapshot.files.filter(
    (f) => f.selected && f.effectiveStatus === "yellow"
  );
  const redFiles = snapshot.files.filter((f) => f.effectiveStatus === "red");
  const excludedFiles = snapshot.files.filter(
    (f) => f.state === "excluded" || f.state === "deletedInQuarantine"
  );

  const approvedYellowIds = yellowFiles
    .filter((f) => approvedYellow[f.fileId])
    .map((f) => f.fileId);

  const readyToRelease =
    snapshot.phase === "awaitingRelease" || snapshot.phase === "pausedByUser";

  const handleExport = async (format: ReportExportFormat) => {
    setExportStatus(null);
    const ext = format === "json" ? "json" : format === "html" ? "html" : "md";
    let destPath: string | null = null;
    try {
      const chosen = await save({
        defaultPath: `SaveTorrent_Report_${snapshot.torrentName}.${ext}`,
        filters: [{ name: format.toUpperCase(), extensions: [ext] }],
      });
      if (typeof chosen === "string") {
        destPath = chosen;
      }
    } catch {
      destPath = null;
    }

    const rendered = await onExport(format, destPath);
    if (destPath) {
      setExportStatus(`Отчёт сохранён: ${destPath}`);
    } else {
      const blob = new Blob([rendered], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `SaveTorrent_Report.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
      setExportStatus(`Отчёт (${format.toUpperCase()}) выгружен.`);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
      <div className="metric-strip">
        <div className="metric-cell">
          <div className="metric-label">Чистые (Green)</div>
          <div className="metric-value" style={{ color: "var(--ok)" }}>
            {cleanFiles.length}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">Внимание (Yellow)</div>
          <div className="metric-value" style={{ color: "var(--warn)" }}>
            {yellowFiles.length}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">Угрозы (Red)</div>
          <div className="metric-value" style={{ color: "var(--danger)" }}>
            {redFiles.length}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">Исключено / удалено</div>
          <div className="metric-value">{excludedFiles.length}</div>
        </div>
      </div>

      <section className="surface" aria-label="Панель выпуска в Загрузки">
        <div className="surface-header">
          <h2 className="surface-title">Этап 3 · Выдача файлов и экспорт отчёта</h2>
          <div style={{ display: "flex", gap: "6px" }}>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => void handleExport("json")}
            >
              Экспорт JSON
            </button>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => void handleExport("markdown")}
            >
              Экспорт Markdown
            </button>
            <button
              type="button"
              className="btn"
              disabled={busy}
              onClick={() => void handleExport("html")}
            >
              Экспорт HTML
            </button>
          </div>
        </div>

        <div className="surface-body" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          {exportStatus && (
            <div className="notice-bar notice-ok mono">{exportStatus}</div>
          )}

          {yellowFiles.length > 0 && snapshot.phase !== "released" && (
            <div className="notice-bar notice-warn">
              <div style={{ fontWeight: 600, marginBottom: "6px" }}>
                Подтверждение жёлтых (подозрительных) файлов к переносу:
              </div>
              {yellowFiles.map((yf) => (
                <label
                  key={yf.fileId}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "8px",
                    padding: "3px 0",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={Boolean(approvedYellow[yf.fileId])}
                    onChange={(e) =>
                      setApprovedYellow((prev) => ({
                        ...prev,
                        [yf.fileId]: e.target.checked,
                      }))
                    }
                  />
                  <span className="mono">{yf.displayName}</span>
                  <span className="mono tabular" style={{ color: "var(--text-muted)" }}>
                    ({formatBytes(yf.sizeBytes)})
                  </span>
                </label>
              ))}
            </div>
          )}

          <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
            Перенесённые файлы получают права <code className="code-chip">0644</code> без автозапуска.
            Файлы со статусом <code className="code-chip">Red</code> заблокированы к выдаче; временная папка карантина очищается сразу после переноса.
          </div>

          {snapshot.phase !== "released" && (
            <div>
              <button
                type="button"
                className="btn btn-ok"
                disabled={
                  busy ||
                  !readyToRelease ||
                  cleanFiles.length + approvedYellowIds.length === 0
                }
                onClick={() => void onRelease(approvedYellowIds)}
              >
                Перенести проверенные файлы в «Загрузки» (
                {cleanFiles.length + approvedYellowIds.length}) и очистить карантин
              </button>
            </div>
          )}

          {(lastRelease || snapshot.releasedTo) && (
            <div className="notice-bar notice-ok">
              <strong>Выдача завершена, карантин очищен.</strong>
              <div className="mono" style={{ marginTop: "4px" }}>
                Папка: {lastRelease?.targetDirectory ?? snapshot.releasedTo}
              </div>
              {lastRelease && (
                <div style={{ fontSize: "11.5px", marginTop: "2px" }}>
                  Перенесено: {lastRelease.releasedFiles.length} · Пропущено:{" "}
                  {lastRelease.skippedFiles.length}
                </div>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
