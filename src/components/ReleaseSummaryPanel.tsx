import React, { useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import type {
  DownloadSessionSnapshot,
  ReleaseResult,
  ReportExportFormat,
} from "../types/models";
import { formatBytes } from "../api/tauri";
import { ShieldIcon } from "./Icons";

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
      setExportStatus(`Отчёт сохранён в файл: ${destPath}`);
    } else {
      const blob = new Blob([rendered], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `SaveTorrent_Report.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
      setExportStatus(`Отчёт (${format.toUpperCase()}) сформирован и выгружен.`);
    }
  };

  return (
    <section className="panel" aria-label="Панель выпуска в Загрузки">
      <div className="panel-header">
        <h2 className="panel-title">
          <ShieldIcon size={20} color="#10b981" />
          Этап 3. Итоговая сводка, экспорт отчёта и выпуск в «Загрузки»
        </h2>
        <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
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

      {exportStatus && (
        <div
          className="hint-code"
          style={{ marginBottom: "1rem", color: "#34d399" }}
        >
          {exportStatus}
        </div>
      )}

      <div className="stat-row">
        <div className="stat-box">
          <div style={{ color: "var(--text-muted)", fontSize: "0.82rem" }}>
            Чистые файлы (Green)
          </div>
          <div className="stat-num" style={{ color: "#34d399" }}>
            {cleanFiles.length}
          </div>
        </div>
        <div className="stat-box">
          <div style={{ color: "var(--text-muted)", fontSize: "0.82rem" }}>
            С предупреждениями (Yellow)
          </div>
          <div className="stat-num" style={{ color: "#fbbf24" }}>
            {yellowFiles.length}
          </div>
        </div>
        <div className="stat-box">
          <div style={{ color: "var(--text-muted)", fontSize: "0.82rem" }}>
            Обнаружено угроз (Red)
          </div>
          <div className="stat-num" style={{ color: "#f87171" }}>
            {redFiles.length}
          </div>
        </div>
        <div className="stat-box">
          <div style={{ color: "var(--text-muted)", fontSize: "0.82rem" }}>
            Исключено / удалено
          </div>
          <div className="stat-num">{excludedFiles.length}</div>
        </div>
      </div>

      {yellowFiles.length > 0 && snapshot.phase !== "released" && (
        <div className="dep-warning" style={{ marginBottom: "1rem" }}>
          <div style={{ fontWeight: 700, marginBottom: "0.45rem" }}>
            Файлы с жёлтым статусом требуют вашего явного подтверждения для переноса в «Загрузки»:
          </div>
          {yellowFiles.map((yf) => (
            <label
              key={yf.fileId}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "0.55rem",
                padding: "0.3rem 0",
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
              <span style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>
                ({formatBytes(yf.sizeBytes)})
              </span>
            </label>
          ))}
        </div>
      )}

      <div
        style={{
          fontSize: "0.84rem",
          color: "var(--text-muted)",
          marginBottom: "1rem",
        }}
      >
        Политика безопасности выдачи: ни один скачанный файл{" "}
        <strong>никогда не запускается автоматически</strong>. Файлы со статусом{" "}
        <code>Red (Угроза)</code> заблокированы к выдаче, а временная папка карантина
        будет полностью удалена сразу после переноса.
      </div>

      {snapshot.phase !== "released" && (
        <button
          type="button"
          className="btn btn-success"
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
      )}

      {(lastRelease || snapshot.releasedTo) && (
        <div
          className="verdict-box"
          style={{
            marginTop: "1rem",
            borderColor: "#10b981",
            background: "rgba(16, 185, 129, 0.08)",
          }}
        >
          <strong style={{ color: "#34d399" }}>
            Выдача завершена, карантин полностью очищен!
          </strong>
          <div className="mono" style={{ marginTop: "0.35rem" }}>
            Целевая папка: {lastRelease?.targetDirectory ?? snapshot.releasedTo}
          </div>
          {lastRelease && (
            <div style={{ fontSize: "0.82rem", marginTop: "0.3rem" }}>
              Перенесено файлов: {lastRelease.releasedFiles.length} • Пропущено/исключено:{" "}
              {lastRelease.skippedFiles.length}
            </div>
          )}
        </div>
      )}
    </section>
  );
};
