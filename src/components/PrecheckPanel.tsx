import React, { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import type { PrecheckReport, SecurityStatus } from "../types/models";
import { formatBytes } from "../api/tauri";
import { AlertTriangleIcon, FolderIcon } from "./Icons";

interface Props {
  precheck: PrecheckReport | null;
  busy: boolean;
  onOpenTorrentPath: (path: string) => Promise<void>;
  onOpenTorrentBytes: (bytes: number[]) => Promise<void>;
  onResolveMagnet: (magnet: string) => Promise<void>;
  onStartDownload: (precheckToken: string, selectedFileIds: number[]) => Promise<void>;
}

function statusBadge(status: SecurityStatus) {
  switch (status) {
    case "green":
      return <span className="badge badge-green">Безопасно</span>;
    case "yellow":
      return <span className="badge badge-yellow">Подозрительно</span>;
    case "red":
      return <span className="badge badge-red">Высокий риск</span>;
  }
}

export const PrecheckPanel: React.FC<Props> = ({
  precheck,
  busy,
  onOpenTorrentPath,
  onOpenTorrentBytes,
  onResolveMagnet,
  onStartDownload,
}) => {
  const [magnetInput, setMagnetInput] = useState("");
  const [selectedIds, setSelectedIds] = useState<Record<number, boolean>>({});
  const [activeToken, setActiveToken] = useState<string | null>(null);

  if (precheck && precheck.precheckToken !== activeToken) {
    const initial: Record<number, boolean> = {};
    for (const f of precheck.files) {
      initial[f.fileId] = f.recommendedSelected;
    }
    setActiveToken(precheck.precheckToken);
    setSelectedIds(initial);
  }

  const handleNativeFileDialog = async () => {
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: "BitTorrent", extensions: ["torrent"] }],
      });
      if (typeof selected === "string" && selected) {
        await onOpenTorrentPath(selected);
      }
    } catch {
      // Browser fallback handled by hidden file input
    }
  };

  const handleBrowserFileInput = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const buf = await file.arrayBuffer();
    const bytes = Array.from(new Uint8Array(buf));
    await onOpenTorrentBytes(bytes);
    e.target.value = "";
  };

  const toggleFile = (fileId: number, checked: boolean) => {
    setSelectedIds((prev) => ({ ...prev, [fileId]: checked }));
  };

  const selectSafeOnly = () => {
    if (!precheck) return;
    const next: Record<number, boolean> = {};
    for (const f of precheck.files) {
      next[f.fileId] =
        f.precheckStatus === "green" && f.sanitizedRelativePath !== null;
    }
    setSelectedIds(next);
  };

  const selectAllValid = () => {
    if (!precheck) return;
    const next: Record<number, boolean> = {};
    for (const f of precheck.files) {
      next[f.fileId] = f.sanitizedRelativePath !== null;
    }
    setSelectedIds(next);
  };

  const unselectAll = () => {
    setSelectedIds({});
  };

  const chosenIds = precheck
    ? precheck.files
        .filter((f) => selectedIds[f.fileId] && f.sanitizedRelativePath !== null)
        .map((f) => f.fileId)
    : [];

  return (
    <section className="panel" aria-label="Добавление раздачи и Pre-check">
      <div className="panel-header">
        <h2 className="panel-title">
          <FolderIcon size={20} color="#38bdf8" />
          Этап 0. Добавление раздачи и предварительный анализ (Pre-check)
        </h2>
      </div>

      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: "0.85rem",
          marginBottom: precheck ? "1.25rem" : 0,
        }}
      >
        <div className="input-row">
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleNativeFileDialog}
            disabled={busy}
          >
            Открыть .torrent через диалог ОС
          </button>
          <label className="btn" style={{ cursor: busy ? "not-allowed" : "pointer" }}>
            Загрузить .torrent файл
            <input
              type="file"
              accept=".torrent"
              onChange={handleBrowserFileInput}
              disabled={busy}
              style={{ display: "none" }}
            />
          </label>
        </div>

        <form
          className="input-row"
          onSubmit={(e) => {
            e.preventDefault();
            if (magnetInput.trim()) {
              void onResolveMagnet(magnetInput.trim());
            }
          }}
        >
          <input
            type="text"
            className="text-input mono"
            placeholder="magnet:?xt=urn:btih:... (получение только метаданных в изоляции)"
            value={magnetInput}
            onChange={(e) => setMagnetInput(e.target.value)}
            disabled={busy}
          />
          <button
            type="submit"
            className="btn"
            disabled={busy || !magnetInput.trim()}
          >
            {busy ? "Анализ метаданных..." : "Проверить Magnet"}
          </button>
        </form>
      </div>

      {precheck && (
        <div
          style={{
            borderTop: "1px solid var(--border)",
            paddingTop: "1.1rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.95rem",
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "0.75rem",
            }}
          >
            <div>
              <div style={{ fontSize: "1.05rem", fontWeight: 700 }}>
                {precheck.torrentName}
              </div>
              <div
                className="mono"
                style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}
              >
                Info-Hash: {precheck.infoHash} • Общий размер:{" "}
                {formatBytes(precheck.totalSizeBytes)} • Файлов:{" "}
                {precheck.files.length} • Трекеров: {precheck.trackersCount}
              </div>
            </div>
            <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
              <button type="button" className="btn" onClick={selectSafeOnly}>
                Только безопасные
              </button>
              <button type="button" className="btn" onClick={selectAllValid}>
                Выбрать все допустимые
              </button>
              <button type="button" className="btn" onClick={unselectAll}>
                Снять все
              </button>
            </div>
          </div>

          {precheck.trackerWarning && (
            <div className="dep-warning" role="status">
              <strong>Метаданные трекеров:</strong> {precheck.trackerWarning}
            </div>
          )}

          <div style={{ overflowX: "auto" }}>
            <table className="file-table">
              <thead>
                <tr>
                  <th style={{ width: "44px" }}>Выбор</th>
                  <th>Файл и предупреждения Этапа 0</th>
                  <th style={{ width: "120px" }}>Размер</th>
                  <th style={{ width: "145px" }}>Оценка до загрузки</th>
                </tr>
              </thead>
              <tbody>
                {precheck.files.map((f) => {
                  const disabled = f.sanitizedRelativePath === null;
                  const checked = Boolean(selectedIds[f.fileId]) && !disabled;
                  return (
                    <tr key={f.fileId}>
                      <td>
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={disabled || busy}
                          onChange={(e) => toggleFile(f.fileId, e.target.checked)}
                          aria-label={`Выбрать ${f.displayName}`}
                        />
                      </td>
                      <td>
                        <div className="mono" style={{ fontWeight: 600 }}>
                          {f.displayName}
                        </div>
                        {f.dependencyHint && (
                          <div
                            style={{
                              fontSize: "0.78rem",
                              color: "#fcd34d",
                              marginTop: "0.2rem",
                            }}
                          >
                            <AlertTriangleIcon size={13} /> {f.dependencyHint}
                          </div>
                        )}
                        {f.alerts.length > 0 && (
                          <ul className="alert-list">
                            {f.alerts.map((a, idx) => (
                              <li
                                key={idx}
                                style={{
                                  color:
                                    a.status === "red" ? "#fca5a5" : "#fde68a",
                                }}
                              >
                                {a.message}
                              </li>
                            ))}
                          </ul>
                        )}
                      </td>
                      <td className="mono">{formatBytes(f.sizeBytes)}</td>
                      <td>{statusBadge(f.precheckStatus)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "0.75rem",
            }}
          >
            <span style={{ fontSize: "0.86rem", color: "var(--text-muted)" }}>
              Выбрано файлов для пофайловой загрузки в изолированный карантин (0600):{" "}
              <strong>{chosenIds.length}</strong> из {precheck.files.length}
            </span>
            <button
              type="button"
              className="btn btn-success"
              disabled={busy || chosenIds.length === 0}
              onClick={() =>
                void onStartDownload(precheck.precheckToken, chosenIds)
              }
            >
              Начать пофайловую загрузку в карантин ({chosenIds.length})
            </button>
          </div>
        </div>
      )}
    </section>
  );
};
