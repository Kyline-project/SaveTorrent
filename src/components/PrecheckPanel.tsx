import React, { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import type { PrecheckReport, SecurityStatus } from "../types/models";
import { formatBytes } from "../api/tauri";

interface Props {
  precheck: PrecheckReport | null;
  busy: boolean;
  onOpenTorrentPath: (path: string) => Promise<void>;
  onOpenTorrentBytes: (bytes: number[]) => Promise<void>;
  onResolveMagnet: (magnet: string) => Promise<void>;
  onStartDownload: (precheckToken: string, selectedFileIds: number[]) => Promise<void>;
}

function riskTag(status: SecurityStatus) {
  switch (status) {
    case "green":
      return (
        <span className="tag tag-green">
          <span className="dot dot-green" /> Норма
        </span>
      );
    case "yellow":
      return (
        <span className="tag tag-yellow">
          <span className="dot dot-yellow" /> Внимание
        </span>
      );
    case "red":
      return (
        <span className="tag tag-red">
          <span className="dot dot-red" /> Риск
        </span>
      );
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
      // Fallback handled by file input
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

  const unselectAll = () => setSelectedIds({});

  const chosenIds = precheck
    ? precheck.files
        .filter((f) => selectedIds[f.fileId] && f.sanitizedRelativePath !== null)
        .map((f) => f.fileId)
    : [];

  return (
    <section className="surface" aria-label="Добавление раздачи и Pre-check">
      <div className="surface-header">
        <h2 className="surface-title">Этап 0 · Источник раздачи и Pre-check</h2>
        <div style={{ display: "flex", gap: "6px" }}>
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleNativeFileDialog}
            disabled={busy}
          >
            Открыть .torrent
          </button>
          <label className="btn" style={{ cursor: busy ? "not-allowed" : "pointer" }}>
            Файл с диска
            <input
              type="file"
              accept=".torrent"
              onChange={handleBrowserFileInput}
              disabled={busy}
              style={{ display: "none" }}
            />
          </label>
        </div>
      </div>

      <div className="surface-body" style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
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
            placeholder="magnet:?xt=urn:btih:... (метаданные без загрузки данных)"
            value={magnetInput}
            onChange={(e) => setMagnetInput(e.target.value)}
            disabled={busy}
          />
          <button
            type="submit"
            className="btn"
            disabled={busy || !magnetInput.trim()}
          >
            {busy ? "Разбор..." : "Проверить Magnet"}
          </button>
        </form>

        {precheck && (
          <>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "8px",
                paddingTop: "6px",
                borderTop: "1px solid var(--border)",
              }}
            >
              <div>
                <div style={{ fontWeight: 600, fontSize: "13.5px" }}>
                  {precheck.torrentName}
                </div>
                <div className="mono tabular" style={{ color: "var(--text-muted)", fontSize: "11.5px" }}>
                  hash: {precheck.infoHash} · размер: {formatBytes(precheck.totalSizeBytes)} · файлов: {precheck.files.length} · трекеров: {precheck.trackersCount}
                </div>
              </div>
              <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                <button type="button" className="btn" onClick={selectSafeOnly}>
                  Только безопасные
                </button>
                <button type="button" className="btn" onClick={selectAllValid}>
                  Все допустимые
                </button>
                <button type="button" className="btn" onClick={unselectAll}>
                  Снять все
                </button>
                <button
                  type="button"
                  className="btn btn-ok"
                  disabled={busy || chosenIds.length === 0}
                  onClick={() =>
                    void onStartDownload(precheck.precheckToken, chosenIds)
                  }
                >
                  Скачать в карантин ({chosenIds.length})
                </button>
              </div>
            </div>

            {precheck.trackerWarning && (
              <div className="notice-bar notice-warn" role="status">
                <strong>Метаданные трекеров:</strong> {precheck.trackerWarning}
              </div>
            )}

            <div
              style={{
                border: "1px solid var(--border)",
                borderRadius: "var(--radius-sm)",
                overflow: "auto",
                maxHeight: "340px",
              }}
            >
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: "36px" }}></th>
                    <th>Путь и предупреждения Pre-check</th>
                    <th style={{ width: "100px" }}>Размер</th>
                    <th style={{ width: "115px" }}>Оценка</th>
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
                          <div className="mono">{f.displayName}</div>
                          {f.dependencyHint && (
                            <div style={{ fontSize: "11.5px", color: "var(--warn)", marginTop: "2px" }}>
                              {f.dependencyHint}
                            </div>
                          )}
                          {f.alerts.length > 0 && (
                            <ul className="alert-list">
                              {f.alerts.map((a, idx) => (
                                <li
                                  key={idx}
                                  style={{
                                    color:
                                      a.status === "red"
                                        ? "var(--danger)"
                                        : "var(--warn)",
                                  }}
                                >
                                  {a.message}
                                </li>
                              ))}
                            </ul>
                          )}
                        </td>
                        <td className="mono tabular" style={{ color: "var(--text-secondary)" }}>
                          {formatBytes(f.sizeBytes)}
                        </td>
                        <td>{riskTag(f.precheckStatus)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </section>
  );
};
