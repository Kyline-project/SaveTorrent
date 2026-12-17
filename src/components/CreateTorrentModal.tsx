import React, { useState } from "react";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { api, formatBytes } from "../api/tauri";
import type { CreateTorrentResultInfo } from "../types/models";

interface CreateTorrentModalProps {
  onClose: () => void;
}

export const CreateTorrentModal: React.FC<CreateTorrentModalProps> = ({
  onClose,
}) => {
  const [sourcePath, setSourcePath] = useState("");
  const [outputPath, setOutputPath] = useState("");
  const [name, setName] = useState("");
  const [trackersText, setTrackersText] = useState(
    "udp://tracker.opentrackr.org:1337/announce"
  );
  const [pieceKb, setPieceKb] = useState<string>("auto");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CreateTorrentResultInfo | null>(null);

  const pickFile = async () => {
    const selected = await openDialog({ multiple: false, directory: false });
    if (typeof selected === "string") {
      setSourcePath(selected);
      if (!outputPath) setOutputPath(`${selected}.torrent`);
    }
  };

  const pickFolder = async () => {
    const selected = await openDialog({ multiple: false, directory: true });
    if (typeof selected === "string") {
      setSourcePath(selected);
      if (!outputPath) setOutputPath(`${selected}.torrent`);
    }
  };

  const pickOutput = async () => {
    const dest = await saveDialog({
      defaultPath: outputPath || "release.torrent",
      filters: [{ name: "Torrent", extensions: ["torrent"] }],
    });
    if (typeof dest === "string") {
      setOutputPath(dest);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);
    if (!sourcePath.trim() || !outputPath.trim()) {
      setError("Укажите исходный файл/папку и путь для сохранения .torrent");
      return;
    }
    setBusy(true);
    try {
      const trackers = trackersText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.createTorrent({
        sourcePath: sourcePath.trim(),
        outputPath: outputPath.trim(),
        name: name.trim() || null,
        trackers,
        pieceLengthKb: pieceKb === "auto" ? null : Number(pieceKb),
      });
      setResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Создать .torrent">
      <div className="modal-window">
        <div className="modal-header">
          <span>Создать .torrent-файл</span>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Закрыть
          </button>
        </div>

        <form className="modal-body" onSubmit={handleSubmit}>
          <div className="form-field">
            <label>Исходный файл или папка</label>
            <div className="inline-form">
              <input
                type="text"
                className="input mono"
                style={{ flex: 1 }}
                value={sourcePath}
                onChange={(e) => setSourcePath(e.target.value)}
                placeholder="/home/user/..."
              />
              <button type="button" className="btn btn-sm" onClick={pickFile}>
                Файл…
              </button>
              <button type="button" className="btn btn-sm" onClick={pickFolder}>
                Папка…
              </button>
            </div>
          </div>

          <div className="form-field">
            <label>Сохранить .torrent как</label>
            <div className="inline-form">
              <input
                type="text"
                className="input mono"
                style={{ flex: 1 }}
                value={outputPath}
                onChange={(e) => setOutputPath(e.target.value)}
                placeholder="/home/user/release.torrent"
              />
              <button type="button" className="btn btn-sm" onClick={pickOutput}>
                Обзор…
              </button>
            </div>
          </div>

          <div className="form-row-2">
            <div className="form-field">
              <label>Имя раздачи (опционально)</label>
              <input
                type="text"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="По умолчанию — имя файла/папки"
              />
            </div>

            <div className="form-field">
              <label>Размер куска (piece size)</label>
              <select
                className="input"
                value={pieceKb}
                onChange={(e) => setPieceKb(e.target.value)}
              >
                <option value="auto">Автоматически</option>
                <option value="16">16 КБ</option>
                <option value="64">64 КБ</option>
                <option value="256">256 КБ</option>
                <option value="1024">1 МБ</option>
                <option value="4096">4 МБ</option>
              </select>
            </div>
          </div>

          <div className="form-field">
            <label>Трекеры (по одному URL на строку)</label>
            <textarea
              className="input mono"
              rows={3}
              value={trackersText}
              onChange={(e) => setTrackersText(e.target.value)}
            />
          </div>

          {error && <div className="banner banner-red">{error}</div>}
          {result && (
            <div className="banner banner-green">
              <strong>Готово!</strong> Файл сохранён: <span className="mono">{result.outputPath}</span>
              <div className="mono" style={{ marginTop: 4, fontSize: 11 }}>
                InfoHash: {result.infoHash} · Файлов: {result.filesCount} · Размер:{" "}
                {formatBytes(result.totalSizeBytes)}
              </div>
            </div>
          )}

          <div className="modal-footer">
            <button type="button" className="btn" onClick={onClose}>
              Отмена
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? "Хэширование..." : "Создать .torrent"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
