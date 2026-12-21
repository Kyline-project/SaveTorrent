import React, { useState } from "react";
import { formatBytes, formatEta } from "../api/tauri";
import type {
  DownloadSessionSnapshot,
  ReleaseResult,
  ReportExportFormat,
  ThreatDecisionAction,
} from "../types/models";
import { DownloadScanMonitor } from "./DownloadScanMonitor";
import { FileReportCards } from "./FileReportCards";
import { ReleaseSummaryPanel } from "./ReleaseSummaryPanel";

export type InspectorTab =
  | "general"
  | "trackers"
  | "peers"
  | "files"
  | "reports"
  | "release";

interface TorrentInspectorProps {
  snapshot: DownloadSessionSnapshot | null;
  categories: string[];
  activeTab: InspectorTab;
  onTabChange: (tab: InspectorTab) => void;
  busy: boolean;
  sandboxBusyFileId: number | null;
  lastRelease: ReleaseResult | null;
  onTogglePause: (paused: boolean) => Promise<void>;
  onEmergencyAbort: () => Promise<void>;
  onThreatDecision: (action: ThreatDecisionAction) => Promise<void>;
  onRunSandbox: (fileId: number) => Promise<void>;
  onRelease: (approvedYellowIds: number[]) => Promise<void>;
  onExport: (
    format: ReportExportFormat,
    destinationPath?: string | null
  ) => Promise<string>;
  onChangeCategory: (category: string) => void;
  onChangeTags: (tags: string[]) => void;
  onChangeSpeedLimit: (limitKbps: number) => void;
  onAddTracker: (url: string) => void;
  onRemoveTracker: (url: string) => void;
}

const SpeedGraph: React.FC<{
  samples: Array<{ timestampMs: number; downloadBps: number }>;
}> = ({ samples }) => {
  const width = 380;
  const height = 74;
  const maxBps = Math.max(1024, ...samples.map((s) => s.downloadBps));
  const points =
    samples.length >= 2
      ? samples
          .map((s, idx) => {
            const x = (idx / (samples.length - 1)) * width;
            const y = height - 6 - (s.downloadBps / maxBps) * (height - 14);
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(" ")
      : `0,${height - 6} ${width},${height - 6}`;

  const areaPoints = `0,${height - 4} ${points} ${width},${height - 4}`;

  return (
    <div className="speed-graph-box">
      <div className="speed-graph-head">
        <span>График скорости (60с)</span>
        <span className="mono tabular">Пик: {formatBytes(maxBps)}/с</span>
      </div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="speed-graph-svg"
        preserveAspectRatio="none"
        aria-label="График скорости загрузки"
      >
        <line x1="0" y1={height / 2} x2={width} y2={height / 2} stroke="#2a2a31" strokeWidth="1" strokeDasharray="3 3" />
        <polygon points={areaPoints} fill="rgba(63, 185, 80, 0.14)" />
        <polyline
          points={points}
          fill="none"
          stroke="#3fb950"
          strokeWidth="1.75"
          strokeLinejoin="round"
        />
      </svg>
    </div>
  );
};

export const TorrentInspector: React.FC<TorrentInspectorProps> = ({
  snapshot,
  categories,
  activeTab,
  onTabChange,
  busy,
  sandboxBusyFileId,
  lastRelease,
  onTogglePause,
  onEmergencyAbort,
  onThreatDecision,
  onRunSandbox,
  onRelease,
  onExport,
  onChangeCategory,
  onChangeTags,
  onChangeSpeedLimit,
  onAddTracker,
  onRemoveTracker,
}) => {
  const [newTrackerUrl, setNewTrackerUrl] = useState("");
  const [tagInput, setTagInput] = useState("");
  const [limitInput, setLimitInput] = useState<string>("");

  if (!snapshot) {
    return (
      <div className="inspector-empty">
        Выберите раздачу в списке выше, чтобы открыть свойства, трекеры, пиры, карантин и песочницу.
      </div>
    );
  }

  const trackers = snapshot.trackers ?? [];
  const peers = snapshot.peers ?? [];
  const tags = snapshot.tags ?? [];
  const speedHistory = snapshot.speedHistory ?? [];
  const pct =
    snapshot.totalSelectedBytes > 0
      ? Math.min(
          100,
          Math.round(
            (snapshot.downloadedBytes / snapshot.totalSelectedBytes) * 100
          )
        )
      : 100;

  const handleAddTag = (e: React.FormEvent) => {
    e.preventDefault();
    const t = tagInput.trim();
    if (!t) return;
    if (!tags.includes(t)) {
      onChangeTags([...tags, t]);
    }
    setTagInput("");
  };

  const handleRemoveTag = (tag: string) => {
    onChangeTags(tags.filter((x) => x !== tag));
  };

  const handleApplyLimit = (e: React.FormEvent) => {
    e.preventDefault();
    const val = Math.max(0, Number(limitInput) || 0);
    onChangeSpeedLimit(val);
    setLimitInput("");
  };

  const handleAddTrackerSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const url = newTrackerUrl.trim();
    if (!url) return;
    onAddTracker(url);
    setNewTrackerUrl("");
  };

  const threatCount = snapshot.files.filter((f) => f.state === "threat").length;

  return (
    <div className="inspector-shell">
      <div className="inspector-tabs" role="tablist" aria-label="Свойства раздачи">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "general"}
          className={`inspector-tab ${activeTab === "general" ? "active" : ""}`}
          onClick={() => onTabChange("general")}
        >
          Общие
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "trackers"}
          className={`inspector-tab ${activeTab === "trackers" ? "active" : ""}`}
          onClick={() => onTabChange("trackers")}
        >
          Трекеры ({trackers.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "peers"}
          className={`inspector-tab ${activeTab === "peers" ? "active" : ""}`}
          onClick={() => onTabChange("peers")}
        >
          Пиры ({snapshot.peersConnected ?? 0}/{snapshot.peersTotal ?? peers.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "files"}
          className={`inspector-tab ${activeTab === "files" ? "active" : ""}`}
          onClick={() => onTabChange("files")}
        >
          Файлы и карантин ({snapshot.files.length})
          {threatCount > 0 && <span className="dot dot-red" style={{ marginLeft: 6 }} />}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "reports"}
          className={`inspector-tab ${activeTab === "reports" ? "active" : ""}`}
          onClick={() => onTabChange("reports")}
        >
          Отчёт и bwrap
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "release"}
          className={`inspector-tab ${activeTab === "release" ? "active" : ""}`}
          onClick={() => onTabChange("release")}
        >
          Выдача в «Загрузки»
        </button>
      </div>

      <div className="inspector-body">
        {activeTab === "general" && (
          <div className="general-grid">
            <div className="general-col">
              <div className="general-section-title">Передача</div>
              <div className="kv-grid">
                <span className="kv-label">Прогресс:</span>
                <span className="mono tabular">
                  {pct}% ({formatBytes(snapshot.downloadedBytes)} /{" "}
                  {formatBytes(snapshot.totalSelectedBytes)})
                </span>
                <span className="kv-label">Скорость загрузки:</span>
                <span className="mono tabular">
                  {formatBytes(snapshot.downloadSpeedBps)}/с
                </span>
                <span className="kv-label">Осталось (ETA):</span>
                <span className="mono tabular">
                  {formatEta(snapshot.etaSeconds)}
                </span>
                <span className="kv-label">Пиры:</span>
                <span className="mono tabular">
                  {snapshot.peersConnected ?? 0} активн. / {snapshot.peersTotal ?? 0} всего
                </span>
                <span className="kv-label">Режим:</span>
                <span>Только загрузка (карантин 0600, без отдачи)</span>
                <span className="kv-label">Лимит раздачи:</span>
                <form className="inline-form" onSubmit={handleApplyLimit}>
                  <input
                    type="number"
                    min={0}
                    className="input input-sm mono"
                    style={{ width: 96 }}
                    placeholder={
                      snapshot.downloadLimitKbps
                        ? String(snapshot.downloadLimitKbps)
                        : "0 = ∞"
                    }
                    value={limitInput}
                    onChange={(e) => setLimitInput(e.target.value)}
                  />
                  <span className="hint-inline">
                    КБ/с (тек.:{" "}
                    {snapshot.downloadLimitKbps
                      ? `${snapshot.downloadLimitKbps} КБ/с`
                      : "без лимита"}
                    )
                  </span>
                  <button type="submit" className="btn btn-sm">
                    Применить
                  </button>
                </form>
              </div>
              <SpeedGraph samples={speedHistory} />
            </div>

            <div className="general-col">
              <div className="general-section-title">Метаданные и организация</div>
              <div className="kv-grid">
                <span className="kv-label">Info Hash:</span>
                <span className="mono break-all">{snapshot.infoHash}</span>
                <span className="kv-label">Размер куска:</span>
                <span className="mono tabular">
                  {snapshot.pieceLength ? formatBytes(snapshot.pieceLength) : "—"}
                </span>
                <span className="kv-label">Приватность:</span>
                <span>{snapshot.isPrivate ? "Приватная (DHT откл.)" : "Публичная (DHT/LSD)"}</span>
                <span className="kv-label">Добавлено:</span>
                <span className="mono">
                  {snapshot.addedAt
                    ? new Date(snapshot.addedAt).toLocaleString("ru-RU")
                    : "—"}
                </span>
                <span className="kv-label">Папка выдачи:</span>
                <span className="mono break-all">
                  {snapshot.releasedTo ?? "Ещё не выпущено (в карантине)"}
                </span>
                <span className="kv-label">Категория:</span>
                <select
                  className="input input-sm"
                  value={snapshot.category ?? ""}
                  onChange={(e) => onChangeCategory(e.target.value)}
                >
                  <option value="">Без категории</option>
                  {categories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
                <span className="kv-label">Теги:</span>
                <div>
                  <div className="tags-row">
                    {tags.length === 0 && (
                      <span className="hint-inline">Нет тегов</span>
                    )}
                    {tags.map((tag) => (
                      <span key={tag} className="tag-chip">
                        {tag}
                        <button
                          type="button"
                          className="tag-remove"
                          onClick={() => handleRemoveTag(tag)}
                          aria-label={`Удалить тег ${tag}`}
                        >
                          ×
                        </button>
                      </span>
                    ))}
                  </div>
                  <form className="inline-form" style={{ marginTop: 6 }} onSubmit={handleAddTag}>
                    <input
                      type="text"
                      className="input input-sm"
                      placeholder="Добавить тег..."
                      value={tagInput}
                      onChange={(e) => setTagInput(e.target.value)}
                    />
                    <button type="submit" className="btn btn-sm">
                      + Тег
                    </button>
                  </form>
                </div>
              </div>
            </div>
          </div>
        )}

        {activeTab === "trackers" && (
          <div className="inspector-pane-pad">
            <form className="inline-form" style={{ marginBottom: 10 }} onSubmit={handleAddTrackerSubmit}>
              <input
                type="text"
                className="input input-sm mono"
                style={{ flex: 1 }}
                placeholder="udp://tracker.opentrackr.org:1337/announce или http(s)://..."
                value={newTrackerUrl}
                onChange={(e) => setNewTrackerUrl(e.target.value)}
              />
              <button type="submit" className="btn btn-sm btn-primary">
                + Добавить трекер
              </button>
            </form>
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: 52 }}>Tier</th>
                  <th>URL трекера</th>
                  <th style={{ width: 110 }}>Статус</th>
                  <th style={{ width: 200 }}>Сообщение</th>
                  <th style={{ width: 90 }} />
                </tr>
              </thead>
              <tbody>
                {trackers.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="empty-cell">
                      Трекеры отсутствуют — поиск пиров выполняется через DHT/LSD.
                    </td>
                  </tr>
                ) : (
                  trackers.map((tr) => (
                    <tr key={tr.url}>
                      <td className="mono tabular">{tr.tier}</td>
                      <td className="mono break-all">{tr.url}</td>
                      <td>
                        <span className="pill pill-green">{tr.status}</span>
                      </td>
                      <td className="text-muted">{tr.message}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onRemoveTracker(tr.url)}
                        >
                          Удалить
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {activeTab === "peers" && (
          <div className="inspector-pane-pad">
            <table className="data-table">
              <thead>
                <tr>
                  <th>IP : Порт</th>
                  <th>Клиент</th>
                  <th style={{ width: 110 }}>Состояние</th>
                  <th style={{ width: 90 }}>Протокол</th>
                  <th style={{ width: 120 }}>Скачано</th>
                </tr>
              </thead>
              <tbody>
                {peers.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="empty-cell">
                      Нет активных подключений к пирам (раздача на паузе, завершена или идёт поиск пиров).
                    </td>
                  </tr>
                ) : (
                  peers.map((p) => (
                    <tr key={p.address}>
                      <td className="mono">{p.address}</td>
                      <td>{p.client}</td>
                      <td>
                        <span
                          className={`pill ${
                            p.state === "live"
                              ? "pill-green"
                              : p.state === "connecting" || p.state === "queued"
                                ? "pill-yellow"
                                : "pill-neutral"
                          }`}
                        >
                          {p.state}
                        </span>
                      </td>
                      <td className="mono">{p.connKind}</td>
                      <td className="mono tabular">
                        {formatBytes(p.downloadedBytes)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {activeTab === "files" && (
          <DownloadScanMonitor
            snapshot={snapshot}
            onTogglePause={onTogglePause}
            onEmergencyAbort={onEmergencyAbort}
            onThreatDecision={onThreatDecision}
            busy={busy}
          />
        )}

        {activeTab === "reports" && (
          <FileReportCards
            snapshot={snapshot}
            onRunSandbox={onRunSandbox}
            sandboxBusyFileId={sandboxBusyFileId}
          />
        )}

        {activeTab === "release" && (
          <ReleaseSummaryPanel
            snapshot={snapshot}
            lastRelease={lastRelease}
            onRelease={onRelease}
            onExport={onExport}
            busy={busy}
          />
        )}
      </div>
    </div>
  );
};
