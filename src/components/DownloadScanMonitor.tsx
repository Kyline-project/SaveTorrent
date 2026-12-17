import React from "react";
import type {
  DownloadSessionSnapshot,
  FileStageState,
  SessionPhase,
  ThreatDecisionAction,
} from "../types/models";
import { formatBytes } from "../api/tauri";

interface Props {
  snapshot: DownloadSessionSnapshot;
  busy: boolean;
  onTogglePause: (paused: boolean) => Promise<void>;
  onEmergencyAbort: () => Promise<void>;
  onThreatDecision: (action: ThreatDecisionAction) => Promise<void>;
}

function phaseTag(phase: SessionPhase): { text: string; cls: string; dot: string } {
  switch (phase) {
    case "downloading":
      return { text: "Загрузка в карантин", cls: "tag-green", dot: "dot-green" };
    case "pausedOnThreat":
      return { text: "Автопауза · Угроза", cls: "tag-red", dot: "dot-red" };
    case "pausedByUser":
      return { text: "Пауза", cls: "tag-yellow", dot: "dot-yellow" };
    case "awaitingRelease":
      return { text: "Готово к выдаче", cls: "tag-green", dot: "dot-green" };
    case "released":
      return { text: "Выпущено", cls: "tag-green", dot: "dot-green" };
    case "aborted":
      return { text: "Очищено", cls: "tag-red", dot: "dot-red" };
    case "error":
      return { text: "Ошибка", cls: "tag-red", dot: "dot-red" };
    default:
      return { text: phase, cls: "", dot: "dot-neutral" };
  }
}

function fileStateTag(state: FileStageState) {
  switch (state) {
    case "excluded":
      return <span className="tag">Исключён</span>;
    case "queued":
      return <span className="tag">В очереди</span>;
    case "downloading":
      return (
        <span className="tag tag-yellow">
          <span className="dot dot-yellow" /> Качается
        </span>
      );
    case "scanning":
      return (
        <span className="tag tag-yellow">
          <span className="dot dot-yellow" /> Сканируется
        </span>
      );
    case "clean":
      return (
        <span className="tag tag-green">
          <span className="dot dot-green" /> Чисто
        </span>
      );
    case "suspicious":
      return (
        <span className="tag tag-yellow">
          <span className="dot dot-yellow" /> Подозрительно
        </span>
      );
    case "threat":
      return (
        <span className="tag tag-red">
          <span className="dot dot-red" /> Угроза
        </span>
      );
    case "deletedInQuarantine":
      return <span className="tag tag-red">Удалён</span>;
    case "released":
      return (
        <span className="tag tag-green">
          <span className="dot dot-green" /> Выпущен
        </span>
      );
  }
}

export const DownloadScanMonitor: React.FC<Props> = ({
  snapshot,
  busy,
  onTogglePause,
  onEmergencyAbort,
  onThreatDecision,
}) => {
  const phase = phaseTag(snapshot.phase);
  const overallPct =
    snapshot.totalSelectedBytes > 0
      ? Math.min(
          100,
          Math.round(
            (snapshot.downloadedBytes / snapshot.totalSelectedBytes) * 100
          )
        )
      : 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
      <section className="surface" aria-label="Монитор загрузки и сканирования">
        <div className="surface-header">
          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <h2 className="surface-title">Этап 1 · Пофайловый карантин</h2>
            <span className={`tag ${phase.cls}`}>
              <span className={`dot ${phase.dot}`} /> {phase.text}
            </span>
            <span className="mono tabular" style={{ color: "var(--text-muted)", fontSize: "11.5px" }}>
              {formatBytes(snapshot.downloadSpeedBps)}/с · {formatBytes(snapshot.downloadedBytes)} / {formatBytes(snapshot.totalSelectedBytes)} ({overallPct}%)
            </span>
          </div>

          <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
            {snapshot.phase === "downloading" && (
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() => void onTogglePause(true)}
              >
                Пауза
              </button>
            )}
            {snapshot.phase === "pausedByUser" && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy}
                onClick={() => void onTogglePause(false)}
              >
                Продолжить
              </button>
            )}
            {snapshot.phase !== "released" && snapshot.phase !== "aborted" && (
              <button
                type="button"
                className="btn btn-danger"
                disabled={busy}
                onClick={() => void onEmergencyAbort()}
              >
                Остановить и очистить карантин
              </button>
            )}
          </div>
        </div>

        <div className="surface-body" style={{ paddingBottom: "10px" }}>
          <div className="progress-track">
            <div
              className={`progress-fill ${
                snapshot.phase === "pausedOnThreat"
                  ? "danger"
                  : snapshot.phase === "awaitingRelease" || snapshot.phase === "released"
                  ? "ok"
                  : ""
              }`}
              style={{ width: `${overallPct}%` }}
            />
          </div>
        </div>

        {snapshot.errorMessage && (
          <div style={{ padding: "0 12px 12px" }}>
            <div className="notice-bar notice-danger">
              <strong>Ошибка:</strong> {snapshot.errorMessage}
            </div>
          </div>
        )}

        {snapshot.threatPrompt && (
          <div style={{ padding: "0 12px 12px" }}>
            <div className="threat-box" role="alert">
              <div style={{ fontWeight: 600, color: "#f3b1ad" }}>
                Автопауза: обнаружена угроза в файле{" "}
                <code className="code-chip">{snapshot.threatPrompt.fileName}</code>
              </div>

              <ul className="alert-list" style={{ color: "#f3b1ad" }}>
                {snapshot.threatPrompt.reasons.map((reason, idx) => (
                  <li key={idx}>{reason}</li>
                ))}
              </ul>

              {snapshot.threatPrompt.dependencyWarning && (
                <div className="notice-bar notice-warn">
                  <strong>Связанный компонент:</strong>{" "}
                  {snapshot.threatPrompt.dependencyWarning}
                </div>
              )}

              <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", paddingTop: "2px" }}>
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={busy}
                  onClick={() => void onThreatDecision("abortAndPurge")}
                >
                  Остановить всё и очистить карантин
                </button>
                <button
                  type="button"
                  className="btn btn-warn"
                  disabled={busy}
                  onClick={() => void onThreatDecision("excludeFileAndContinue")}
                >
                  Исключить только этот файл и продолжить
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={() => void onThreatDecision("sendToSandbox")}
                >
                  Проверить в песочнице bwrap (Этап 2)
                </button>
              </div>
            </div>
          </div>
        )}

        <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: "44px" }}>#</th>
                <th>Файл</th>
                <th style={{ width: "160px" }}>Объём</th>
                <th style={{ width: "160px" }}>Прогресс</th>
                <th style={{ width: "155px" }}>Этап</th>
              </tr>
            </thead>
            <tbody>
              {snapshot.files.map((f) => {
                const pct =
                  f.sizeBytes > 0
                    ? Math.min(100, Math.round((f.downloadedBytes / f.sizeBytes) * 100))
                    : f.selected
                    ? 100
                    : 0;
                return (
                  <tr key={f.fileId}>
                    <td className="mono tabular" style={{ color: "var(--text-muted)" }}>
                      {f.fileId + 1}
                    </td>
                    <td className="mono">{f.displayName}</td>
                    <td className="mono tabular" style={{ color: "var(--text-secondary)" }}>
                      {formatBytes(f.downloadedBytes)} / {formatBytes(f.sizeBytes)}
                    </td>
                    <td style={{ verticalAlign: "middle" }}>
                      <div className="progress-track">
                        <div
                          className={`progress-fill ${
                            f.state === "threat"
                              ? "danger"
                              : f.state === "clean" || f.state === "released"
                              ? "ok"
                              : ""
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </td>
                    <td>{fileStateTag(f.state)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
