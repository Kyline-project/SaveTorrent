import React from "react";
import type {
  DownloadSessionSnapshot,
  FileStageState,
  SessionPhase,
  ThreatDecisionAction,
} from "../types/models";
import { formatBytes } from "../api/tauri";
import { OctagonAlertIcon } from "./Icons";

interface Props {
  snapshot: DownloadSessionSnapshot;
  busy: boolean;
  onTogglePause: (paused: boolean) => Promise<void>;
  onEmergencyAbort: () => Promise<void>;
  onThreatDecision: (action: ThreatDecisionAction) => Promise<void>;
}

function phaseLabel(phase: SessionPhase): { text: string; cls: string } {
  switch (phase) {
    case "downloading":
      return { text: "Качается пофайлово в карантин", cls: "badge-green" };
    case "pausedOnThreat":
      return { text: "АВТОПАУЗА: Обнаружена угроза!", cls: "badge-red" };
    case "pausedByUser":
      return { text: "Пауза пользователя", cls: "badge-yellow" };
    case "awaitingRelease":
      return { text: "Проверка завершена — готово к выдаче", cls: "badge-green" };
    case "released":
      return { text: "Выпущено в «Загрузки» (карантин очищен)", cls: "badge-green" };
    case "aborted":
      return { text: "Остановлено — карантин полностью очищен", cls: "badge-red" };
    case "error":
      return { text: "Ошибка конвейера", cls: "badge-red" };
    default:
      return { text: phase, cls: "badge-neutral" };
  }
}

function fileStateBadge(state: FileStageState) {
  switch (state) {
    case "excluded":
      return <span className="badge badge-neutral">Исключён</span>;
    case "queued":
      return <span className="badge badge-neutral">В очереди</span>;
    case "downloading":
      return <span className="badge badge-yellow">Качается в карантин</span>;
    case "scanning":
      return <span className="badge badge-yellow">Сканируется (Этап 1)</span>;
    case "clean":
      return <span className="badge badge-green">Чисто</span>;
    case "suspicious":
      return <span className="badge badge-yellow">Подозрительно</span>;
    case "threat":
      return <span className="badge badge-red">Угроза!</span>;
    case "deletedInQuarantine":
      return <span className="badge badge-red">Удалён в карантине</span>;
    case "released":
      return <span className="badge badge-green">В «Загрузках»</span>;
  }
}

export const DownloadScanMonitor: React.FC<Props> = ({
  snapshot,
  busy,
  onTogglePause,
  onEmergencyAbort,
  onThreatDecision,
}) => {
  const phaseInfo = phaseLabel(snapshot.phase);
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
    <section className="panel" aria-label="Монитор загрузки и сканирования">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">
            Этап 1. Пофайловая загрузка в карантин и автоматический скан
          </h2>
          <div
            className="mono"
            style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}
          >
            {snapshot.torrentName} • Скорость:{" "}
            {formatBytes(snapshot.downloadSpeedBps)}/с • Прогресс:{" "}
            {formatBytes(snapshot.downloadedBytes)} /{" "}
            {formatBytes(snapshot.totalSelectedBytes)} ({overallPct}%)
          </div>
        </div>

        <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}>
          <span className={`badge ${phaseInfo.cls}`}>{phaseInfo.text}</span>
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
              Экстренная остановка и очистка карантина
            </button>
          )}
        </div>
      </div>

      <div className="progress-track" style={{ marginBottom: "1rem" }}>
        <div className="progress-fill" style={{ width: `${overallPct}%` }} />
      </div>

      {snapshot.errorMessage && (
        <div className="threat-banner" style={{ marginBottom: "1rem" }}>
          <strong>Ошибка:</strong> {snapshot.errorMessage}
        </div>
      )}

      {snapshot.threatPrompt && (
        <div className="threat-banner" role="alert" style={{ marginBottom: "1.1rem" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "0.55rem" }}>
            <OctagonAlertIcon size={22} color="#f87171" />
            <strong style={{ fontSize: "1rem", color: "#fecaca" }}>
              Загрузка автоматически поставлена на паузу: обнаружена угроза в файле{" "}
              <code className="mono">{snapshot.threatPrompt.fileName}</code>
            </strong>
          </div>

          <ul className="alert-list" style={{ color: "#fecaca" }}>
            {snapshot.threatPrompt.reasons.map((reason, idx) => (
              <li key={idx}>{reason}</li>
            ))}
          </ul>

          {snapshot.threatPrompt.dependencyWarning && (
            <div className="dep-warning">
              <strong>Внимание (связанный компонент):</strong>{" "}
              {snapshot.threatPrompt.dependencyWarning}
            </div>
          )}

          <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-danger"
              disabled={busy}
              onClick={() => void onThreatDecision("abortAndPurge")}
            >
              1. Остановить всё и полностью очистить карантин
            </button>
            <button
              type="button"
              className="btn btn-warning"
              disabled={busy}
              onClick={() => void onThreatDecision("excludeFileAndContinue")}
            >
              2. Исключить только этот файл и продолжить загрузку остальных
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void onThreatDecision("sendToSandbox")}
            >
              3. Отправить файл в песочницу bwrap (Этап 2)
            </button>
          </div>
        </div>
      )}

      <div style={{ overflowX: "auto" }}>
        <table className="file-table">
          <thead>
            <tr>
              <th>#</th>
              <th>Файл</th>
              <th style={{ width: "170px" }}>Прогресс в карантине</th>
              <th style={{ width: "185px" }}>Этап конвейера</th>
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
                  <td className="mono">{f.fileId + 1}</td>
                  <td>
                    <div className="mono" style={{ fontWeight: 600 }}>
                      {f.displayName}
                    </div>
                    <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                      {formatBytes(f.downloadedBytes)} / {formatBytes(f.sizeBytes)}
                    </div>
                  </td>
                  <td>
                    <div className="progress-track">
                      <div className="progress-fill" style={{ width: `${pct}%` }} />
                    </div>
                  </td>
                  <td>{fileStateBadge(f.state)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
};
