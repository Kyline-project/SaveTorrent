import React, { useState } from "react";
import type {
  DownloadSessionSnapshot,
  PipelineFileStatus,
  SecurityStatus,
} from "../types/models";
import { formatBytes } from "../api/tauri";
import { TerminalIcon } from "./Icons";

interface Props {
  snapshot: DownloadSessionSnapshot;
  sandboxBusyFileId: number | null;
  onRunSandbox: (fileId: number) => Promise<void>;
}

function statusPill(status: SecurityStatus) {
  switch (status) {
    case "green":
      return <span className="badge badge-green">Чисто</span>;
    case "yellow":
      return <span className="badge badge-yellow">Внимание</span>;
    case "red":
      return <span className="badge badge-red">Угроза</span>;
  }
}

export const FileReportCards: React.FC<Props> = ({
  snapshot,
  sandboxBusyFileId,
  onRunSandbox,
}) => {
  const [expanded, setExpanded] = useState<Record<number, boolean>>(() => {
    const init: Record<number, boolean> = {};
    for (const f of snapshot.files) {
      if (f.effectiveStatus !== "green" || f.sandbox !== null) {
        init[f.fileId] = true;
      }
    }
    return init;
  });

  const toggle = (id: number) =>
    setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));

  const canSandbox = (f: PipelineFileStatus) =>
    snapshot.phase !== "released" &&
    snapshot.phase !== "aborted" &&
    f.state !== "excluded" &&
    f.state !== "deletedInQuarantine" &&
    f.state !== "queued" &&
    f.state !== "downloading" &&
    f.state !== "scanning";

  return (
    <section className="panel" aria-label="Детальный отчёт по файлам">
      <div className="panel-header">
        <h2 className="panel-title">
          <TerminalIcon size={20} color="#38bdf8" />
          Детальный отчёт по каждому файлу и динамическая песочница (Этап 2)
        </h2>
      </div>

      {snapshot.files.map((f) => {
        const isOpen = Boolean(expanded[f.fileId]);
        const s1 = f.stage1;
        const sb = f.sandbox;

        return (
          <div
            key={f.fileId}
            className={`report-card status-${f.effectiveStatus}`}
          >
            <button
              type="button"
              className="report-card-header"
              onClick={() => toggle(f.fileId)}
              aria-expanded={isOpen}
            >
              <div>
                <div className="mono" style={{ fontWeight: 700 }}>
                  #{f.fileId + 1} — {f.displayName}
                </div>
                <div
                  style={{
                    fontSize: "0.8rem",
                    color: "var(--text-muted)",
                    marginTop: "0.15rem",
                  }}
                >
                  Размер: {formatBytes(f.sizeBytes)} • Состояние: {f.state}
                </div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "0.6rem" }}>
                {statusPill(f.effectiveStatus)}
                <span style={{ color: "var(--text-muted)", fontSize: "0.85rem" }}>
                  {isOpen ? "Свернуть ▲" : "Подробнее ▼"}
                </span>
              </div>
            </button>

            {isOpen && (
              <div className="report-card-body">
                {f.precheckAlerts.length > 0 && (
                  <div className="verdict-box">
                    <h4>
                      <span>Этап 0: Предварительный анализ</span>
                      {statusPill(f.precheckStatus)}
                    </h4>
                    <ul className="alert-list">
                      {f.precheckAlerts.map((a, idx) => (
                        <li key={idx}>{a.message}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {s1 ? (
                  <div className="verdict-grid">
                    <div className="verdict-box">
                      <h4>
                        <span>1. Magic Bytes / MIME</span>
                        {statusPill(s1.magic.status)}
                      </h4>
                      <div>{s1.magic.summary}</div>
                      {s1.magic.detectedMime && (
                        <div className="mono" style={{ fontSize: "0.77rem", color: "var(--text-muted)", marginTop: "0.25rem" }}>
                          MIME: {s1.magic.detectedMime}
                        </div>
                      )}
                    </div>

                    <div className="verdict-box">
                      <h4>
                        <span>2. Статический анализ (PE/ELF/скрипт)</span>
                        {statusPill(s1.staticAnalysis.status)}
                      </h4>
                      <div>{s1.staticAnalysis.summary}</div>
                      {s1.staticAnalysis.maxSectionEntropy !== null && (
                        <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "0.25rem" }}>
                          Макс. энтропия секций: {s1.staticAnalysis.maxSectionEntropy} / 8.00
                        </div>
                      )}
                      {s1.staticAnalysis.suspiciousImports.length > 0 && (
                        <div className="mono" style={{ fontSize: "0.76rem", color: "#fcd34d", marginTop: "0.25rem" }}>
                          Импорты: {s1.staticAnalysis.suspiciousImports.join(", ")}
                        </div>
                      )}
                    </div>

                    <div className="verdict-box">
                      <h4>
                        <span>3. Безопасная распаковка архивов/инсталляторов</span>
                        {statusPill(s1.unpacker.status)}
                      </h4>
                      <div>{s1.unpacker.summary}</div>
                      {s1.unpacker.nestedFindings.length > 0 && (
                        <ul className="alert-list">
                          {s1.unpacker.nestedFindings.map((nf, i) => (
                            <li key={i}>
                              <code>{nf.innerPath}</code>: {nf.reasons.join("; ")}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="verdict-box">
                      <h4>
                        <span>4. Антивирус ClamAV</span>
                        {statusPill(s1.clamav.status)}
                      </h4>
                      <div>{s1.clamav.summary}</div>
                    </div>

                    <div className="verdict-box">
                      <h4>
                        <span>5. Правила YARA ({s1.yara.rulesEvaluated})</span>
                        {statusPill(s1.yara.status)}
                      </h4>
                      <div>{s1.yara.summary}</div>
                      {s1.yara.matches.length > 0 && (
                        <ul className="alert-list">
                          {s1.yara.matches.map((m, i) => (
                            <li key={i}>
                              <strong>{m.ruleName}</strong> [{m.severity}]:{" "}
                              {m.description}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="verdict-box">
                      <h4>
                        <span>6. SHA-256 и онлайн-репутация хэша</span>
                        {statusPill(s1.reputation.status)}
                      </h4>
                      <div className="mono" style={{ fontSize: "0.75rem", wordBreak: "break-all" }}>
                        SHA-256: {s1.reputation.sha256}
                      </div>
                      <div style={{ marginTop: "0.25rem" }}>{s1.reputation.summary}</div>
                    </div>
                  </div>
                ) : (
                  <div style={{ fontSize: "0.84rem", color: "var(--text-muted)", marginTop: "0.6rem" }}>
                    Отчёт Этапа 1 появится сразу после докачки файла в карантин.
                  </div>
                )}

                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    flexWrap: "wrap",
                    gap: "0.65rem",
                    paddingTop: "0.4rem",
                  }}
                >
                  <span style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                    Этап 2: Изолированный запуск в bubblewrap (<code>--unshare-net</code>, одноразовый{" "}
                    <code>tmpfs</code>, без доступа к <code>$HOME</code>; Windows PE/MSI — через Wine)
                  </span>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={
                      !canSandbox(f) || sandboxBusyFileId !== null
                    }
                    onClick={() => void onRunSandbox(f.fileId)}
                  >
                    {sandboxBusyFileId === f.fileId
                      ? "Выполняется в песочнице bwrap..."
                      : "Проверить в песочнице"}
                  </button>
                </div>

                {sb && (
                  <div className="verdict-box" style={{ borderColor: "#38bdf8" }}>
                    <h4>
                      <span>
                        Отчёт динамической песочницы ({sb.backend}) — {sb.durationMs} мс
                      </span>
                      {statusPill(sb.status)}
                    </h4>
                    <div className="mono" style={{ fontSize: "0.78rem", marginBottom: "0.45rem" }}>
                      Команда: {sb.executedCommand} • Код завершения:{" "}
                      {sb.exitCode ?? "убит по таймауту"} • Таймаут:{" "}
                      {sb.timedOut ? "Да" : "Нет"}
                    </div>

                    {sb.riskFlags.length > 0 && (
                      <div style={{ marginBottom: "0.45rem", color: "#fca5a5" }}>
                        <strong>Поведенческие флаги риска:</strong>
                        <ul className="alert-list">
                          {sb.riskFlags.map((rf, idx) => (
                            <li key={idx}>{rf}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <div className="verdict-grid">
                      <div>
                        <strong>Дочерние процессы ({sb.spawnedProcesses.length}):</strong>
                        {sb.spawnedProcesses.length === 0 ? (
                          <div style={{ color: "var(--text-muted)" }}>Не зафиксировано</div>
                        ) : (
                          <ul className="alert-list mono">
                            {sb.spawnedProcesses.map((p, i) => (
                              <li key={i}>{p}</li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div>
                        <strong>Изменения файловой системы ({sb.fileChanges.length}):</strong>
                        {sb.fileChanges.length === 0 ? (
                          <div style={{ color: "var(--text-muted)" }}>Файлы не создавались</div>
                        ) : (
                          <ul className="alert-list mono">
                            {sb.fileChanges.map((fc, i) => (
                              <li
                                key={i}
                                style={{
                                  color: fc.persistenceSuspect ? "#f87171" : "inherit",
                                }}
                              >
                                [{fc.changeKind}] {fc.path}{" "}
                                {fc.persistenceSuspect ? "⚠️ АВТОЗАПУСК" : ""}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div>
                        <strong>Сетевые обращения ({sb.networkAttempts.length}):</strong>
                        {sb.networkAttempts.length === 0 ? (
                          <div style={{ color: "var(--text-muted)" }}>Попыток нет</div>
                        ) : (
                          <ul className="alert-list mono">
                            {sb.networkAttempts.map((na, i) => (
                              <li key={i}>{na}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })}
    </section>
  );
};
