import React, { useState } from "react";
import type {
  DownloadSessionSnapshot,
  PipelineFileStatus,
  SecurityStatus,
} from "../types/models";
import { formatBytes } from "../api/tauri";

interface Props {
  snapshot: DownloadSessionSnapshot;
  sandboxBusyFileId: number | null;
  onRunSandbox: (fileId: number) => Promise<void>;
}

function dotCls(status: SecurityStatus): string {
  switch (status) {
    case "green":
      return "dot-green";
    case "yellow":
      return "dot-yellow";
    case "red":
      return "dot-red";
  }
}

function statusTag(status: SecurityStatus) {
  switch (status) {
    case "green":
      return (
        <span className="tag tag-green">
          <span className="dot dot-green" /> Чисто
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
          <span className="dot dot-red" /> Угроза
        </span>
      );
  }
}

export const FileReportCards: React.FC<Props> = ({
  snapshot,
  sandboxBusyFileId,
  onRunSandbox,
}) => {
  const defaultSelectedId =
    snapshot.files.find((f) => f.effectiveStatus === "red")?.fileId ??
    snapshot.files.find((f) => f.effectiveStatus === "yellow")?.fileId ??
    snapshot.files[0]?.fileId ??
    0;

  const [selectedId, setSelectedId] = useState<number>(defaultSelectedId);

  const selectedFile: PipelineFileStatus | undefined =
    snapshot.files.find((f) => f.fileId === selectedId) ?? snapshot.files[0];

  const canSandbox = (f: PipelineFileStatus) =>
    snapshot.phase !== "released" &&
    snapshot.phase !== "aborted" &&
    f.state !== "excluded" &&
    f.state !== "deletedInQuarantine" &&
    f.state !== "queued" &&
    f.state !== "downloading" &&
    f.state !== "scanning";

  if (!selectedFile) {
    return <div className="empty-state">Файлы в раздаче отсутствуют.</div>;
  }

  const s1 = selectedFile.stage1;
  const sb = selectedFile.sandbox;

  return (
    <div className="split-view" aria-label="Детальный отчёт по файлам">
      <aside className="split-list" aria-label="Список файлов раздачи">
        {snapshot.files.map((f) => (
          <button
            key={f.fileId}
            type="button"
            className={`split-list-item ${
              f.fileId === selectedFile.fileId ? "selected" : ""
            }`}
            onClick={() => setSelectedId(f.fileId)}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "7px" }}>
              <span className={`dot ${dotCls(f.effectiveStatus)}`} />
              <span
                className="mono"
                style={{
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                  fontWeight: 500,
                }}
              >
                {f.displayName}
              </span>
            </div>
            <div
              className="tabular"
              style={{
                display: "flex",
                justifyContent: "space-between",
                fontSize: "11px",
                color: "var(--text-muted)",
                paddingLeft: "14px",
              }}
            >
              <span>{formatBytes(f.sizeBytes)}</span>
              <span>{f.sandbox ? "bwrap ✓" : f.state}</span>
            </div>
          </button>
        ))}
      </aside>

      <div className="split-detail">
        <div className="surface">
          <div className="surface-header">
            <div style={{ display: "flex", alignItems: "center", gap: "8px", minWidth: 0 }}>
              <span className="mono" style={{ fontWeight: 600, wordBreak: "break-all" }}>
                #{selectedFile.fileId + 1} · {selectedFile.displayName}
              </span>
              {statusTag(selectedFile.effectiveStatus)}
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!canSandbox(selectedFile) || sandboxBusyFileId !== null}
              onClick={() => void onRunSandbox(selectedFile.fileId)}
            >
              {sandboxBusyFileId === selectedFile.fileId
                ? "Запуск в bwrap..."
                : "Проверить в песочнице"}
            </button>
          </div>

          {selectedFile.precheckAlerts.length > 0 && (
            <div className="surface-body" style={{ borderBottom: "1px solid var(--border)" }}>
              <div style={{ fontSize: "11.5px", fontWeight: 600, color: "var(--text-secondary)", marginBottom: "4px" }}>
                Предупреждения Этапа 0 (Pre-check):
              </div>
              <ul className="alert-list">
                {selectedFile.precheckAlerts.map((a, i) => (
                  <li
                    key={i}
                    style={{
                      color: a.status === "red" ? "var(--danger)" : "var(--warn)",
                    }}
                  >
                    {a.message}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {s1 ? (
            <div className="kv-grid">
              <div className="kv-row">
                <div className="kv-key">Magic / MIME</div>
                <div className="kv-val">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span>{s1.magic.summary}</span>
                    {statusTag(s1.magic.status)}
                  </div>
                  {s1.magic.detectedMime && (
                    <div className="mono" style={{ color: "var(--text-muted)", marginTop: "2px" }}>
                      MIME: {s1.magic.detectedMime}
                    </div>
                  )}
                </div>
              </div>

              <div className="kv-row">
                <div className="kv-key">Статический анализ</div>
                <div className="kv-val">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span>{s1.staticAnalysis.summary}</span>
                    {statusTag(s1.staticAnalysis.status)}
                  </div>
                  {s1.staticAnalysis.maxSectionEntropy !== null && (
                    <div className="mono tabular" style={{ color: "var(--text-muted)", marginTop: "2px" }}>
                      Макс. энтропия секций: {s1.staticAnalysis.maxSectionEntropy} / 8.00
                    </div>
                  )}
                  {s1.staticAnalysis.suspiciousImports.length > 0 && (
                    <div className="mono" style={{ color: "var(--warn)", marginTop: "2px" }}>
                      Импорты: {s1.staticAnalysis.suspiciousImports.join(", ")}
                    </div>
                  )}
                </div>
              </div>

              <div className="kv-row">
                <div className="kv-key">Распаковка архивов</div>
                <div className="kv-val">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span>{s1.unpacker.summary}</span>
                    {statusTag(s1.unpacker.status)}
                  </div>
                  {s1.unpacker.nestedFindings.length > 0 && (
                    <ul className="alert-list">
                      {s1.unpacker.nestedFindings.map((nf, i) => (
                        <li key={i}>
                          <code className="code-chip">{nf.innerPath}</code> —{" "}
                          {nf.reasons.join("; ")}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div className="kv-row">
                <div className="kv-key">ClamAV</div>
                <div className="kv-val">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span>{s1.clamav.summary}</span>
                    {statusTag(s1.clamav.status)}
                  </div>
                </div>
              </div>

              <div className="kv-row">
                <div className="kv-key">YARA ({s1.yara.rulesEvaluated})</div>
                <div className="kv-val">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span>{s1.yara.summary}</span>
                    {statusTag(s1.yara.status)}
                  </div>
                  {s1.yara.matches.length > 0 && (
                    <ul className="alert-list">
                      {s1.yara.matches.map((m, i) => (
                        <li key={i}>
                          <strong>{m.ruleName}</strong> [{m.severity}]: {m.description}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div className="kv-row">
                <div className="kv-key">SHA-256 / Репутация</div>
                <div className="kv-val">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                    <span className="mono">{s1.reputation.sha256}</span>
                    {statusTag(s1.reputation.status)}
                  </div>
                  <div style={{ color: "var(--text-secondary)", marginTop: "2px" }}>
                    {s1.reputation.summary}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="empty-state">
              Отчёт Этапа 1 появится после завершения загрузки файла в карантин.
            </div>
          )}
        </div>

        <div className="surface">
          <div className="surface-header">
            <h3 className="surface-title">
              Этап 2 · Динамическая песочница (bwrap --unshare-net, tmpfs, Wine)
            </h3>
            {sb && statusTag(sb.status)}
          </div>

          {!sb ? (
            <div className="surface-body" style={{ color: "var(--text-muted)", fontSize: "12px" }}>
              Песочница не запускалась. Нажмите «Проверить в песочнице», чтобы выполнить файл без доступа к сети и домашнему каталогу.
            </div>
          ) : (
            <div className="surface-body" style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              <div className="mono tabular" style={{ color: "var(--text-secondary)", fontSize: "11.5px" }}>
                backend: {sb.backend} · cmd: {sb.executedCommand} · exit: {sb.exitCode ?? "killed(timeout)"} · {sb.durationMs} ms
              </div>

              {sb.riskFlags.length > 0 && (
                <div className="notice-bar notice-danger">
                  <strong>Поведенческие флаги риска:</strong>
                  <ul className="alert-list">
                    {sb.riskFlags.map((rf, idx) => (
                      <li key={idx}>{rf}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="kv-grid" style={{ border: "1px solid var(--border)", borderRadius: "var(--radius-sm)" }}>
                <div className="kv-row">
                  <div className="kv-key">Процессы ({sb.spawnedProcesses.length})</div>
                  <div className="kv-val mono">
                    {sb.spawnedProcesses.length === 0
                      ? "—"
                      : sb.spawnedProcesses.join("\n")}
                  </div>
                </div>
                <div className="kv-row">
                  <div className="kv-key">Файловая система ({sb.fileChanges.length})</div>
                  <div className="kv-val mono">
                    {sb.fileChanges.length === 0 ? (
                      "—"
                    ) : (
                      <ul className="alert-list" style={{ margin: 0 }}>
                        {sb.fileChanges.map((fc, i) => (
                          <li
                            key={i}
                            style={{
                              color: fc.persistenceSuspect ? "var(--danger)" : "inherit",
                            }}
                          >
                            [{fc.changeKind}] {fc.path}
                            {fc.persistenceSuspect ? " [PERSISTENCE]" : ""}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
                <div className="kv-row">
                  <div className="kv-key">Сеть ({sb.networkAttempts.length})</div>
                  <div className="kv-val mono">
                    {sb.networkAttempts.length === 0
                      ? "Попыток нет"
                      : sb.networkAttempts.join("\n")}
                  </div>
                </div>
              </div>

              {(sb.stdoutPreview || sb.stderrPreview) && (
                <div className="terminal-log">
                  {sb.stdoutPreview && `[stdout]\n${sb.stdoutPreview}\n`}
                  {sb.stderrPreview && `[stderr]\n${sb.stderrPreview}`}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
