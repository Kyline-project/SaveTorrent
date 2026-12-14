import React from "react";
import type { DiagnosticStatus, EnvDiagnosticsReport } from "../types/models";
import { ShieldIcon } from "./Icons";

interface Props {
  report: EnvDiagnosticsReport | null;
  loading: boolean;
  onRefresh: () => void;
}

function badgeForDiagnostic(status: DiagnosticStatus) {
  switch (status) {
    case "ready":
      return <span className="badge badge-green">Готов</span>;
    case "degraded":
      return <span className="badge badge-yellow">Требует обновления</span>;
    case "missing":
      return <span className="badge badge-red">Отсутствует</span>;
    case "optional":
      return <span className="badge badge-neutral">Опционально</span>;
  }
}

export const EnvDiagnosticsPanel: React.FC<Props> = ({
  report,
  loading,
  onRefresh,
}) => {
  return (
    <section className="panel" aria-label="Диагностика окружения">
      <div className="panel-header">
        <h2 className="panel-title">
          <ShieldIcon size={20} color="#38bdf8" />
          Диагностика инструментов безопасности окружения
        </h2>
        <div style={{ display: "flex", alignItems: "center", gap: "0.65rem" }}>
          {report && (
            <span
              className={`badge ${
                report.allCriticalReady ? "badge-green" : "badge-yellow"
              }`}
            >
              {report.osName} ({report.arch}) —{" "}
              {report.allCriticalReady
                ? "Базовый контур готов"
                : "Часть утилит не установлена"}
            </span>
          )}
          <button className="btn" onClick={onRefresh} disabled={loading}>
            {loading ? "Проверка..." : "Обновить диагностику"}
          </button>
        </div>
      </div>

      {!report ? (
        <div style={{ color: "var(--text-muted)" }}>
          Выполняется проверка локальных компонентов безопасности...
        </div>
      ) : (
        <div className="grid-cards">
          {report.items.map((item) => (
            <div key={item.id} className="diag-card">
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "flex-start",
                  gap: "0.5rem",
                }}
              >
                <strong style={{ fontSize: "0.9rem" }}>{item.name}</strong>
                {badgeForDiagnostic(item.status)}
              </div>
              <div style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                {item.versionOrDetail}
              </div>
              {item.installHint && (
                <div className="hint-code mono">{item.installHint}</div>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
