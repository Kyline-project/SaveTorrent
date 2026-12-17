import React from "react";
import type { DiagnosticStatus, EnvDiagnosticsReport } from "../types/models";

interface Props {
  report: EnvDiagnosticsReport | null;
  loading: boolean;
  onRefresh: () => void;
}

function statusTag(status: DiagnosticStatus) {
  switch (status) {
    case "ready":
      return (
        <span className="tag tag-green">
          <span className="dot dot-green" /> Готов
        </span>
      );
    case "degraded":
      return (
        <span className="tag tag-yellow">
          <span className="dot dot-yellow" /> Обновить
        </span>
      );
    case "missing":
      return (
        <span className="tag tag-red">
          <span className="dot dot-red" /> Отсутствует
        </span>
      );
    case "optional":
      return (
        <span className="tag">
          <span className="dot dot-neutral" /> Опционально
        </span>
      );
  }
}

export const EnvDiagnosticsPanel: React.FC<Props> = ({
  report,
  loading,
  onRefresh,
}) => {
  return (
    <section className="surface" aria-label="Диагностика окружения">
      <div className="surface-header">
        <h2 className="surface-title">Диагностика инструментов окружения</h2>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          {report && (
            <span
              className={`tag ${
                report.allCriticalReady ? "tag-green" : "tag-yellow"
              }`}
            >
              {report.osName}/{report.arch} —{" "}
              {report.allCriticalReady
                ? "Контур готов"
                : "Не хватает утилит"}
            </span>
          )}
          <button className="btn" onClick={onRefresh} disabled={loading}>
            {loading ? "Проверка..." : "Обновить"}
          </button>
        </div>
      </div>

      {!report ? (
        <div className="empty-state">
          Проверка локальных компонентов безопасности...
        </div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: "260px" }}>Компонент</th>
                <th style={{ width: "125px" }}>Статус</th>
                <th>Состояние</th>
                <th style={{ width: "310px" }}>Установка / действие</th>
              </tr>
            </thead>
            <tbody>
              {report.items.map((item) => (
                <tr key={item.id}>
                  <td style={{ fontWeight: 500 }}>{item.name}</td>
                  <td>{statusTag(item.status)}</td>
                  <td style={{ color: "var(--text-secondary)" }}>
                    {item.versionOrDetail}
                  </td>
                  <td>
                    {item.installHint ? (
                      <code className="code-chip">{item.installHint}</code>
                    ) : (
                      <span style={{ color: "var(--text-muted)" }}>—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
