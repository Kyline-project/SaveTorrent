import React, { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import type { AppSettings } from "../types/models";
import { SettingsIcon } from "./Icons";

interface Props {
  settings: AppSettings;
  onSave: (updated: AppSettings) => Promise<void>;
}

export const SettingsView: React.FC<Props> = ({ settings, onSave }) => {
  const [form, setForm] = useState<AppSettings>(settings);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<{ text: string; isError: boolean } | null>(
    null
  );

  const pickDirectory = async (field: "quarantineDir" | "downloadsDir") => {
    try {
      const selected = await open({ directory: true, multiple: false });
      if (typeof selected === "string" && selected) {
        setForm((prev) => ({ ...prev, [field]: selected }));
      }
    } catch {
      // User can edit path directly in text input
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setMessage(null);
    try {
      await onSave({
        ...form,
        allowFileCloudUpload: false,
      });
      setMessage({
        text: "Настройки сохранены (пользовательские правила YARA успешно скомпилированы).",
        isError: false,
      });
    } catch (err) {
      setMessage({
        text: `Ошибка сохранения настроек: ${String(err)}`,
        isError: true,
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="panel" aria-label="Настройки безопасности SaveTorrent">
      <div className="panel-header">
        <h2 className="panel-title">
          <SettingsIcon size={20} color="#38bdf8" />
          Настройки карантина, песочницы, VirusTotal и правил YARA
        </h2>
      </div>

      <form onSubmit={handleSubmit}>
        <div className="settings-group">
          <label className="settings-label" htmlFor="quarantineDir">
            Изолированная папка карантина (права 0700 / файлы 0600 без +x)
          </label>
          <div className="input-row">
            <input
              id="quarantineDir"
              className="text-input mono"
              value={form.quarantineDir}
              onChange={(e) =>
                setForm({ ...form, quarantineDir: e.target.value })
              }
            />
            <button
              type="button"
              className="btn"
              onClick={() => void pickDirectory("quarantineDir")}
            >
              Выбрать папку
            </button>
          </div>
        </div>

        <div className="settings-group">
          <label className="settings-label" htmlFor="downloadsDir">
            Целевая папка проверенных загрузок
          </label>
          <div className="input-row">
            <input
              id="downloadsDir"
              className="text-input mono"
              value={form.downloadsDir}
              onChange={(e) =>
                setForm({ ...form, downloadsDir: e.target.value })
              }
            />
            <button
              type="button"
              className="btn"
              onClick={() => void pickDirectory("downloadsDir")}
            >
              Выбрать папку
            </button>
          </div>
        </div>

        <div className="input-row" style={{ marginBottom: "1rem" }}>
          <div className="settings-group" style={{ flex: 1 }}>
            <label className="settings-label" htmlFor="sandboxTimeout">
              Жёсткий таймаут песочницы bwrap (сек, 5–300)
            </label>
            <input
              id="sandboxTimeout"
              type="number"
              min={5}
              max={300}
              className="text-input mono"
              value={form.sandboxTimeoutSecs}
              onChange={(e) =>
                setForm({
                  ...form,
                  sandboxTimeoutSecs: Number(e.target.value) || 20,
                })
              }
            />
          </div>

          <div className="settings-group" style={{ flex: 1 }}>
            <label className="settings-label" htmlFor="sandboxMem">
              Лимит виртуальной памяти песочницы (МБ)
            </label>
            <input
              id="sandboxMem"
              type="number"
              min={256}
              max={16384}
              className="text-input mono"
              value={form.sandboxMemoryLimitMb}
              onChange={(e) =>
                setForm({
                  ...form,
                  sandboxMemoryLimitMb: Number(e.target.value) || 1024,
                })
              }
            />
          </div>
        </div>

        <div className="settings-group">
          <label
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.55rem",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              checked={form.enableHashReputation}
              onChange={(e) =>
                setForm({ ...form, enableHashReputation: e.target.checked })
              }
            />
            <span className="settings-label">
              Включить онлайн-проверку репутации по SHA-256 (MalwareBazaar + VirusTotal)
            </span>
          </label>
          <div className="settings-help">
            Безопасно для приватности: на сервер передаётся{" "}
            <strong>только SHA-256 хэш</strong>. Отправка самих файлов в облако
            заблокирована политикой приложения.
          </div>
        </div>

        <div className="settings-group">
          <label className="settings-label" htmlFor="vtKey">
            Личный API-ключ VirusTotal (опционально)
          </label>
          <input
            id="vtKey"
            type="password"
            className="text-input mono"
            placeholder="Введите x-apikey VirusTotal v3 (хранится локально с правами 0600)"
            value={form.virustotalApiKey ?? ""}
            onChange={(e) =>
              setForm({
                ...form,
                virustotalApiKey: e.target.value.trim() || null,
              })
            }
          />
        </div>

        <div className="settings-group">
          <label className="settings-label" htmlFor="customYara">
            Пользовательские правила YARA (проверяются компилятором boreal при сохранении)
          </label>
          <textarea
            id="customYara"
            rows={7}
            className="textarea-input mono"
            placeholder={'rule MyCustomRule {\n  strings:\n    $a = "suspicious_marker"\n  condition:\n    $a\n}'}
            value={form.customYaraRules}
            onChange={(e) =>
              setForm({ ...form, customYaraRules: e.target.value })
            }
          />
        </div>

        {message && (
          <div
            className="hint-code"
            style={{
              marginBottom: "1rem",
              color: message.isError ? "#f87171" : "#34d399",
            }}
          >
            {message.text}
          </div>
        )}

        <button type="submit" className="btn btn-primary" disabled={saving}>
          {saving ? "Сохранение..." : "Сохранить настройки"}
        </button>
      </form>
    </section>
  );
};
