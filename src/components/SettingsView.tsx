import React, { useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import type { AppSettings } from "../types/models";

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
      // Editable via input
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
        text: "Настройки сохранены (YARA-правила проверены компилятором boreal).",
        isError: false,
      });
    } catch (err) {
      setMessage({
        text: `Ошибка сохранения: ${String(err)}`,
        isError: true,
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="surface" aria-label="Настройки безопасности SaveTorrent">
      <div className="surface-header">
        <h2 className="surface-title">Параметры карантина, песочницы и сканеров</h2>
      </div>

      <div className="surface-body">
        <form className="settings-form" onSubmit={handleSubmit}>
          <div className="form-row">
            <label className="form-label" htmlFor="quarantineDir">
              Каталог карантина
            </label>
            <div>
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
                  Обзор...
                </button>
              </div>
              <div className="form-help">
                Изолированное хранилище временных блобов (права 0700 / 0600 без +x).
              </div>
            </div>
          </div>

          <div className="form-row">
            <label className="form-label" htmlFor="downloadsDir">
              Папка загрузок
            </label>
            <div>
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
                  Обзор...
                </button>
              </div>
              <div className="form-help">
                Сюда переносятся только проверенные файлы после завершения проверки.
              </div>
            </div>
          </div>

          <div className="form-row">
            <label className="form-label" htmlFor="sandboxTimeout">
              Лимиты песочницы (bwrap)
            </label>
            <div className="input-row">
              <div style={{ flex: 1 }}>
                <input
                  id="sandboxTimeout"
                  type="number"
                  min={5}
                  max={300}
                  className="text-input mono"
                  style={{ width: "100%" }}
                  value={form.sandboxTimeoutSecs}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      sandboxTimeoutSecs: Number(e.target.value) || 20,
                    })
                  }
                />
                <div className="form-help">Таймаут выполнения (сек, 5–300)</div>
              </div>
              <div style={{ flex: 1 }}>
                <input
                  id="sandboxMem"
                  type="number"
                  min={256}
                  max={16384}
                  className="text-input mono"
                  style={{ width: "100%" }}
                  value={form.sandboxMemoryLimitMb}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      sandboxMemoryLimitMb: Number(e.target.value) || 1024,
                    })
                  }
                />
                <div className="form-help">Лимит памяти (МБ, для нативных процессов)</div>
              </div>
            </div>
          </div>

          <div className="form-row">
            <span className="form-label">Онлайн-репутация хэшей</span>
            <div>
              <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={form.enableHashReputation}
                  onChange={(e) =>
                    setForm({ ...form, enableHashReputation: e.target.checked })
                  }
                />
                <span>Проверять SHA-256 через MalwareBazaar и VirusTotal</span>
              </label>
              <div className="form-help">
                На сервер передаётся только SHA-256 хэш; отправка самих файлов отключена политикой.
              </div>
            </div>
          </div>

          <div className="form-row">
            <label className="form-label" htmlFor="vtKey">
              API-ключ VirusTotal
            </label>
            <div>
              <input
                id="vtKey"
                type="password"
                className="text-input mono"
                style={{ width: "100%" }}
                placeholder="Опциональный x-apikey VirusTotal v3 (хранится локально с правами 0600)"
                value={form.virustotalApiKey ?? ""}
                onChange={(e) =>
                  setForm({
                    ...form,
                    virustotalApiKey: e.target.value.trim() || null,
                  })
                }
              />
            </div>
          </div>

          <div className="form-row">
            <label className="form-label" htmlFor="customYara">
              Пользовательские YARA
            </label>
            <div>
              <textarea
                id="customYara"
                rows={6}
                className="textarea-input mono"
                placeholder={'rule MyRule {\n  strings:\n    $a = "marker"\n  condition:\n    $a\n}'}
                value={form.customYaraRules}
                onChange={(e) =>
                  setForm({ ...form, customYaraRules: e.target.value })
                }
              />
            </div>
          </div>

          {message && (
            <div
              className={`notice-bar ${
                message.isError ? "notice-danger" : "notice-ok"
              }`}
            >
              {message.text}
            </div>
          )}

          <div>
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? "Сохранение..." : "Сохранить настройки"}
            </button>
          </div>
        </form>
      </div>
    </section>
  );
};
