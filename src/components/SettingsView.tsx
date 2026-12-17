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
            <label className="form-label" htmlFor="dlLimit">
              Лимиты скорости (КБ/с)
            </label>
            <div className="input-row">
              <div style={{ flex: 1 }}>
                <input
                  id="dlLimit"
                  type="number"
                  min={0}
                  className="text-input mono"
                  style={{ width: "100%" }}
                  value={form.downloadLimitKbps ?? 0}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      downloadLimitKbps: Math.max(0, Number(e.target.value) || 0),
                    })
                  }
                />
                <div className="form-help">Обычный лимит (0 = без ограничений)</div>
              </div>
              <div style={{ flex: 1 }}>
                <input
                  id="altDlLimit"
                  type="number"
                  min={16}
                  className="text-input mono"
                  style={{ width: "100%" }}
                  value={form.altDownloadLimitKbps ?? 512}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      altDownloadLimitKbps: Math.max(16, Number(e.target.value) || 512),
                    })
                  }
                />
                <div className="form-help">Альтернативный лимит (переключатель в статусбаре)</div>
              </div>
            </div>
          </div>

          <div className="form-row">
            <span className="form-label">Сеть BitTorrent</span>
            <div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: "16px", marginBottom: "8px" }}>
                <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={form.enableDht ?? true}
                    onChange={(e) =>
                      setForm({ ...form, enableDht: e.target.checked })
                    }
                  />
                  <span>DHT (поиск пиров без трекеров)</span>
                </label>
                <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={form.enableLsd ?? true}
                    onChange={(e) =>
                      setForm({ ...form, enableLsd: e.target.checked })
                    }
                  />
                  <span>LSD (локальные пиры)</span>
                </label>
                <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={form.enableUpnp ?? false}
                    onChange={(e) =>
                      setForm({ ...form, enableUpnp: e.target.checked })
                    }
                  />
                  <span>UPnP / проброс порта</span>
                </label>
              </div>
              <div className="input-row">
                <div style={{ flex: 1 }}>
                  <input
                    id="listenPort"
                    type="number"
                    min={0}
                    max={65535}
                    className="text-input mono"
                    style={{ width: "100%" }}
                    value={form.listenPort ?? 0}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        listenPort: Math.min(65535, Math.max(0, Number(e.target.value) || 0)),
                      })
                    }
                  />
                  <div className="form-help">Порт прослушивания (0 = авто)</div>
                </div>
                <div style={{ flex: 1 }}>
                  <input
                    id="maxPeers"
                    type="number"
                    min={5}
                    max={500}
                    className="text-input mono"
                    style={{ width: "100%" }}
                    value={form.maxPeersPerTorrent ?? 80}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        maxPeersPerTorrent: Math.min(500, Math.max(5, Number(e.target.value) || 80)),
                      })
                    }
                  />
                  <div className="form-help">Макс. пиров на раздачу (5–500)</div>
                </div>
              </div>
            </div>
          </div>

          <div className="form-row">
            <label className="form-label" htmlFor="proxyUrl">
              Прокси (SOCKS5)
            </label>
            <div>
              <input
                id="proxyUrl"
                type="text"
                className="text-input mono"
                style={{ width: "100%" }}
                placeholder="socks5://127.0.0.1:9050 (оставьте пустым для прямого подключения)"
                value={form.proxyUrl ?? ""}
                onChange={(e) =>
                  setForm({
                    ...form,
                    proxyUrl: e.target.value.trim() || null,
                  })
                }
              />
              <div className="form-help">
                Все исходящие TCP-подключения к пирам пойдут через указанный SOCKS5-прокси. Режим отдачи (seeding) всегда отключён.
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
