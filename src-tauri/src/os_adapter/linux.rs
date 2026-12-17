use crate::models::{AppSettings, DiagnosticStatus, EnvDiagnosticItem, EnvDiagnosticsReport};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

pub fn find_executable(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let p = PathBuf::from(name);
        return is_executable_file(&p).then_some(p);
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn detect_install_command(
    packages_arch: &str,
    packages_deb: &str,
    packages_rpm: &str,
) -> String {
    if find_executable("pacman").is_some() {
        format!("sudo pacman -S {packages_arch}")
    } else if find_executable("apt").is_some() || find_executable("apt-get").is_some() {
        format!("sudo apt install {packages_deb}")
    } else if find_executable("dnf").is_some() {
        format!("sudo dnf install {packages_rpm}")
    } else {
        format!(
            "Arch: sudo pacman -S {packages_arch} | Debian/Ubuntu: sudo apt install {packages_deb}"
        )
    }
}

fn inspect_clamav_db() -> (bool, DiagnosticStatus, String, Option<String>) {
    let db_dirs = [
        Path::new("/var/lib/clamav"),
        Path::new("/usr/local/share/clamav"),
    ];
    let db_names = ["daily.cvd", "daily.cld", "main.cvd", "main.cld"];

    for dir in db_dirs {
        if !dir.is_dir() {
            continue;
        }
        let mut newest_mtime: Option<SystemTime> = None;
        let mut found_files = Vec::new();
        for name in db_names {
            let p = dir.join(name);
            if let Ok(meta) = fs::metadata(&p)
                && meta.len() > 1024
            {
                found_files.push(name);
                if let Ok(mtime) = meta.modified() {
                    newest_mtime = Some(match newest_mtime {
                        Some(prev) if prev > mtime => prev,
                        _ => mtime,
                    });
                }
            }
        }
        if !found_files.is_empty() {
            let age_days = newest_mtime
                .and_then(|m| SystemTime::now().duration_since(m).ok())
                .map(|d| d.as_secs() / 86_400)
                .unwrap_or(0);
            if age_days > 14 {
                return (
                    true,
                    DiagnosticStatus::Degraded,
                    format!(
                        "Базы найдены ({}) в {}, но обновлялись {} дн. назад",
                        found_files.join(", "),
                        dir.display(),
                        age_days
                    ),
                    Some("Обновите сигнатуры: sudo freshclam".to_string()),
                );
            }
            return (
                true,
                DiagnosticStatus::Ready,
                format!(
                    "Актуальны ({}, возраст: {} дн.)",
                    found_files.join(", "),
                    age_days
                ),
                None,
            );
        }
    }

    (
        false,
        DiagnosticStatus::Missing,
        "Сигнатурные базы ClamAV не найдены в /var/lib/clamav".to_string(),
        Some("Загрузите базы сигнатур: sudo freshclam".to_string()),
    )
}

fn verify_bwrap_namespaces(bwrap_bin: &Path) -> (DiagnosticStatus, String, Option<String>) {
    let status = Command::new(bwrap_bin)
        .args([
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--unshare-all",
            "--die-with-parent",
            "/usr/bin/true",
        ])
        .output();

    match status {
        Ok(out) if out.status.success() => (
            DiagnosticStatus::Ready,
            format!("{} (--unshare-all / net изоляция активна)", bwrap_bin.display()),
            None,
        ),
        Ok(out) => (
            DiagnosticStatus::Degraded,
            format!(
                "{} найден, но user namespaces ограничены: {}",
                bwrap_bin.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Some(
                "Проверьте sysctl kernel.unprivileged_userns_clone=1 или профиль AppArmor для bwrap"
                    .to_string(),
            ),
        ),
        Err(e) => (
            DiagnosticStatus::Degraded,
            format!("Ошибка пробного запуска bwrap: {e}"),
            Some(detect_install_command("bubblewrap", "bubblewrap", "bubblewrap")),
        ),
    }
}

pub fn probe_linux_environment(settings: &AppSettings) -> EnvDiagnosticsReport {
    let mut items = Vec::new();

    // 1. ClamAV binary
    let clamdscan = find_executable("clamdscan");
    let clamscan = find_executable("clamscan");
    let clam_available = clamdscan.is_some() || clamscan.is_some();
    items.push(if let Some(p) = clamdscan.or(clamscan) {
        EnvDiagnosticItem {
            id: "clamav".to_string(),
            name: "Антивирус ClamAV (clamscan / clamdscan)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Готов: {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "clamav".to_string(),
            name: "Антивирус ClamAV (clamscan / clamdscan)".to_string(),
            available: false,
            status: DiagnosticStatus::Missing,
            version_or_detail: "Не найден (будут работать YARA + статический анализ)".to_string(),
            install_hint: Some(detect_install_command(
                "clamav",
                "clamav clamav-daemon",
                "clamav clamd",
            )),
        }
    });

    // 2. ClamAV signature database
    let (db_avail, db_status, db_detail, db_hint) = inspect_clamav_db();
    items.push(EnvDiagnosticItem {
        id: "clamav_db".to_string(),
        name: "Сигнатурные базы ClamAV".to_string(),
        available: db_avail,
        status: db_status,
        version_or_detail: db_detail,
        install_hint: db_hint,
    });

    // 3. bubblewrap sandbox
    let bwrap = find_executable("bwrap");
    let bwrap_ready = if let Some(ref bin) = bwrap {
        let (st, detail, hint) = verify_bwrap_namespaces(bin);
        let ok = st == DiagnosticStatus::Ready;
        items.push(EnvDiagnosticItem {
            id: "bwrap".to_string(),
            name: "Песочница bubblewrap (bwrap)".to_string(),
            available: ok,
            status: st,
            version_or_detail: detail,
            install_hint: hint,
        });
        ok
    } else {
        items.push(EnvDiagnosticItem {
            id: "bwrap".to_string(),
            name: "Песочница bubblewrap (bwrap)".to_string(),
            available: false,
            status: DiagnosticStatus::Missing,
            version_or_detail: "Не установлен (динамическая песочница Этапа 2 недоступна)".to_string(),
            install_hint: Some(detect_install_command(
                "bubblewrap",
                "bubblewrap",
                "bubblewrap",
            )),
        });
        false
    };

    // 4. Wine for Windows binaries in sandbox
    items.push(if let Some(p) = find_executable("wine") {
        EnvDiagnosticItem {
            id: "wine".to_string(),
            name: "Wine (запуск Windows PE/MSI внутри bwrap)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Готов: {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "wine".to_string(),
            name: "Wine (запуск Windows PE/MSI внутри bwrap)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: "Не установлен (динамический запуск .exe/.msi в Этапе 2 недоступен)".to_string(),
            install_hint: Some(detect_install_command("wine", "wine", "wine")),
        }
    });

    // 5. 7z / bsdtar unpackers
    let seven_z = find_executable("7z").or_else(|| find_executable("7zz"));
    let bsdtar = find_executable("bsdtar");
    items.push(if let Some(p) = seven_z {
        EnvDiagnosticItem {
            id: "archive_7z".to_string(),
            name: "Распаковщик архивов и NSIS (7z + встроенный Rust)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Встроенный Rust (ZIP/7z/TAR/MSI) + {}", p.display()),
            install_hint: None,
        }
    } else if let Some(bsd) = bsdtar {
        EnvDiagnosticItem {
            id: "archive_7z".to_string(),
            name: "Распаковщик архивов и NSIS (7z + встроенный Rust)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: format!(
                "Встроенный Rust (ZIP/7z/TAR/MSI) + fallback {}; для NSIS рекомендуется 7z",
                bsd.display()
            ),
            install_hint: Some(detect_install_command("7zip", "p7zip-full", "p7zip-plugins")),
        }
    } else {
        EnvDiagnosticItem {
            id: "archive_7z".to_string(),
            name: "Распаковщик архивов и NSIS (7z + встроенный Rust)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: "Доступен только встроенный Rust-распаковщик (ZIP/7z/TAR/MSI)".to_string(),
            install_hint: Some(detect_install_command("7zip", "p7zip-full", "p7zip-plugins")),
        }
    });

    // 6. innoextract
    items.push(if let Some(p) = find_executable("innoextract") {
        EnvDiagnosticItem {
            id: "innoextract".to_string(),
            name: "Распаковщик инсталляторов Inno Setup (innoextract)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Готов: {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "innoextract".to_string(),
            name: "Распаковщик инсталляторов Inno Setup (innoextract)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: "Не установлен (для Inno Setup будет выполнен статический PE-анализ)".to_string(),
            install_hint: Some(detect_install_command(
                "innoextract",
                "innoextract",
                "innoextract",
            )),
        }
    });

    // 7. strace (optional sandbox syscall enrichment)
    items.push(if let Some(p) = find_executable("strace") {
        EnvDiagnosticItem {
            id: "strace".to_string(),
            name: "Трассировка системных вызовов песочницы (strace)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Готов: {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "strace".to_string(),
            name: "Трассировка системных вызовов песочницы (strace)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: "Не установлен (используется мониторинг ФС-оверлея, /proc и WINEDEBUG)".to_string(),
            install_hint: Some(detect_install_command("strace", "strace", "strace")),
        }
    });

    // 8. VirusTotal API key status
    let has_vt_key = settings
        .virustotal_api_key
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty());
    items.push(if has_vt_key {
        EnvDiagnosticItem {
            id: "virustotal_key".to_string(),
            name: "Ключ API VirusTotal (проверка только по SHA-256)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: if settings.enable_hash_reputation {
                "Ключ задан, проверка SHA-256 включена".to_string()
            } else {
                "Ключ задан (онлайн-проверка хэшей сейчас отключена в настройках)".to_string()
            },
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "virustotal_key".to_string(),
            name: "Ключ API VirusTotal (проверка только по SHA-256)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: "Не указан (при включении онлайн-проверки используется публичный MalwareBazaar)".to_string(),
            install_hint: Some("Укажите личный API-ключ VirusTotal во вкладке «Настройки»".to_string()),
        }
    });

    let all_critical_ready = clam_available && db_avail && bwrap_ready;

    EnvDiagnosticsReport {
        os_name: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        all_critical_ready,
        items,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::config::ConfigStore;

    #[test]
    fn find_executable_locates_standard_posix_binary_and_rejects_nonexistent() {
        assert!(find_executable("sh").is_some());
        assert!(find_executable("definitely_missing_binary_xyz_999").is_none());
    }

    #[test]
    fn probe_linux_environment_never_panics_and_reports_all_tools_with_hints() {
        let mut settings = ConfigStore::default_settings();
        settings.enable_hash_reputation = true;
        settings.virustotal_api_key = None;

        let report = probe_linux_environment(&settings);
        assert_eq!(report.os_name, "linux");
        let ids: Vec<&str> = report.items.iter().map(|i| i.id.as_str()).collect();
        assert!(ids.contains(&"clamav"));
        assert!(ids.contains(&"clamav_db"));
        assert!(ids.contains(&"bwrap"));
        assert!(ids.contains(&"wine"));
        assert!(ids.contains(&"archive_7z"));
        assert!(ids.contains(&"innoextract"));
        assert!(ids.contains(&"virustotal_key"));

        for item in &report.items {
            if !item.available && item.status != DiagnosticStatus::Ready {
                assert!(
                    item.install_hint.as_deref().is_some_and(|h| !h.trim().is_empty()),
                    "missing item {} should provide install_hint",
                    item.id
                );
            }
        }
    }
}
