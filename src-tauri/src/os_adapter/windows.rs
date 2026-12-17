use crate::models::{AppSettings, DiagnosticStatus, EnvDiagnosticItem, EnvDiagnosticsReport};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub fn find_windows_executable(name: &str) -> Option<PathBuf> {
    let candidates: Vec<String> = if name.contains('.') {
        vec![name.to_string()]
    } else {
        vec![format!("{name}.exe"), name.to_string(), format!("{name}.cmd")]
    };

    if name.contains('\\') || name.contains('/') {
        let p = PathBuf::from(name);
        return p.is_file().then_some(p);
    }

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            for cand in &candidates {
                let p = dir.join(cand);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }

    // Well-known Windows installation paths for security/archive tools
    let extra_dirs = [
        r"C:\Program Files\Windows Defender",
        r"C:\Program Files\ClamAV",
        r"C:\Program Files\7-Zip",
        r"C:\Program Files (x86)\7-Zip",
        r"C:\Program Files\innoextract",
        r"C:\Windows\System32",
    ];
    for dir in extra_dirs {
        for cand in &candidates {
            let p = Path::new(dir).join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    None
}

pub fn find_defender_cli() -> Option<PathBuf> {
    // 1. Check latest Defender Platform directory first (Windows 10/11)
    let platform_root = Path::new(r"C:\ProgramData\Microsoft\Windows Defender\Platform");
    if let Ok(rd) = fs::read_dir(platform_root) {
        let mut versions: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for dir in versions.into_iter().rev() {
            let cli = dir.join("MpCmdRun.exe");
            if cli.is_file() {
                return Some(cli);
            }
        }
    }

    // 2. Classic Program Files location
    let classic = Path::new(r"C:\Program Files\Windows Defender\MpCmdRun.exe");
    if classic.is_file() {
        return Some(classic.to_path_buf());
    }

    find_windows_executable("MpCmdRun")
}

pub fn probe_windows_environment(settings: &AppSettings) -> EnvDiagnosticsReport {
    let mut items = Vec::new();

    // 1. Windows Defender CLI (MpCmdRun.exe)
    let defender = find_defender_cli();
    let defender_ok = defender.is_some();
    items.push(if let Some(p) = defender {
        EnvDiagnosticItem {
            id: "clamav".to_string(),
            name: "Антивирус Windows Defender (MpCmdRun.exe)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Готов: {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "clamav".to_string(),
            name: "Антивирус Windows Defender (MpCmdRun.exe)".to_string(),
            available: false,
            status: DiagnosticStatus::Degraded,
            version_or_detail: "MpCmdRun.exe не найден (проверка через YARA / ClamAV)".to_string(),
            install_hint: Some("Включите Microsoft Defender или установите ClamAV (winget install Cisco.ClamAV)".to_string()),
        }
    });

    // 2. Optional ClamAV on Windows
    let clam = find_windows_executable("clamscan").or_else(|| find_windows_executable("clamdscan"));
    let clam_ok = clam.is_some();
    items.push(if let Some(p) = clam {
        EnvDiagnosticItem {
            id: "clamav_db".to_string(),
            name: "Дополнительный сканер ClamAV (clamscan.exe)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Готов: {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "clamav_db".to_string(),
            name: "Дополнительный сканер ClamAV (clamscan.exe)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: "Не установлен (достаточно встроенного Windows Defender + YARA)".to_string(),
            install_hint: Some("Опционально: winget install Cisco.ClamAV".to_string()),
        }
    });

    // 3. Windows Dynamic Sandbox (isolated process + optional Windows Sandbox VM)
    let wsb = find_windows_executable("WindowsSandbox");
    items.push(if let Some(p) = wsb {
        EnvDiagnosticItem {
            id: "bwrap".to_string(),
            name: "Песочница Windows (изолированный профиль + Windows Sandbox)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Доступна изоляция процесса и {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "bwrap".to_string(),
            name: "Песочница Windows (изолированный профиль + таймаут)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: "Готова изоляция USERPROFILE/TEMP с контролем дерева процессов (для полной VM-изоляции включите Windows Sandbox)".to_string(),
            install_hint: Some("Опционально (Windows Pro): Включение компонентов Windows → Песочница Windows".to_string()),
        }
    });

    // 4. Native Windows PE execution (no Wine needed)
    items.push(EnvDiagnosticItem {
        id: "wine".to_string(),
        name: "Среда выполнения Windows PE/MSI".to_string(),
        available: true,
        status: DiagnosticStatus::Ready,
        version_or_detail: "Нативная ОС Windows (Wine не требуется)".to_string(),
        install_hint: None,
    });

    // 5. 7-Zip unpacker
    let seven_z = find_windows_executable("7z");
    items.push(if let Some(p) = seven_z {
        EnvDiagnosticItem {
            id: "archive_7z".to_string(),
            name: "Распаковщик архивов и NSIS (7z.exe + встроенный Rust)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Встроенный Rust (ZIP/7z/TAR/MSI) + {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "archive_7z".to_string(),
            name: "Распаковщик архивов и NSIS (7z.exe + встроенный Rust)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: "Доступен встроенный Rust-распаковщик (ZIP/7z/TAR/MSI); для NSIS/RAR установите 7-Zip".to_string(),
            install_hint: Some("winget install 7zip.7zip".to_string()),
        }
    });

    // 6. innoextract
    let inno = find_windows_executable("innoextract");
    items.push(if let Some(p) = inno {
        EnvDiagnosticItem {
            id: "innoextract".to_string(),
            name: "Распаковщик Inno Setup (innoextract.exe)".to_string(),
            available: true,
            status: DiagnosticStatus::Ready,
            version_or_detail: format!("Готов: {}", p.display()),
            install_hint: None,
        }
    } else {
        EnvDiagnosticItem {
            id: "innoextract".to_string(),
            name: "Распаковщик Inno Setup (innoextract.exe)".to_string(),
            available: false,
            status: DiagnosticStatus::Optional,
            version_or_detail: "Не установлен (для Inno Setup будет выполнен статический PE-анализ)".to_string(),
            install_hint: Some("winget install DanielSchafer.innoextract".to_string()),
        }
    });

    // 7. VirusTotal API key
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
            version_or_detail: "Не указан (при включении используется публичный MalwareBazaar)".to_string(),
            install_hint: Some("Укажите личный API-ключ VirusTotal во вкладке «Настройки»".to_string()),
        }
    });

    let all_critical_ready = defender_ok || clam_ok;

    EnvDiagnosticsReport {
        os_name: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        all_critical_ready,
        items,
    }
}
