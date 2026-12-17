use crate::models::{
    PrecheckAlert, PrecheckAlertKind, PrecheckFileEntry, PrecheckReport, SecurityStatus,
};
use crate::quarantine::{is_bidi_control, validate_relative_torrent_path};
use anyhow::{Context, Result};
use librqbit::{TorrentMetaV1Info, torrent_from_bytes};
use regex::Regex;
use std::sync::LazyLock;

const HIGH_RISK_EXTENSIONS: &[&str] = &["lnk", "scr", "hta", "pif", "com", "cpl", "vbs", "vbe", "wsf", "wsh", "jse"];

const EXECUTABLE_AND_DANGEROUS_EXTENSIONS: &[&str] = &[
    // Windows (Proton / Wine threat model)
    "exe", "dll", "msi", "msp", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "lnk", "scr", "com", "pif", "cpl", "reg", "inf", "sys", "ocx",
    // Linux native
    "sh", "bash", "zsh", "run", "bin", "appimage", "desktop", "service", "elf", "so", "deb",
    "rpm", "flatpakref",
    // Disk & filesystem images
    "iso", "img", "vhd", "vhdx", "dmg",
];

const LURE_BENIGN_EXTENSIONS: &[&str] = &[
    "mkv", "mp4", "avi", "mov", "wmv", "webm", "mp3", "flac", "wav", "ogg", "jpg", "jpeg", "png",
    "gif", "webp", "bmp", "svg", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "txt",
    "rtf", "srt", "sub", "ass", "nfo", "epub", "fb2", "csv", "zip", "rar", "7z", "tar", "gz",
];

const VIDEO_EXTENSIONS: &[&str] = &["mkv", "mp4", "avi", "mov", "wmv", "m4v", "webm", "ts", "m2ts"];
const TEXT_EXTENSIONS: &[&str] = &["txt", "srt", "sub", "ass", "nfo", "md", "csv", "ini", "cfg"];

static MULTIVOLUME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\.part\d+\.rar|\.r\d{2,3}|\.(7z|zip|rar)\.\d{3}|\.z\d{2,3})$").unwrap()
});

pub fn escape_visual_spoofing(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_bidi_control(ch) || ch.is_control() {
            out.push_str(&format!("[U+{:04X}]", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn detect_dependency_hint(raw_path: &str) -> Option<String> {
    let lower = raw_path.to_ascii_lowercase();
    if MULTIVOLUME_RE.is_match(&lower) {
        return Some(
            "Том многотомного архива: удаление этого файла сделает распаковку остальных томов невозможной."
                .to_string(),
        );
    }
    let ext = extract_final_extension(&lower)?;
    match ext.as_str() {
        "dll" | "so" | "ocx" => Some(format!(
            "Динамическая библиотека (.{ext}): удаление может нарушить запуск связанной программы или игры."
        )),
        "pak" | "asar" | "pck" => Some(format!(
            "Файл ресурсов приложения (.{ext}): может быть необходим для работы основной программы."
        )),
        _ => None,
    }
}

fn extract_final_extension(file_name: &str) -> Option<String> {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let clean: String = base.chars().filter(|c| !is_bidi_control(*c)).collect();
    let (_, ext) = clean.rsplit_once('.')?;
    let ext_lower = ext.trim().to_ascii_lowercase();
    (!ext_lower.is_empty()).then_some(ext_lower)
}

fn detect_double_extension(file_name: &str) -> Option<(String, String)> {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    let clean: String = base.chars().filter(|c| !is_bidi_control(*c)).collect();
    let parts: Vec<&str> = clean
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 3 {
        return None;
    }
    let final_ext = parts[parts.len() - 1].to_ascii_lowercase();
    let prev_ext = parts[parts.len() - 2].to_ascii_lowercase();

    let final_is_exec = EXECUTABLE_AND_DANGEROUS_EXTENSIONS.contains(&final_ext.as_str())
        && !matches!(final_ext.as_str(), "iso" | "img" | "vhd" | "vhdx" | "dmg");
    let prev_is_lure = LURE_BENIGN_EXTENSIONS.contains(&prev_ext.as_str());

    if final_is_exec && prev_is_lure {
        Some((prev_ext, final_ext))
    } else {
        None
    }
}

pub fn analyze_file_entry(
    file_id: usize,
    raw_path: &str,
    size_bytes: u64,
    is_symlink_attr: bool,
) -> PrecheckFileEntry {
    let mut alerts = Vec::new();
    let mut status = SecurityStatus::Green;
    let display_name = escape_visual_spoofing(raw_path);

    // 1. Path traversal / symlink check
    let sanitized_relative_path = if is_symlink_attr {
        status = status.max_severity(SecurityStatus::Red);
        alerts.push(PrecheckAlert {
            kind: PrecheckAlertKind::UnsafePath,
            status: SecurityStatus::Red,
            message: "Файл объявлен как символическая ссылка (BEP-47 symlink) — заблокирован."
                .to_string(),
        });
        None
    } else {
        match validate_relative_torrent_path(raw_path) {
            Ok(clean) => Some(clean.to_string_lossy().into_owned()),
            Err(err) => {
                status = status.max_severity(SecurityStatus::Red);
                alerts.push(PrecheckAlert {
                    kind: PrecheckAlertKind::UnsafePath,
                    status: SecurityStatus::Red,
                    message: format!("Небезопасный путь в структуре торрента ({err}) — заблокирован."),
                });
                None
            }
        }
    };

    // 2. Unicode RTL-override / bidi spoofing check
    if raw_path.chars().any(is_bidi_control) {
        status = status.max_severity(SecurityStatus::Red);
        alerts.push(PrecheckAlert {
            kind: PrecheckAlertKind::UnicodeRtlOrSpoof,
            status: SecurityStatus::Red,
            message: "Обнаружены скрытые символы подмены направления текста Unicode (RTL-override / Bidi spoofing)."
                .to_string(),
        });
    }

    // 3. Double extension check (e.g., movie.mkv.exe)
    if let Some((lure, real)) = detect_double_extension(raw_path) {
        status = status.max_severity(SecurityStatus::Red);
        alerts.push(PrecheckAlert {
            kind: PrecheckAlertKind::DoubleExtension,
            status: SecurityStatus::Red,
            message: format!(
                "Двойное расширение (.{lure}.{real}): маскировка исполняемого файла под обычный контент."
            ),
        });
    }

    // 4. Dangerous extension check (cross-platform Linux + Windows Proton/Wine)
    let extension = extract_final_extension(raw_path);
    if let Some(ref ext) = extension
        && EXECUTABLE_AND_DANGEROUS_EXTENSIONS.contains(&ext.as_str())
    {
        let ext_severity = if HIGH_RISK_EXTENSIONS.contains(&ext.as_str()) {
            SecurityStatus::Red
        } else {
            SecurityStatus::Yellow
        };
        status = status.max_severity(ext_severity);
        alerts.push(PrecheckAlert {
            kind: PrecheckAlertKind::DangerousExtension,
            status: ext_severity,
            message: format!(
                "Потенциально опасное расширение .{ext} (исполняемый файл, скрипт, ярлык или образ диска)."
            ),
        });
    }

    // 5. Size anomalies
    if let Some(ref ext) = extension {
        if VIDEO_EXTENSIONS.contains(&ext.as_str()) && size_bytes > 0 && size_bytes < 2 * 1024 * 1024 {
            status = status.max_severity(SecurityStatus::Yellow);
            alerts.push(PrecheckAlert {
                kind: PrecheckAlertKind::SizeAnomaly,
                status: SecurityStatus::Yellow,
                message: format!(
                    "Подозрительно маленький видеофайл (.{ext}, {} КБ) — возможна подмена или фейк-приманка.",
                    size_bytes / 1024
                ),
            });
        } else if TEXT_EXTENSIONS.contains(&ext.as_str()) && size_bytes > 50 * 1024 * 1024 {
            status = status.max_severity(SecurityStatus::Yellow);
            alerts.push(PrecheckAlert {
                kind: PrecheckAlertKind::SizeAnomaly,
                status: SecurityStatus::Yellow,
                message: format!(
                    "Аномально большой текстовый документ (.{ext}, {} МБ) — возможно скрытое бинарное содержимое.",
                    size_bytes / (1024 * 1024)
                ),
            });
        } else if matches!(ext.as_str(), "iso" | "img") && size_bytes > 0 && size_bytes < 1024 * 1024 {
            status = status.max_severity(SecurityStatus::Yellow);
            alerts.push(PrecheckAlert {
                kind: PrecheckAlertKind::SizeAnomaly,
                status: SecurityStatus::Yellow,
                message: format!(
                    "Подозрительно малый образ диска (.{ext}, {} КБ) — типично для вредоносных ISO-дропперов.",
                    size_bytes / 1024
                ),
            });
        }
    }

    let recommended_selected = status != SecurityStatus::Red && sanitized_relative_path.is_some();
    let dependency_hint = detect_dependency_hint(raw_path);

    PrecheckFileEntry {
        file_id,
        raw_path: raw_path.to_string(),
        sanitized_relative_path,
        display_name,
        size_bytes,
        extension,
        precheck_status: status,
        recommended_selected,
        dependency_hint,
        alerts,
    }
}

pub fn analyze_torrent_info<BufType: AsRef<[u8]>>(
    info: &TorrentMetaV1Info<BufType>,
    info_hash: String,
    precheck_token: String,
    trackers: Vec<String>,
) -> PrecheckReport {
    let trackers_count = trackers.len();
    let torrent_name = info
        .name
        .as_ref()
        .map(|b| String::from_utf8_lossy(b.as_ref()).into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("torrent_{}", &info_hash[..8.min(info_hash.len())]));

    let mut entries = Vec::new();
    let mut total_size_bytes = 0u64;

    if let Some(ref multi_files) = info.files {
        for (idx, f) in multi_files.iter().enumerate() {
            let is_padding = f
                .attr
                .as_ref()
                .is_some_and(|a| a.as_ref().contains(&b'p'));
            if is_padding {
                continue;
            }
            let is_symlink = f.symlink_path.is_some()
                || f.attr
                    .as_ref()
                    .is_some_and(|a| a.as_ref().contains(&b'l'));
            let raw_path = f
                .path
                .iter()
                .map(|seg| String::from_utf8_lossy(seg.as_ref()).into_owned())
                .collect::<Vec<_>>()
                .join("/");
            total_size_bytes = total_size_bytes.saturating_add(f.length);
            entries.push(analyze_file_entry(idx, &raw_path, f.length, is_symlink));
        }
    } else {
        let len = info.length.unwrap_or(0);
        let is_symlink = info.symlink_path.is_some()
            || info
                .attr
                .as_ref()
                .is_some_and(|a| a.as_ref().contains(&b'l'));
        total_size_bytes = len;
        entries.push(analyze_file_entry(0, &torrent_name, len, is_symlink));
    }

    let tracker_warning = if trackers_count == 0 {
        if info.private {
            Some(
                "Торрент помечен как приватный (private=1), но не содержит ключа трекера (announce / announce-list): в закрытых раздачах DHT отключён, поэтому поиск пиров без трекера невозможен."
                    .to_string(),
            )
        } else {
            Some(
                "В .torrent-файле отсутствует ключ трекера (announce / announce-list) — поиск пиров будет выполняться только через распределённую сеть DHT."
                    .to_string(),
            )
        }
    } else {
        None
    };

    PrecheckReport {
        precheck_token,
        torrent_name,
        info_hash,
        total_size_bytes,
        piece_length: u64::from(info.piece_length),
        trackers_count,
        trackers,
        is_private: info.private,
        tracker_warning,
        files: entries,
    }
}

pub fn analyze_torrent_bytes(torrent_bytes: &[u8], precheck_token: String) -> Result<PrecheckReport> {
    let parsed = torrent_from_bytes(torrent_bytes)
        .map_err(|e| anyhow::anyhow!("Ошибка разбора Bencode .torrent-файла: {e}"))?;
    let info_hash = parsed.info_hash.as_string();
    let mut trackers: Vec<String> = Vec::new();
    for u in parsed.iter_announce() {
        let s = String::from_utf8_lossy(u.as_ref()).trim().to_string();
        if !s.is_empty() && !trackers.contains(&s) {
            trackers.push(s);
        }
    }
    Ok(analyze_torrent_info(
        &parsed.info.data,
        info_hash,
        precheck_token,
        trackers,
    ))
}

pub fn analyze_torrent_file(path: &std::path::Path, precheck_token: String) -> Result<PrecheckReport> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("Не удалось прочитать .torrent-файл {}", path.display()))?;
    analyze_torrent_bytes(&bytes, precheck_token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bendy::encoding::{SingleItemEncoder, ToBencode};

    struct TestTorrentFile<'a> {
        path: Vec<&'a str>,
        length: u64,
    }

    impl ToBencode for TestTorrentFile<'_> {
        const MAX_DEPTH: usize = 5;
        fn encode(&self, encoder: SingleItemEncoder) -> Result<(), bendy::encoding::Error> {
            encoder.emit_dict(|mut d| {
                d.emit_pair(b"length", self.length)?;
                d.emit_pair(b"path", &self.path)?;
                Ok(())
            })
        }
    }

    struct TestInfoDict<'a> {
        name: &'a str,
        files: &'a [TestTorrentFile<'a>],
    }

    impl ToBencode for TestInfoDict<'_> {
        const MAX_DEPTH: usize = 6;
        fn encode(&self, encoder: SingleItemEncoder) -> Result<(), bendy::encoding::Error> {
            encoder.emit_dict(|mut info| {
                info.emit_pair(b"files", self.files)?;
                info.emit_pair(b"name", self.name)?;
                info.emit_pair(b"piece length", 262_144u32)?;
                info.emit_pair(b"pieces", bendy::encoding::AsString(&[0xAA; 20]))?;
                Ok(())
            })
        }
    }

    struct TestMultiTorrent<'a> {
        name: &'a str,
        files: Vec<TestTorrentFile<'a>>,
    }

    impl ToBencode for TestMultiTorrent<'_> {
        const MAX_DEPTH: usize = 8;
        fn encode(&self, encoder: SingleItemEncoder) -> Result<(), bendy::encoding::Error> {
            encoder.emit_dict(|mut root| {
                root.emit_pair(b"announce", "http://tracker.example.com/announce")?;
                root.emit_pair(
                    b"info",
                    TestInfoDict {
                        name: self.name,
                        files: &self.files,
                    },
                )?;
                Ok(())
            })
        }
    }

    #[test]
    fn detects_double_extensions_rtl_override_dangerous_extensions_and_size_anomalies() {
        let torrent = TestMultiTorrent {
            name: "Game_And_Movie_Pack",
            files: vec![
                TestTorrentFile {
                    path: vec!["Feature_Film.mkv"],
                    length: 1_500_000_000,
                },
                TestTorrentFile {
                    path: vec!["Movie.mkv.exe"],
                    length: 850_000,
                },
                TestTorrentFile {
                    path: vec!["invoice_\u{202E}fdp.scr"],
                    length: 420_000,
                },
                TestTorrentFile {
                    path: vec!["suspicious_tiny_film.mp4"],
                    length: 95_000,
                },
                TestTorrentFile {
                    path: vec!["huge_notes.txt"],
                    length: 120_000_000,
                },
                TestTorrentFile {
                    path: vec!["linux_runner.AppImage"],
                    length: 45_000_000,
                },
                TestTorrentFile {
                    path: vec!["bin", "steam_api64.dll"],
                    length: 310_000,
                },
                TestTorrentFile {
                    path: vec!["..", "escaped_cron.sh"],
                    length: 2048,
                },
            ],
        };

        let bytes = torrent.to_bencode().expect("encode test torrent");
        let report = analyze_torrent_bytes(&bytes, "tok-123".to_string()).expect("precheck parse");

        assert_eq!(report.torrent_name, "Game_And_Movie_Pack");
        assert_eq!(report.info_hash.len(), 40);
        assert_eq!(report.files.len(), 8);

        let f0 = &report.files[0];
        assert_eq!(f0.precheck_status, SecurityStatus::Green);
        assert!(f0.recommended_selected);
        assert!(f0.alerts.is_empty());

        let f1 = &report.files[1];
        assert_eq!(f1.precheck_status, SecurityStatus::Red);
        assert!(!f1.recommended_selected);
        assert!(
            f1.alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::DoubleExtension)
        );
        assert!(
            f1.alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::DangerousExtension)
        );

        let f2 = &report.files[2];
        assert_eq!(f2.precheck_status, SecurityStatus::Red);
        assert!(!f2.recommended_selected);
        assert!(
            f2.alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::UnicodeRtlOrSpoof)
        );
        assert!(
            !f2.display_name.contains('\u{202E}'),
            "raw RTL char must be escaped in UI display_name"
        );

        let f3 = &report.files[3];
        assert_eq!(f3.precheck_status, SecurityStatus::Yellow);
        assert!(
            f3.alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::SizeAnomaly)
        );

        let f4 = &report.files[4];
        assert_eq!(f4.precheck_status, SecurityStatus::Yellow);
        assert!(
            f4.alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::SizeAnomaly)
        );

        let f5 = &report.files[5];
        assert!(f5.precheck_status >= SecurityStatus::Yellow);
        assert!(
            f5.alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::DangerousExtension)
        );

        let f6 = &report.files[6];
        assert!(
            f6.alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::DangerousExtension)
        );
        assert!(f6.dependency_hint.is_some());

        let f7 = &report.files[7];
        assert_eq!(f7.precheck_status, SecurityStatus::Red);
        assert!(f7.sanitized_relative_path.is_none());
        assert!(!f7.recommended_selected);
        assert!(
            f7.alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::UnsafePath)
        );
    }

    #[test]
    fn detects_whitespace_padded_double_extension_lures() {
        let entry = analyze_file_entry(0, "Feature_Movie.mkv                    .exe", 900_000, false);
        assert_eq!(entry.precheck_status, SecurityStatus::Red);
        assert!(!entry.recommended_selected);
        assert!(
            entry
                .alerts
                .iter()
                .any(|a| a.kind == PrecheckAlertKind::DoubleExtension),
            "space-padded double extension lure must be caught as DoubleExtension"
        );
    }
}
