use crate::analyzer::magic::analyze_magic_bytes;
use crate::analyzer::pe_elf::analyze_binary_or_script_bytes;
use crate::analyzer::precheck::analyze_file_entry;
use crate::analyzer::yara::YaraEngine;
use crate::models::{ArchiveUnpackResult, NestedFileFinding, SecurityStatus};
use crate::os_adapter::linux::find_executable;
use anyhow::Result;
use flate2::read::GzDecoder;
use sevenz_rust2::{ArchiveReader, Password};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

const MAX_RECURSION_DEPTH: usize = 3;
const MAX_UNPACKED_FILES: usize = 200;
const MAX_ENTRY_BYTES: u64 = 32 * 1024 * 1024; // 32 MB per nested entry
const MAX_TOTAL_UNPACKED_BYTES: u64 = 192 * 1024 * 1024; // 192 MB zip-bomb ceiling

struct UnpackAcc {
    unpacked_files_count: usize,
    total_bytes: u64,
    encrypted_or_unreadable: bool,
    nested_findings: Vec<NestedFileFinding>,
    status: SecurityStatus,
    notes: Vec<String>,
}

impl UnpackAcc {
    fn new() -> Self {
        Self {
            unpacked_files_count: 0,
            total_bytes: 0,
            encrypted_or_unreadable: false,
            nested_findings: Vec::new(),
            status: SecurityStatus::Green,
            notes: Vec::new(),
        }
    }

    fn inspect_entry_bytes(
        &mut self,
        inner_path: &str,
        data: &[u8],
        yara: &YaraEngine,
        depth: usize,
    ) {
        if self.unpacked_files_count >= MAX_UNPACKED_FILES {
            return;
        }
        self.unpacked_files_count += 1;
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);

        let mut entry_status = SecurityStatus::Green;
        let mut reasons = Vec::new();

        let pre = analyze_file_entry(self.unpacked_files_count, inner_path, data.len() as u64, false);
        if pre.precheck_status > SecurityStatus::Green {
            entry_status = entry_status.max_severity(pre.precheck_status);
            for a in pre.alerts {
                reasons.push(a.message);
            }
        }

        let magic = analyze_magic_bytes(data, inner_path);
        if magic.status > SecurityStatus::Green {
            entry_status = entry_status.max_severity(magic.status);
            reasons.push(magic.summary);
        }

        let bin = analyze_binary_or_script_bytes(data, inner_path);
        if bin.status > SecurityStatus::Green {
            entry_status = entry_status.max_severity(bin.status);
            reasons.push(bin.summary);
        }

        let yara_res = yara.scan_bytes(data);
        if yara_res.status > SecurityStatus::Green {
            entry_status = entry_status.max_severity(yara_res.status);
            reasons.push(yara_res.summary);
        }

        if entry_status > SecurityStatus::Green {
            self.status = self.status.max_severity(entry_status);
            self.nested_findings.push(NestedFileFinding {
                inner_path: inner_path.to_string(),
                size_bytes: data.len() as u64,
                status: entry_status,
                reasons,
            });
        }

        // Recurse into nested archives up to MAX_RECURSION_DEPTH
        if depth + 1 < MAX_RECURSION_DEPTH
            && self.total_bytes < MAX_TOTAL_UNPACKED_BYTES
            && is_supported_archive_name_or_magic(inner_path, data)
            && let Ok(tmp) = tempdir()
        {
            let nested_tmp = tmp.path().join("nested_archive.bin");
            if fs::write(&nested_tmp, data).is_ok() {
                let _ = inspect_archive_at_depth(&nested_tmp, inner_path, yara, depth + 1, self);
            }
        }
    }
}

fn extract_ext(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return "tar.gz".to_string();
    }
    lower
        .rsplit(['/', '\\'])
        .next()
        .and_then(|b| b.rsplit_once('.'))
        .map(|(_, e)| e.to_string())
        .unwrap_or_default()
}

fn is_supported_archive_name_or_magic(name: &str, head: &[u8]) -> bool {
    let ext = extract_ext(name);
    if matches!(
        ext.as_str(),
        "zip" | "7z" | "tar" | "tar.gz" | "tgz" | "gz" | "rar" | "cab" | "msi" | "iso"
    ) {
        return true;
    }
    head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"7z\xBC\xAF\x27\x1C")
        || head.starts_with(b"Rar!\x1A\x07")
        || head.starts_with(b"MSCF")
}

fn detect_installer_flavor(head_and_body: &[u8]) -> Option<&'static str> {
    let lossy = String::from_utf8_lossy(head_and_body);
    if lossy.contains("Inno Setup Setup Data") || lossy.contains("Inno Setup Messages") {
        Some("Inno Setup Installer")
    } else if lossy.contains("NullsoftInst") || lossy.contains("Nullsoft.NSIS") {
        Some("NSIS Installer")
    } else {
        None
    }
}

fn unpack_zip(path: &Path, yara: &YaraEngine, depth: usize, acc: &mut UnpackAcc) -> Result<()> {
    let file = File::open(path)?;
    let mut archive = match zip::ZipArchive::new(file) {
        Ok(a) => a,
        Err(err) => {
            acc.encrypted_or_unreadable = true;
            acc.status = acc.status.max_severity(SecurityStatus::Yellow);
            acc.notes
                .push(format!("Не удалось прочитать структуру ZIP: {err}"));
            return Ok(());
        }
    };

    for idx in 0..archive.len() {
        if acc.unpacked_files_count >= MAX_UNPACKED_FILES
            || acc.total_bytes >= MAX_TOTAL_UNPACKED_BYTES
        {
            acc.notes
                .push("Достигнут защитный лимит распаковки (защита от zip-bomb).".to_string());
            break;
        }
        match archive.by_index(idx) {
            Ok(mut entry) => {
                if entry.encrypted() {
                    acc.encrypted_or_unreadable = true;
                    acc.status = acc.status.max_severity(SecurityStatus::Yellow);
                    acc.notes.push(format!(
                        "Файл '{}' внутри ZIP защищён паролем и не может быть проверен.",
                        entry.name()
                    ));
                    continue;
                }
                if entry.is_dir() {
                    continue;
                }
                let name = entry.name().to_string();
                let mut buf = Vec::new();
                if (&mut entry).take(MAX_ENTRY_BYTES).read_to_end(&mut buf).is_ok() {
                    acc.inspect_entry_bytes(&name, &buf, yara, depth);
                } else {
                    acc.encrypted_or_unreadable = true;
                    acc.status = acc.status.max_severity(SecurityStatus::Yellow);
                    acc.notes
                        .push(format!("Не удалось распаковать запись '{name}' (возможно шифрование)."));
                }
            }
            Err(zip::result::ZipError::UnsupportedArchive(msg))
                if msg.to_ascii_lowercase().contains("password") =>
            {
                acc.encrypted_or_unreadable = true;
                acc.status = acc.status.max_severity(SecurityStatus::Yellow);
                acc.notes
                    .push("ZIP-архив защищён паролем — содержимое недоступно для проверки.".to_string());
                break;
            }
            Err(err) => {
                acc.encrypted_or_unreadable = true;
                acc.status = acc.status.max_severity(SecurityStatus::Yellow);
                acc.notes
                    .push(format!("Ошибка чтения записи ZIP (возможно пароль): {err}"));
                break;
            }
        }
    }
    Ok(())
}

fn unpack_7z(path: &Path, yara: &YaraEngine, depth: usize, acc: &mut UnpackAcc) -> Result<()> {
    let mut reader = match ArchiveReader::open(path, Password::empty()) {
        Ok(r) => r,
        Err(err) => {
            acc.encrypted_or_unreadable = true;
            acc.status = acc.status.max_severity(SecurityStatus::Yellow);
            acc.notes.push(format!(
                "Архив 7z зашифрован заголовком или повреждён: {err}"
            ));
            return Ok(());
        }
    };

    let res = reader.for_each_entries(|entry, content| {
        if entry.is_directory() {
            return Ok(true);
        }
        if acc.unpacked_files_count >= MAX_UNPACKED_FILES
            || acc.total_bytes >= MAX_TOTAL_UNPACKED_BYTES
        {
            return Ok(false);
        }
        let mut buf = Vec::new();
        content.take(MAX_ENTRY_BYTES).read_to_end(&mut buf)?;
        acc.inspect_entry_bytes(entry.name(), &buf, yara, depth);
        Ok(true)
    });

    if let Err(err) = res {
        acc.encrypted_or_unreadable = true;
        acc.status = acc.status.max_severity(SecurityStatus::Yellow);
        acc.notes.push(format!(
            "Не удалось распаковать 7z без пароля (вероятно запаролен): {err}"
        ));
    }
    Ok(())
}

fn unpack_tar_reader<R: Read>(
    reader: R,
    yara: &YaraEngine,
    depth: usize,
    acc: &mut UnpackAcc,
) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    let Ok(entries) = archive.entries() else {
        acc.encrypted_or_unreadable = true;
        acc.status = acc.status.max_severity(SecurityStatus::Yellow);
        return Ok(());
    };

    for item in entries {
        if acc.unpacked_files_count >= MAX_UNPACKED_FILES
            || acc.total_bytes >= MAX_TOTAL_UNPACKED_BYTES
        {
            break;
        }
        let Ok(mut entry) = item else {
            continue;
        };
        let kind = entry.header().entry_type();
        let path_str = entry
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "<invalid_tar_entry>".to_string());

        if kind.is_symlink() || kind.is_hard_link() {
            acc.status = acc.status.max_severity(SecurityStatus::Yellow);
            acc.nested_findings.push(NestedFileFinding {
                inner_path: path_str,
                size_bytes: 0,
                status: SecurityStatus::Yellow,
                reasons: vec!["Символическая или жёсткая ссылка внутри TAR-архива".to_string()],
            });
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        let mut buf = Vec::new();
        if (&mut entry).take(MAX_ENTRY_BYTES).read_to_end(&mut buf).is_ok() {
            acc.inspect_entry_bytes(&path_str, &buf, yara, depth);
        }
    }
    Ok(())
}

fn unpack_cab(path: &Path, yara: &YaraEngine, depth: usize, acc: &mut UnpackAcc) -> Result<()> {
    let file = File::open(path)?;
    let Ok(mut cabinet) = cab::Cabinet::new(file) else {
        acc.encrypted_or_unreadable = true;
        acc.status = acc.status.max_severity(SecurityStatus::Yellow);
        return Ok(());
    };
    let names: Vec<String> = cabinet
        .folder_entries()
        .flat_map(|f| f.file_entries().map(|e| e.name().to_string()))
        .take(MAX_UNPACKED_FILES)
        .collect();

    for name in names {
        if acc.total_bytes >= MAX_TOTAL_UNPACKED_BYTES {
            break;
        }
        if let Ok(mut r) = cabinet.read_file(&name) {
            let mut buf = Vec::new();
            if (&mut r).take(MAX_ENTRY_BYTES).read_to_end(&mut buf).is_ok() {
                acc.inspect_entry_bytes(&name, &buf, yara, depth);
            }
        }
    }
    Ok(())
}

fn unpack_msi_streams(
    path: &Path,
    yara: &YaraEngine,
    depth: usize,
    acc: &mut UnpackAcc,
) -> Result<()> {
    let Ok(mut pkg) = msi::open(path) else {
        acc.encrypted_or_unreadable = true;
        acc.status = acc.status.max_severity(SecurityStatus::Yellow);
        return Ok(());
    };
    let streams: Vec<String> = pkg.streams().take(MAX_UNPACKED_FILES).collect();
    for sname in streams {
        if let Ok(mut sr) = pkg.read_stream(&sname) {
            let mut buf = Vec::new();
            if (&mut sr).take(MAX_ENTRY_BYTES).read_to_end(&mut buf).is_ok() {
                acc.inspect_entry_bytes(&format!("msi_stream/{sname}"), &buf, yara, depth);
            }
        }
    }
    Ok(())
}

fn run_bounded_unpack_cmd(cmd: &mut Command) -> Result<(bool, String)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            let lim = libc::rlimit {
                rlim_cur: MAX_TOTAL_UNPACKED_BYTES,
                rlim_max: MAX_TOTAL_UNPACKED_BYTES,
            };
            let _ = libc::setrlimit(libc::RLIMIT_FSIZE, &lim);
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;
    let stderr_handle = child.stderr.take().map(|mut err| {
        thread::spawn(move || {
            let mut s = String::new();
            let _ = (&mut err).take(16384).read_to_string(&mut s);
            let _ = std::io::copy(&mut err, &mut std::io::sink());
            s
        })
    });

    let started = Instant::now();
    let timeout = Duration::from_secs(15);
    let ok = loop {
        if let Some(st) = child.try_wait()? {
            break st.success();
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Ok((false, "timeout".to_string()));
        }
        thread::sleep(Duration::from_millis(25));
    };

    let stderr_str = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok((ok, stderr_str))
}

fn unpack_via_external_cli(
    path: &Path,
    format_label: &str,
    yara: &YaraEngine,
    depth: usize,
    acc: &mut UnpackAcc,
) -> Result<()> {
    let tmp = tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700));
    }

    let extracted_ok = if format_label == "Inno Setup Installer" {
        if let Some(inno) = find_executable("innoextract") {
            let mut cmd = Command::new(inno);
            cmd.arg("--extract")
                .arg("--silent")
                .arg("--output-dir")
                .arg(tmp.path())
                .arg(path);
            run_bounded_unpack_cmd(&mut cmd).is_ok_and(|(ok, _)| ok)
        } else {
            acc.status = acc.status.max_severity(SecurityStatus::Yellow);
            acc.notes.push(
                "Инсталлятор Inno Setup: утилита innoextract не установлена, выполнен только статический PE/YARA-анализ."
                    .to_string(),
            );
            return Ok(());
        }
    } else if let Some(sz) = find_executable("7z").or_else(|| find_executable("7zz")) {
        let mut cmd = Command::new(sz);
        cmd.arg("x")
            .arg("-y")
            .arg("-p")
            .arg(format!("-o{}", tmp.path().display()))
            .arg(path);
        match run_bounded_unpack_cmd(&mut cmd) {
            Ok((true, _)) => true,
            Ok((false, stderr_raw)) => {
                let stderr = stderr_raw.to_ascii_lowercase();
                if stderr.contains("password") || stderr.contains("encrypted") || stderr.contains("wrong password") {
                    acc.encrypted_or_unreadable = true;
                }
                acc.status = acc.status.max_severity(SecurityStatus::Yellow);
                acc.notes.push(format!(
                    "7z не смог распаковать {format_label} (возможно архив защищён паролем или превышен лимит)."
                ));
                return Ok(());
            }
            Err(_) => false,
        }
    } else if format_label != "NSIS Installer"
        && let Some(bsdtar) = find_executable("bsdtar")
    {
        let mut cmd = Command::new(bsdtar);
        cmd.arg("-xf").arg(path).arg("-C").arg(tmp.path());
        match run_bounded_unpack_cmd(&mut cmd) {
            Ok((true, _)) => true,
            Ok((false, stderr_raw)) => {
                let stderr = stderr_raw.to_ascii_lowercase();
                if stderr.contains("passphrase") || stderr.contains("encrypted") {
                    acc.encrypted_or_unreadable = true;
                }
                acc.status = acc.status.max_severity(SecurityStatus::Yellow);
                acc.notes.push(format!(
                    "bsdtar не смог распаковать {format_label} (возможно архив защищён паролем или превышен лимит)."
                ));
                return Ok(());
            }
            Err(_) => false,
        }
    } else {
        acc.status = acc.status.max_severity(SecurityStatus::Yellow);
        acc.notes.push(format!(
            "{format_label}: внешний распаковщик (7z / unrar) не установлен, глубокая распаковка пропущена."
        ));
        return Ok(());
    };

    if extracted_ok {
        scan_extracted_dir_recursive(tmp.path(), tmp.path(), yara, depth, acc);
    }
    Ok(())
}

fn scan_extracted_dir_recursive(
    root: &Path,
    dir: &Path,
    yara: &YaraEngine,
    depth: usize,
    acc: &mut UnpackAcc,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if acc.unpacked_files_count >= MAX_UNPACKED_FILES
            || acc.total_bytes >= MAX_TOTAL_UNPACKED_BYTES
        {
            return;
        }
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .into_owned();
        if meta.file_type().is_symlink() {
            acc.status = acc.status.max_severity(SecurityStatus::Yellow);
            acc.nested_findings.push(NestedFileFinding {
                inner_path: rel,
                size_bytes: 0,
                status: SecurityStatus::Yellow,
                reasons: vec!["Символическая ссылка внутри архива".to_string()],
            });
            continue;
        }
        if meta.is_dir() {
            scan_extracted_dir_recursive(root, &p, yara, depth, acc);
        } else if meta.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
            }
            if let Ok(mut f) = File::open(&p) {
                let mut buf = Vec::new();
                if (&mut f).take(MAX_ENTRY_BYTES).read_to_end(&mut buf).is_ok() {
                    acc.inspect_entry_bytes(&rel, &buf, yara, depth);
                }
            }
        }
    }
}

fn inspect_archive_at_depth(
    file_path: &Path,
    declared_file_name: &str,
    yara: &YaraEngine,
    depth: usize,
    acc: &mut UnpackAcc,
) -> Result<Option<String>> {
    let mut f = File::open(file_path)?;
    let mut head = vec![0u8; 64 * 1024];
    let n = f.read(&mut head)?;
    head.truncate(n);

    let ext = extract_ext(declared_file_name);

    if head.starts_with(b"PK\x03\x04") || ext == "zip" {
        unpack_zip(file_path, yara, depth, acc)?;
        return Ok(Some("ZIP".to_string()));
    }
    if head.starts_with(b"7z\xBC\xAF\x27\x1C") || ext == "7z" {
        unpack_7z(file_path, yara, depth, acc)?;
        return Ok(Some("7z".to_string()));
    }
    if ext == "tar.gz" || ext == "tgz" || (head.starts_with(&[0x1F, 0x8B]) && ext == "gz") {
        let gz = GzDecoder::new(File::open(file_path)?);
        unpack_tar_reader(gz, yara, depth, acc)?;
        return Ok(Some("TAR.GZ".to_string()));
    }
    if ext == "tar" || (head.len() > 262 && &head[257..262] == b"ustar") {
        unpack_tar_reader(File::open(file_path)?, yara, depth, acc)?;
        return Ok(Some("TAR".to_string()));
    }
    if head.starts_with(b"MSCF") || ext == "cab" {
        unpack_cab(file_path, yara, depth, acc)?;
        return Ok(Some("Microsoft Cabinet (.cab)".to_string()));
    }
    if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) && ext == "msi" {
        unpack_msi_streams(file_path, yara, depth, acc)?;
        return Ok(Some("Windows Installer (.msi)".to_string()));
    }
    if head.starts_with(b"Rar!\x1A\x07") || ext == "rar" {
        unpack_via_external_cli(file_path, "RAR Archive", yara, depth, acc)?;
        return Ok(Some("RAR".to_string()));
    }
    if matches!(ext.as_str(), "iso" | "img")
        || (head.len() > 0x8006 && &head[0x8001..0x8006] == b"CD001")
    {
        unpack_via_external_cli(file_path, "Disk Image (ISO/IMG)", yara, depth, acc)?;
        return Ok(Some("ISO/IMG".to_string()));
    }

    // Check PE overlay/header for Inno Setup or NSIS installer markers
    if head.starts_with(b"MZ") {
        let mut probe = Vec::new();
        File::open(file_path)?
            .take(8 * 1024 * 1024)
            .read_to_end(&mut probe)?;
        if let Some(flavor) = detect_installer_flavor(&probe) {
            unpack_via_external_cli(file_path, flavor, yara, depth, acc)?;
            return Ok(Some(flavor.to_string()));
        }
    }

    Ok(None)
}

pub fn unpack_and_inspect(
    file_path: &Path,
    declared_file_name: &str,
    yara: &YaraEngine,
) -> Result<ArchiveUnpackResult> {
    let mut acc = UnpackAcc::new();
    let format = inspect_archive_at_depth(file_path, declared_file_name, yara, 0, &mut acc)?;

    let Some(fmt) = format else {
        return Ok(ArchiveUnpackResult {
            is_archive_or_installer: false,
            archive_format: None,
            encrypted_or_unreadable: false,
            unpacked_files_count: 0,
            nested_findings: Vec::new(),
            status: SecurityStatus::Green,
            summary: "Не является архивом или составным инсталлятором.".to_string(),
        });
    };

    let summary = if acc.status == SecurityStatus::Red {
        format!(
            "Внутри {fmt} (проверено вложений: {}) обнаружены угрозы ({})!",
            acc.unpacked_files_count,
            acc.nested_findings.len()
        )
    } else if acc.encrypted_or_unreadable {
        format!(
            "Архив {fmt} защищён паролем или частично нечитаем — требуется внимание пользователя. {}",
            acc.notes.join(" ")
        )
    } else if !acc.nested_findings.is_empty() || !acc.notes.is_empty() {
        format!(
            "Проверено вложений в {fmt}: {} (предупреждений: {}). {}",
            acc.unpacked_files_count,
            acc.nested_findings.len(),
            acc.notes.join(" ")
        )
    } else {
        format!(
            "Безопасная распаковка {fmt}: проверено вложенных файлов — {}, угроз нет.",
            acc.unpacked_files_count
        )
    };

    Ok(ArchiveUnpackResult {
        is_archive_or_installer: true,
        archive_format: Some(fmt),
        encrypted_or_unreadable: acc.encrypted_or_unreadable,
        unpacked_files_count: acc.unpacked_files_count,
        nested_findings: acc.nested_findings,
        status: acc.status,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn recursively_scans_zip_nested_threat_and_flags_encrypted_zip_as_yellow() {
        let tmp = tempdir().unwrap();
        let yara = YaraEngine::new("").unwrap();

        let zip_path = tmp.path().join("bundle.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("readme.txt", opts).unwrap();
            zw.write_all(b"Clean documentation").unwrap();

            zw.start_file("video/episode.mkv", opts).unwrap();
            let mut fake_pe = vec![0u8; 128];
            fake_pe[0..2].copy_from_slice(b"MZ");
            fake_pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
            fake_pe[0x40..0x44].copy_from_slice(b"PE\0\0");
            zw.write_all(&fake_pe).unwrap();
            zw.finish().unwrap();
        }

        let res_threat = unpack_and_inspect(&zip_path, "bundle.zip", &yara).unwrap();
        assert!(res_threat.is_archive_or_installer);
        assert_eq!(res_threat.status, SecurityStatus::Red);
        assert!(
            res_threat
                .nested_findings
                .iter()
                .any(|n| n.inner_path.contains("episode.mkv") && n.status == SecurityStatus::Red)
        );

        let enc_zip_path = tmp.path().join("protected.zip");
        {
            let name = b"secret.exe";
            let mut raw = Vec::new();
            raw.extend_from_slice(b"PK\x03\x04");
            raw.extend_from_slice(&20u16.to_le_bytes());
            raw.extend_from_slice(&0x0001u16.to_le_bytes()); // bit 0 = encrypted
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&12u32.to_le_bytes());
            raw.extend_from_slice(&12u32.to_le_bytes());
            raw.extend_from_slice(&(name.len() as u16).to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(name);
            raw.extend_from_slice(&[0xAA; 12]);
            let cd_offset = raw.len() as u32;
            raw.extend_from_slice(b"PK\x01\x02");
            raw.extend_from_slice(&20u16.to_le_bytes());
            raw.extend_from_slice(&20u16.to_le_bytes());
            raw.extend_from_slice(&0x0001u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&12u32.to_le_bytes());
            raw.extend_from_slice(&12u32.to_le_bytes());
            raw.extend_from_slice(&(name.len() as u16).to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(name);
            let cd_size = (raw.len() as u32) - cd_offset;
            raw.extend_from_slice(b"PK\x05\x06");
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&1u16.to_le_bytes());
            raw.extend_from_slice(&1u16.to_le_bytes());
            raw.extend_from_slice(&cd_size.to_le_bytes());
            raw.extend_from_slice(&cd_offset.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            fs::write(&enc_zip_path, raw).unwrap();
        }

        let res_enc = unpack_and_inspect(&enc_zip_path, "protected.zip", &yara).unwrap();
        assert!(res_enc.encrypted_or_unreadable);
        assert_eq!(res_enc.status, SecurityStatus::Yellow);
    }
}
