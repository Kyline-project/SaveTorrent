use crate::models::{MagicCheckResult, SecurityStatus};
use anyhow::{Context, Result};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const LNK_MAGIC: &[u8] = &[
    0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x46,
];
const OLE_MSI_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectedFamily {
    WindowsPe,
    LinuxElf,
    MachO,
    WindowsLnk,
    OleCompound,
    ShebangScript,
    Archive,
    MediaOrImage,
    Document,
    TextOrUnknown,
}

fn extract_extension(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let (_, ext) = base.rsplit_once('.')?;
    let lower = ext.trim().to_ascii_lowercase();
    (!lower.is_empty()).then_some(lower)
}

fn detect_signature(header: &[u8]) -> (DetectedFamily, Option<String>, String) {
    if header.len() >= 4 && &header[0..4] == b"\x7FELF" {
        let is_appimage = header.len() >= 11 && &header[8..11] == b"AI\x02";
        let label = if is_appimage {
            "Linux AppImage / ELF Executable"
        } else {
            "Linux ELF Binary"
        };
        return (
            DetectedFamily::LinuxElf,
            Some("application/x-executable".to_string()),
            label.to_string(),
        );
    }

    if header.len() >= 2 && &header[0..2] == b"MZ" {
        let has_pe_sig = if header.len() >= 0x40 {
            let pe_off = u32::from_le_bytes([
                header[0x3C],
                header[0x3D],
                header[0x3E],
                header[0x3F],
            ]) as usize;
            pe_off + 4 <= header.len() && &header[pe_off..pe_off + 4] == b"PE\0\0"
        } else {
            false
        };
        let label = if has_pe_sig {
            "Windows PE Executable (MZ/PE)"
        } else {
            "DOS / Windows MZ Executable"
        };
        return (
            DetectedFamily::WindowsPe,
            Some("application/vnd.microsoft.portable-executable".to_string()),
            label.to_string(),
        );
    }

    if header.len() >= LNK_MAGIC.len() && &header[..LNK_MAGIC.len()] == LNK_MAGIC {
        return (
            DetectedFamily::WindowsLnk,
            Some("application/x-ms-shortcut".to_string()),
            "Windows Shell Link (.lnk)".to_string(),
        );
    }

    if header.len() >= OLE_MSI_MAGIC.len() && &header[..OLE_MSI_MAGIC.len()] == OLE_MSI_MAGIC {
        return (
            DetectedFamily::OleCompound,
            Some("application/x-ole-storage".to_string()),
            "OLE Compound Document / Windows Installer (.msi)".to_string(),
        );
    }

    if header.len() >= 2 && &header[0..2] == b"#!" {
        return (
            DetectedFamily::ShebangScript,
            Some("text/x-shellscript".to_string()),
            "Скрипт с заголовком интерпретатора (#!)".to_string(),
        );
    }

    if let Some(kind) = infer::get(header) {
        let mime = kind.mime_type().to_string();
        let family = match kind.matcher_type() {
            infer::MatcherType::App => {
                if mime.contains("mach-binary") {
                    DetectedFamily::MachO
                } else if mime.contains("executable") || mime.contains("msdownload") {
                    DetectedFamily::WindowsPe
                } else {
                    DetectedFamily::Archive
                }
            }
            infer::MatcherType::Archive => DetectedFamily::Archive,
            infer::MatcherType::Image | infer::MatcherType::Video | infer::MatcherType::Audio => {
                DetectedFamily::MediaOrImage
            }
            infer::MatcherType::Doc | infer::MatcherType::Book => DetectedFamily::Document,
            _ => DetectedFamily::TextOrUnknown,
        };
        return (
            family,
            Some(mime.clone()),
            format!("{} ({})", kind.extension().to_uppercase(), mime),
        );
    }

    (
        DetectedFamily::TextOrUnknown,
        None,
        "Текст или нераспознанный бинарный поток".to_string(),
    )
}

fn extension_matches_family(ext: Option<&str>, family: DetectedFamily) -> bool {
    match family {
        DetectedFamily::WindowsPe => matches!(
            ext,
            Some(
                "exe" | "dll" | "scr" | "sys" | "ocx" | "cpl" | "efi" | "mui" | "com" | "drv"
                    | "asi"
            )
        ),
        DetectedFamily::LinuxElf => matches!(
            ext,
            None | Some("elf" | "so" | "bin" | "run" | "appimage" | "out" | "ko" | "o")
        ),
        DetectedFamily::MachO => matches!(ext, None | Some("dylib" | "bundle" | "macho" | "bin")),
        DetectedFamily::WindowsLnk => matches!(ext, Some("lnk")),
        DetectedFamily::OleCompound => {
            matches!(ext, Some("msi" | "msp" | "mst" | "doc" | "xls" | "ppt" | "msg"))
        }
        DetectedFamily::ShebangScript => matches!(
            ext,
            None | Some("sh" | "bash" | "zsh" | "py" | "pl" | "rb" | "js" | "php" | "run")
        ),
        DetectedFamily::Archive => true,
        DetectedFamily::MediaOrImage | DetectedFamily::Document | DetectedFamily::TextOrUnknown => {
            true
        }
    }
}

pub fn analyze_magic_bytes(header: &[u8], declared_file_name: &str) -> MagicCheckResult {
    let declared_extension = extract_extension(declared_file_name);
    let (family, detected_mime, detected_kind) = detect_signature(header);

    let is_exec_family = matches!(
        family,
        DetectedFamily::WindowsPe
            | DetectedFamily::LinuxElf
            | DetectedFamily::MachO
            | DetectedFamily::WindowsLnk
            | DetectedFamily::ShebangScript
    );

    if is_exec_family && !extension_matches_family(declared_extension.as_deref(), family) {
        let ext_disp = declared_extension
            .as_deref()
            .map(|e| format!(".{e}"))
            .unwrap_or_else(|| "<без расширения>".to_string());
        return MagicCheckResult {
            declared_extension,
            detected_mime,
            detected_kind: detected_kind.clone(),
            mismatch: true,
            status: SecurityStatus::Red,
            summary: format!(
                "Критическая подмена типа: файл с расширением {ext_disp} по заголовку является исполняемым ({detected_kind})."
            ),
        };
    }

    if family == DetectedFamily::OleCompound
        && !extension_matches_family(declared_extension.as_deref(), family)
    {
        let ext_disp = declared_extension
            .as_deref()
            .map(|e| format!(".{e}"))
            .unwrap_or_else(|| "<без расширения>".to_string());
        return MagicCheckResult {
            declared_extension,
            detected_mime,
            detected_kind: detected_kind.clone(),
            mismatch: true,
            status: SecurityStatus::Red,
            summary: format!(
                "Подмена контейнера OLE/MSI: файл {ext_disp} содержит заголовок Windows Installer / OLE ({detected_kind})."
            ),
        };
    }

    // Warn if an archive header is disguised as media/image/text
    if family == DetectedFamily::Archive
        && let Some(ref ext) = declared_extension
        && matches!(
            ext.as_str(),
            "jpg" | "jpeg" | "png" | "gif" | "mkv" | "mp4" | "avi" | "mp3" | "txt" | "srt" | "pdf"
        )
    {
        let summary = format!(
            "Несоответствие заголовка: файл .{ext} на самом деле является архивом ({detected_kind})."
        );
        return MagicCheckResult {
            declared_extension,
            detected_mime,
            detected_kind,
            mismatch: true,
            status: SecurityStatus::Yellow,
            summary,
        };
    }

    let guessed_mime = declared_extension
        .as_deref()
        .and_then(|e| mime_guess::from_ext(e).first_raw())
        .map(str::to_string);

    MagicCheckResult {
        declared_extension,
        detected_mime: detected_mime.or(guessed_mime),
        detected_kind: detected_kind.clone(),
        mismatch: false,
        status: SecurityStatus::Green,
        summary: format!("Сигнатура заголовка соответствует расширению ({detected_kind})."),
    }
}

pub fn analyze_magic_file(path: &Path, declared_file_name: &str) -> Result<MagicCheckResult> {
    let mut file = File::open(path)
        .with_context(|| format!("failed to open {} for magic check", path.display()))?;
    let mut buf = vec![0u8; 8192];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(analyze_magic_bytes(&buf, declared_file_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_elf_and_pe_disguised_as_media_or_pdf_and_accepts_honest_files() {
        let mut fake_mkv_elf = vec![0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
        fake_mkv_elf.resize(64, 0);
        let r_elf = analyze_magic_bytes(&fake_mkv_elf, "movie_1080p.mkv");
        assert!(r_elf.mismatch);
        assert_eq!(r_elf.status, SecurityStatus::Red);

        let mut fake_pdf_pe = vec![0u8; 128];
        fake_pdf_pe[0..2].copy_from_slice(b"MZ");
        fake_pdf_pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        fake_pdf_pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        let r_pe = analyze_magic_bytes(&fake_pdf_pe, "manual.pdf");
        assert!(r_pe.mismatch);
        assert_eq!(r_pe.status, SecurityStatus::Red);

        let lnk_header = [
            0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        ];
        let r_lnk = analyze_magic_bytes(&lnk_header, "cover.jpg");
        assert!(r_lnk.mismatch);
        assert_eq!(r_lnk.status, SecurityStatus::Red);

        let png_header = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];
        let r_png = analyze_magic_bytes(&png_header, "poster.png");
        assert!(!r_png.mismatch);
        assert_eq!(r_png.status, SecurityStatus::Green);

        let r_honest_pe = analyze_magic_bytes(&fake_pdf_pe, "setup.exe");
        assert!(!r_honest_pe.mismatch);
    }
}
