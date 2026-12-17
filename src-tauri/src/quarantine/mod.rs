pub mod storage;

use crate::os_adapter::QuarantineBackend;
use anyhow::{Context, Result, bail};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn is_windows_reserved_segment(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim();
    WINDOWS_RESERVED_NAMES
        .iter()
        .any(|r| r.eq_ignore_ascii_case(stem))
}

/// Validates and normalizes an untrusted relative file path from a `.torrent` dictionary.
/// Blocks Unix/Windows path traversal (`../`, `..\`), absolute paths, drive letters / NTFS ADS (`:`),
/// control/NUL characters, and Windows reserved device names.
pub fn validate_relative_torrent_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        bail!("empty torrent file path");
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        bail!("absolute path is forbidden in torrent: {raw:?}");
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        bail!("control or NUL character in torrent path: {raw:?}");
    }
    if raw.contains(':') {
        bail!("colon / drive prefix / NTFS ADS is forbidden in torrent path: {raw:?}");
    }

    let mut clean = PathBuf::new();
    let mut segment_count = 0usize;

    for part in raw.split(['/', '\\']) {
        if part.is_empty() {
            bail!("empty path segment in torrent path: {raw:?}");
        }
        if part == "." || part == ".." {
            bail!("path traversal segment {part:?} in torrent path: {raw:?}");
        }
        let trimmed = part.trim_end_matches([' ', '.']);
        if trimmed.is_empty() {
            bail!("degenerate whitespace/dot segment in torrent path: {raw:?}");
        }
        if is_windows_reserved_segment(trimmed) {
            bail!("Windows reserved device name in torrent path: {part:?}");
        }
        clean.push(part);
        segment_count += 1;
    }

    if segment_count == 0 {
        bail!("no valid segments in torrent path: {raw:?}");
    }
    Ok(clean)
}

pub fn sanitize_release_folder_name(raw_name: &str) -> String {
    let filtered: String = raw_name
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_control(*c))
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            _ => c,
        })
        .collect();
    let trimmed = filtered.trim().trim_matches('.').trim();
    if trimmed.is_empty() || is_windows_reserved_segment(trimmed) {
        "SaveTorrent_Release".to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200B}'..='\u{200D}'
            | '\u{FEFF}'
    )
}

fn ensure_not_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("security violation: symlink detected at {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("failed to stat {}", path.display())),
    }
}

fn create_dir_chain_no_symlinks(target_dir: &Path, dir_mode: u32) -> Result<()> {
    let mut current = PathBuf::new();
    for comp in target_dir.components() {
        current.push(comp);
        ensure_not_symlink(&current)?;
        if !current.exists() {
            fs::create_dir(&current)
                .or_else(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })
                .with_context(|| format!("failed to create directory {}", current.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&current, fs::Permissions::from_mode(dir_mode))?;
            }
        }
        ensure_not_symlink(&current)?;
    }
    Ok(())
}

fn open_blob_no_follow(blob_path: &Path, write: bool, create: bool) -> Result<File> {
    ensure_not_symlink(blob_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(write).create(create);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT prevents transparently following NTFS symlinks/junctions
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts
        .open(blob_path)
        .with_context(|| format!("failed to open quarantine blob {}", blob_path.display()))?;

    #[cfg(unix)]
    if create || write {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(windows)]
    if create {
        // Attach Mark-of-the-Web (ZoneId=3) ADS so Windows SmartScreen/Defender treats quarantined blobs as untrusted
        let motw_path = format!("{}:Zone.Identifier", blob_path.display());
        let _ = fs::write(motw_path, "[ZoneTransfer]\r\nZoneId=3\r\n");
    }

    Ok(file)
}

#[derive(Debug, Clone, Default)]
pub struct LinuxQuarantineBackend;

pub type PlatformQuarantineBackend = LinuxQuarantineBackend;

pub fn default_quarantine_backend() -> std::sync::Arc<dyn QuarantineBackend> {
    std::sync::Arc::new(PlatformQuarantineBackend::new())
}

impl LinuxQuarantineBackend {
    pub fn new() -> Self {
        Self
    }
}

impl QuarantineBackend for LinuxQuarantineBackend {
    fn create_session(&self, root_dir: &Path, session_id: &str) -> Result<PathBuf> {
        if session_id.is_empty()
            || session_id.contains('/')
            || session_id.contains('\\')
            || session_id.contains("..")
        {
            bail!("invalid quarantine session_id: {session_id:?}");
        }
        create_dir_chain_no_symlinks(root_dir, 0o700)?;
        let session_dir = root_dir.join(session_id);
        let blobs_dir = session_dir.join("blobs");
        create_dir_chain_no_symlinks(&blobs_dir, 0o700)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&session_dir, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(session_dir)
    }

    fn allocate_file_blob(&self, session_dir: &Path, file_id: usize, length: u64) -> Result<PathBuf> {
        ensure_not_symlink(session_dir)?;
        let blobs_dir = session_dir.join("blobs");
        create_dir_chain_no_symlinks(&blobs_dir, 0o700)?;
        let path = self.blob_path(session_dir, file_id);
        let file = open_blob_no_follow(&path, true, true)?;
        file.set_len(length)
            .with_context(|| format!("failed to resize quarantine blob {}", path.display()))?;
        Ok(path)
    }

    fn pread_blob(
        &self,
        session_dir: &Path,
        file_id: usize,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        let path = self.blob_path(session_dir, file_id);
        let file = open_blob_no_follow(&path, false, false)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.read_exact_at(buf, offset)
                .with_context(|| format!("pread_blob failed for file_id={file_id} at {offset}"))?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let mut f = file;
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(buf)?;
        }
        Ok(())
    }

    fn pwrite_blob(
        &self,
        session_dir: &Path,
        file_id: usize,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let path = self.blob_path(session_dir, file_id);
        let file = open_blob_no_follow(&path, true, true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.write_all_at(data, offset)
                .with_context(|| format!("pwrite_blob failed for file_id={file_id} at {offset}"))?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let mut f = file;
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(data)?;
        }
        Ok(())
    }

    fn blob_path(&self, session_dir: &Path, file_id: usize) -> PathBuf {
        session_dir.join("blobs").join(format!("{file_id}.qbin"))
    }

    fn delete_blob(&self, session_dir: &Path, file_id: usize) -> Result<()> {
        let path = self.blob_path(session_dir, file_id);
        ensure_not_symlink(&path)?;
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("failed to delete quarantine blob {}", path.display()))?;
        }
        Ok(())
    }

    fn release_file(
        &self,
        session_dir: &Path,
        file_id: usize,
        release_root: &Path,
        relative_target: &Path,
    ) -> Result<PathBuf> {
        let raw_rel = relative_target
            .to_str()
            .context("non-UTF8 relative target path")?;
        let clean_rel = validate_relative_torrent_path(raw_rel)?;

        create_dir_chain_no_symlinks(release_root, 0o755)?;
        let full_target = release_root.join(&clean_rel);

        if let Some(parent) = full_target.parent() {
            create_dir_chain_no_symlinks(parent, 0o755)?;
        }
        ensure_not_symlink(&full_target)?;

        let src_path = self.blob_path(session_dir, file_id);
        let mut src = open_blob_no_follow(&src_path, false, false)?;

        let mut dst_opts = OpenOptions::new();
        dst_opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dst_opts
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            dst_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let mut dst = dst_opts
            .open(&full_target)
            .with_context(|| format!("failed to open release target {}", full_target.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Ensure released file is NEVER marked executable automatically
            dst.set_permissions(fs::Permissions::from_mode(0o644))?;
        }

        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let n = src.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            dst.write_all(&buffer[..n])?;
        }
        dst.sync_all()?;

        Ok(full_target)
    }

    fn purge_session(&self, session_dir: &Path) -> Result<()> {
        ensure_not_symlink(session_dir)?;
        if session_dir.exists() {
            fs::remove_dir_all(session_dir).with_context(|| {
                format!(
                    "failed to purge quarantine directory {}",
                    session_dir.display()
                )
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn rejects_path_traversal_absolute_paths_and_windows_drive_escapes() {
        let bad_paths = [
            "../etc/passwd",
            "subdir/../../secret.txt",
            "..\\AppData\\Roaming\\evil.exe",
            "folder\\..\\..\\evil.dll",
            "/etc/shadow",
            "\\Windows\\System32\\cmd.exe",
            "C:\\Users\\Public\\payload.exe",
            "D:autorun.inf",
            "",
            ".",
            "movie\0.mkv",
            "CON.txt",
            "nested/NUL",
        ];
        for bad in bad_paths {
            assert!(
                validate_relative_torrent_path(bad).is_err(),
                "path {bad:?} must be rejected"
            );
        }

        let valid = validate_relative_torrent_path("Season 1/Episode 01.mkv").unwrap();
        assert_eq!(valid, PathBuf::from("Season 1/Episode 01.mkv"));
    }

    #[test]
    fn quarantine_blobs_enforce_0600_no_exec_and_isolate_boundary_data() {
        let tmp = tempdir().unwrap();
        let backend = LinuxQuarantineBackend::new();
        let session_dir = backend
            .create_session(tmp.path(), "sess-001")
            .expect("create quarantine session");

        let blob0 = backend.allocate_file_blob(&session_dir, 0, 12).unwrap();
        backend
            .pwrite_blob(&session_dir, 0, 0, b"clean-video!")
            .unwrap();
        // Simulate BitTorrent v1 boundary piece spilling 5 bytes into unselected neighbor file_id=1
        let _blob1 = backend.allocate_file_blob(&session_dir, 1, 5).unwrap();
        backend
            .pwrite_blob(&session_dir, 1, 0, b"MZ\x90\x00\x03")
            .unwrap();

        let mut read_back = [0u8; 12];
        backend
            .pread_blob(&session_dir, 0, 0, &mut read_back)
            .unwrap();
        assert_eq!(&read_back, b"clean-video!");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sess_mode = fs::metadata(&session_dir).unwrap().permissions().mode() & 0o777;
            let blob_mode = fs::metadata(&blob0).unwrap().permissions().mode() & 0o777;
            assert_eq!(sess_mode, 0o700, "quarantine directory must be 0700");
            assert_eq!(
                blob_mode, 0o600,
                "quarantined file must be 0600 without +x"
            );
            assert_eq!(blob_mode & 0o111, 0, "execute bits must never be set");
        }

        // Release ONLY file 0; boundary spill in file 1 must never appear in release_root
        let downloads = tmp.path().join("Downloads").join("MyTorrent");
        let released = backend
            .release_file(&session_dir, 0, &downloads, Path::new("Videos/clip.mp4"))
            .unwrap();
        assert_eq!(fs::read(&released).unwrap(), b"clean-video!");

        backend.purge_session(&session_dir).unwrap();
        assert!(
            !session_dir.exists(),
            "quarantine session must be completely purged"
        );
        let entries: Vec<_> = fs::read_dir(&downloads).unwrap().collect();
        assert_eq!(entries.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_escape_during_quarantine_and_release() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let victim_dir = tmp.path().join("victim_outside");
        fs::create_dir_all(&victim_dir).unwrap();
        let victim_file = victim_dir.join("target.txt");
        fs::write(&victim_file, b"ORIGINAL_SAFE_CONTENT").unwrap();

        let backend = LinuxQuarantineBackend::new();
        let session_dir = backend.create_session(tmp.path(), "sess-sym").unwrap();
        backend.allocate_file_blob(&session_dir, 0, 7).unwrap();
        backend.pwrite_blob(&session_dir, 0, 0, b"PWNED!!").unwrap();

        // Attack 1: Intermediate directory inside release_root is a symlink to victim_dir
        let downloads = tmp.path().join("Downloads");
        fs::create_dir_all(&downloads).unwrap();
        symlink(&victim_dir, downloads.join("escaped_sub")).unwrap();

        let res1 = backend.release_file(
            &session_dir,
            0,
            &downloads,
            Path::new("escaped_sub/target.txt"),
        );
        assert!(
            res1.is_err(),
            "must refuse traversing symlinked subdirectory"
        );
        assert_eq!(fs::read(&victim_file).unwrap(), b"ORIGINAL_SAFE_CONTENT");

        // Attack 2: Destination file itself is a pre-existing symlink to victim_file
        let normal_sub = downloads.join("normal_sub");
        fs::create_dir_all(&normal_sub).unwrap();
        symlink(&victim_file, normal_sub.join("link.txt")).unwrap();

        let res2 = backend.release_file(
            &session_dir,
            0,
            &downloads,
            Path::new("normal_sub/link.txt"),
        );
        assert!(res2.is_err(), "must refuse overwriting symlinked target file");
        assert_eq!(fs::read(&victim_file).unwrap(), b"ORIGINAL_SAFE_CONTENT");
    }
}
