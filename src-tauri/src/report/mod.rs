pub mod export;

use crate::models::{
    AppSettings, FileStageState, ReleaseResult, SecurityStatus, SessionPhase,
};
use crate::os_adapter::QuarantineBackend;
use crate::quarantine::sanitize_release_folder_name;
use crate::torrent::coordinator::QueueStateMachine;
use anyhow::{Result, bail};
use std::collections::HashSet;
use std::path::Path;

pub fn release_verified_session(
    sm: &mut QueueStateMachine,
    quarantine: &dyn QuarantineBackend,
    settings: &AppSettings,
    approved_yellow_file_ids: &[usize],
) -> Result<ReleaseResult> {
    if matches!(
        sm.snapshot.phase,
        SessionPhase::Downloading | SessionPhase::PausedOnThreat | SessionPhase::Aborted
    ) {
        bail!(
            "Невозможно выпустить файлы: загрузка или реакция на обнаруженную угрозу ещё не завершена."
        );
    }

    let approved_yellow: HashSet<usize> = approved_yellow_file_ids.iter().copied().collect();
    let folder_name = sanitize_release_folder_name(&sm.snapshot.torrent_name);
    let target_root = settings.downloads_dir.join(folder_name);

    let mut released_files = Vec::new();
    let mut skipped_files = Vec::new();

    for file in &mut sm.snapshot.files {
        if !file.selected {
            skipped_files.push(format!("{} (исключён)", file.display_name));
            continue;
        }

        // Security invariant: Red/Threat files or unscanned files are NEVER released, even if IDs are passed.
        let eligible = match (file.state, file.effective_status) {
            (FileStageState::Clean, SecurityStatus::Green) => true,
            (FileStageState::Clean | FileStageState::Suspicious, SecurityStatus::Yellow) => {
                approved_yellow.contains(&file.file_id)
            }
            _ => false,
        };

        if !eligible {
            skipped_files.push(format!(
                "{} (статус {:?}, не подтверждён к выпуску)",
                file.display_name, file.effective_status
            ));
            continue;
        }

        let Some(ref rel_str) = file.sanitized_relative_path else {
            skipped_files.push(format!("{} (небезопасный путь)", file.display_name));
            continue;
        };

        let out_path = quarantine.release_file(
            &sm.quarantine_session_dir,
            file.file_id,
            &target_root,
            Path::new(rel_str),
        )?;
        file.state = FileStageState::Released;
        released_files.push(out_path.to_string_lossy().into_owned());
    }

    // Always wipe the entire quarantine directory after release so no temporary/boundary data remains.
    quarantine.purge_session(&sm.quarantine_session_dir)?;

    let target_dir_str = target_root.to_string_lossy().into_owned();
    sm.snapshot.phase = SessionPhase::Released;
    sm.snapshot.released_to = Some(target_dir_str.clone());

    Ok(ReleaseResult {
        target_directory: target_dir_str,
        released_files,
        skipped_files,
        quarantine_purged: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::precheck::analyze_file_entry;
    use crate::config::ConfigStore;
    use crate::models::PrecheckReport;
    use crate::quarantine::LinuxQuarantineBackend;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn releases_only_clean_and_explicitly_approved_yellow_files_never_red_and_purges_quarantine() {
        let tmp = tempdir().unwrap();
        let q_backend = LinuxQuarantineBackend::new();
        let sess_dir = q_backend.create_session(tmp.path(), "rel-sess").unwrap();

        let mut settings = ConfigStore::default_settings();
        settings.downloads_dir = tmp.path().join("Downloads");

        for (id, bytes) in [
            (0usize, &b"clean_movie_bytes"[..]),
            (1usize, &b"unapproved_yellow_exe"[..]),
            (2usize, &b"approved_yellow_exe"[..]),
            (3usize, &b"red_malware_payload"[..]),
            (4usize, &b"unselected_boundary_spill"[..]),
        ] {
            q_backend
                .allocate_file_blob(&sess_dir, id, bytes.len() as u64)
                .unwrap();
            q_backend.pwrite_blob(&sess_dir, id, 0, bytes).unwrap();
        }

        let precheck = PrecheckReport {
            precheck_token: "tok-rel".to_string(),
            torrent_name: "Safe_Release_Bundle".to_string(),
            info_hash: "b".repeat(40),
            total_size_bytes: 100,
            piece_length: 16384,
            trackers_count: 1,
            trackers: vec!["udp://tracker.example:6969".to_string()],
            is_private: false,
            tracker_warning: None,
            files: vec![
                analyze_file_entry(0, "media/clip.png", 17, false),
                analyze_file_entry(1, "tools/tool_a.exe", 21, false),
                analyze_file_entry(2, "tools/tool_b.exe", 19, false),
                analyze_file_entry(3, "crack/trojan.exe", 19, false),
                analyze_file_entry(4, "extra/unselected.bin", 25, false),
            ],
        };

        let mut sm = QueueStateMachine::from_precheck(
            "rel-sess".to_string(),
            &precheck,
            &[0, 1, 2, 3],
            sess_dir.clone(),
        )
        .unwrap();
        sm.snapshot.phase = SessionPhase::AwaitingRelease;

        sm.snapshot.files[0].state = FileStageState::Clean;
        sm.snapshot.files[0].effective_status = SecurityStatus::Green;

        sm.snapshot.files[1].state = FileStageState::Suspicious;
        sm.snapshot.files[1].effective_status = SecurityStatus::Yellow;

        sm.snapshot.files[2].state = FileStageState::Suspicious;
        sm.snapshot.files[2].effective_status = SecurityStatus::Yellow;

        sm.snapshot.files[3].state = FileStageState::Threat;
        sm.snapshot.files[3].effective_status = SecurityStatus::Red;

        let res = release_verified_session(&mut sm, &q_backend, &settings, &[2, 3]).unwrap();

        assert!(res.quarantine_purged);
        assert!(
            !sess_dir.exists(),
            "quarantine folder must be wiped after release"
        );

        let target_root = std::path::PathBuf::from(&res.target_directory);
        assert_eq!(
            fs::read(target_root.join("media/clip.png")).unwrap(),
            b"clean_movie_bytes"
        );
        assert_eq!(
            fs::read(target_root.join("tools/tool_b.exe")).unwrap(),
            b"approved_yellow_exe"
        );
        assert!(
            !target_root.join("tools/tool_a.exe").exists(),
            "unconfirmed Yellow file must NOT be released"
        );
        assert!(
            !target_root.join("crack/trojan.exe").exists(),
            "Red threat file must NEVER be released"
        );
        assert!(
            !target_root.join("extra/unselected.bin").exists(),
            "unselected boundary file must NEVER be released"
        );
    }
}
