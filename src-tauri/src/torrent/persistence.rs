use crate::models::{DownloadSessionSnapshot, SessionPhase};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    pub sessions: Vec<DownloadSessionSnapshot>,
    pub active_session_id: Option<String>,
    pub categories: Vec<String>,
}

pub fn default_categories() -> Vec<String> {
    vec![
        "Игры".to_string(),
        "Фильмы".to_string(),
        "Софт".to_string(),
        "Документы".to_string(),
    ]
}

#[derive(Clone)]
pub struct SessionStore {
    path: PathBuf,
}

impl SessionStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn default_path() -> PathBuf {
        dirs::data_local_dir()
            .or_else(dirs::config_dir)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("savetorrent")
            .join("sessions.json")
    }

    pub fn load_or_default(&self) -> PersistedState {
        if !self.path.exists() {
            return PersistedState {
                sessions: Vec::new(),
                active_session_id: None,
                categories: default_categories(),
            };
        }
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return PersistedState {
                sessions: Vec::new(),
                active_session_id: None,
                categories: default_categories(),
            };
        };
        let mut parsed: PersistedState = serde_json::from_str(&raw).unwrap_or_else(|_| PersistedState {
            sessions: Vec::new(),
            active_session_id: None,
            categories: default_categories(),
        });

        if parsed.categories.is_empty() {
            parsed.categories = default_categories();
        }

        // Normalize runtime-only fields across restarts (standalone app has no background daemon)
        for snap in &mut parsed.sessions {
            snap.download_speed_bps = 0;
            snap.eta_seconds = None;
            snap.peers_connected = 0;
            snap.peers.clear();
            snap.speed_history.clear();
            if snap.phase == SessionPhase::Downloading {
                snap.phase = SessionPhase::PausedByUser;
            }
        }

        parsed
    }

    pub fn save(&self, state: &PersistedState) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create session store dir {}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let mut clean = state.clone();
        for snap in &mut clean.sessions {
            snap.peers.clear();
            snap.speed_history.clear();
        }

        let payload = serde_json::to_string_pretty(&clean)?;
        let tmp_path = self.path.with_extension("json.tmp");

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .with_context(|| format!("failed to open temp session store {}", tmp_path.display()))?;
            file.write_all(payload.as_bytes())?;
            file.sync_all()?;
        }

        #[cfg(not(unix))]
        {
            fs::write(&tmp_path, payload.as_bytes())?;
        }

        fs::rename(&tmp_path, &self.path)
            .with_context(|| format!("failed to persist sessions to {}", self.path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        }

        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DownloadSessionSnapshot;
    use tempfile::tempdir;

    #[test]
    fn persistence_roundtrips_sessions_and_normalizes_downloading_to_paused() {
        let dir = tempdir().unwrap();
        let store = SessionStore::new(dir.path().join("sessions.json"));

        let snap = DownloadSessionSnapshot {
            session_id: "s1".to_string(),
            torrent_name: "Ubuntu ISO".to_string(),
            info_hash: "a".repeat(40),
            phase: SessionPhase::Downloading,
            download_speed_bps: 5_000_000,
            downloaded_bytes: 1024,
            total_selected_bytes: 4096,
            active_file_id: Some(0),
            threat_prompt: None,
            files: vec![],
            released_to: None,
            error_message: None,
            category: "Софт".to_string(),
            tags: vec!["linux".to_string()],
            added_at: "2026-12-17T00:00:00Z".to_string(),
            eta_seconds: Some(12),
            queue_position: 0,
            download_limit_kbps: 2048,
            peers_connected: 5,
            peers_total: 10,
            trackers: vec![],
            peers: vec![],
            speed_history: vec![],
            piece_length: 16384,
            is_private: false,
        };

        store
            .save(&PersistedState {
                sessions: vec![snap],
                active_session_id: Some("s1".to_string()),
                categories: default_categories(),
            })
            .unwrap();

        let loaded = store.load_or_default();
        assert_eq!(loaded.sessions.len(), 1);
        assert_eq!(loaded.sessions[0].phase, SessionPhase::PausedByUser);
        assert_eq!(loaded.sessions[0].download_speed_bps, 0);
        assert_eq!(loaded.sessions[0].category, "Софт");
        assert_eq!(loaded.sessions[0].tags, vec!["linux".to_string()]);
    }
}
