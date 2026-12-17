use crate::models::AppSettings;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn default_config_path() -> PathBuf {
        let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("/tmp/savetorrent-config"));
        base.join("savetorrent").join("settings.json")
    }

    pub fn default_settings() -> AppSettings {
        let quarantine_dir = dirs::data_local_dir()
            .or_else(dirs::cache_dir)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("savetorrent")
            .join("quarantine");

        let downloads_dir = dirs::download_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
            .unwrap_or_else(|| PathBuf::from("/tmp/SaveTorrentDownloads"));

        AppSettings {
            quarantine_dir,
            downloads_dir,
            sandbox_timeout_secs: 20,
            sandbox_memory_limit_mb: 1024,
            enable_hash_reputation: false,
            allow_file_cloud_upload: false,
            virustotal_api_key: None,
            custom_yara_rules: String::new(),
            download_limit_kbps: 0,
            alt_download_limit_kbps: 512,
            alt_speed_enabled: false,
            enable_dht: true,
            enable_lsd: true,
            enable_upnp: false,
            listen_port: 0,
            max_peers_per_torrent: 80,
            proxy_url: None,
        }
    }

    pub fn sanitize(mut settings: AppSettings) -> AppSettings {
        let defaults = Self::default_settings();
        if settings.quarantine_dir.as_os_str().is_empty() {
            settings.quarantine_dir = defaults.quarantine_dir;
        }
        if settings.downloads_dir.as_os_str().is_empty() {
            settings.downloads_dir = defaults.downloads_dir;
        }
        settings.sandbox_timeout_secs = settings.sandbox_timeout_secs.clamp(5, 300);
        settings.sandbox_memory_limit_mb = settings.sandbox_memory_limit_mb.clamp(256, 16384);
        // Policy invariant: SaveTorrent never uploads raw user files to external clouds.
        settings.allow_file_cloud_upload = false;
        settings.virustotal_api_key = settings
            .virustotal_api_key
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        settings.alt_download_limit_kbps = settings.alt_download_limit_kbps.clamp(16, 1_000_000);
        settings.max_peers_per_torrent = settings.max_peers_per_torrent.clamp(5, 500);
        settings.proxy_url = settings
            .proxy_url
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        settings
    }

    pub fn load_or_default(&self) -> Result<AppSettings> {
        if !self.path.exists() {
            return Ok(Self::default_settings());
        }
        let raw = fs::read_to_string(&self.path)
            .with_context(|| format!("failed to read settings from {}", self.path.display()))?;
        let parsed: AppSettings = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse settings JSON {}", self.path.display()))?;
        Ok(Self::sanitize(parsed))
    }

    pub fn save(&self, settings: &AppSettings) -> Result<AppSettings> {
        let clean = Self::sanitize(settings.clone());
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create config dir {}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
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
                .with_context(|| format!("failed to open temp settings {}", tmp_path.display()))?;
            file.write_all(payload.as_bytes())?;
            file.sync_all()?;
        }

        #[cfg(not(unix))]
        {
            fs::write(&tmp_path, payload.as_bytes())?;
        }

        fs::rename(&tmp_path, &self.path)
            .with_context(|| format!("failed to persist settings to {}", self.path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
        }

        Ok(clean)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn default_settings_disable_cloud_uploads_and_set_safe_timeout() {
        let defaults = ConfigStore::default_settings();
        assert_eq!(defaults.sandbox_timeout_secs, 20);
        assert!(!defaults.enable_hash_reputation);
        assert!(!defaults.allow_file_cloud_upload);
        assert!(defaults.virustotal_api_key.is_none());
        assert!(!defaults.quarantine_dir.as_os_str().is_empty());
        assert!(!defaults.downloads_dir.as_os_str().is_empty());
    }

    #[test]
    fn sanitize_clamps_timeout_and_forbids_raw_file_cloud_upload() {
        let mut unsafe_cfg = ConfigStore::default_settings();
        unsafe_cfg.sandbox_timeout_secs = 2;
        unsafe_cfg.sandbox_memory_limit_mb = 32;
        unsafe_cfg.allow_file_cloud_upload = true;
        unsafe_cfg.virustotal_api_key = Some("   ".to_string());

        let clean = ConfigStore::sanitize(unsafe_cfg);
        assert_eq!(clean.sandbox_timeout_secs, 5);
        assert_eq!(clean.sandbox_memory_limit_mb, 256);
        assert!(
            !clean.allow_file_cloud_upload,
            "raw file cloud upload must stay disabled by security policy"
        );
        assert!(clean.virustotal_api_key.is_none());
    }

    #[test]
    fn save_and_reload_persists_settings_with_restricted_permissions() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("savetorrent").join("settings.json");
        let store = ConfigStore::new(cfg_path.clone());

        let mut custom = ConfigStore::default_settings();
        custom.sandbox_timeout_secs = 30;
        custom.enable_hash_reputation = true;
        custom.virustotal_api_key = Some("vt_test_key_123".to_string());
        custom.custom_yara_rules = "rule CustomTest { condition: false }".to_string();

        store.save(&custom).unwrap();
        let loaded = store.load_or_default().unwrap();
        assert_eq!(loaded, custom);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "settings file with API key must be 0600");
        }
    }
}
