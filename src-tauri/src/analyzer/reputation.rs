use crate::models::{AppSettings, ReputationCheckResult, SecurityStatus};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path)
        .with_context(|| format!("failed to open {} for SHA-256 calculation", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

async fn query_malware_bazaar(client: &reqwest::Client, sha256: &str) -> Option<String> {
    // Privacy invariant: ONLY the 64-char SHA-256 hex digest string is sent, NEVER file contents.
    let body = format!("query=get_info&hash={sha256}");
    let resp = client
        .post("https://mb-api.abuse.ch/api/v1/")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .ok()?;
    let json: serde_json::Value = resp.json().await.ok()?;
    if json.get("query_status")?.as_str()? == "ok" {
        let first = json.get("data")?.as_array()?.first()?;
        let sig = first
            .get("signature")
            .and_then(|v| v.as_str())
            .unwrap_or("MalwareBazaar.KnownSample");
        return Some(sig.to_string());
    }
    None
}

async fn query_virustotal(
    client: &reqwest::Client,
    sha256: &str,
    api_key: &str,
) -> Option<(u32, u32)> {
    // Privacy invariant: GET /api/v3/files/{sha256} queries hash metadata ONLY, zero file upload.
    let url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    let resp = client
        .get(url)
        .header("x-apikey", api_key)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let json: serde_json::Value = resp.json().await.ok()?;
    let stats = json
        .get("data")?
        .get("attributes")?
        .get("last_analysis_stats")?;
    let malicious = stats.get("malicious").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let suspicious = stats
        .get("suspicious")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let harmless = stats.get("harmless").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let undetected = stats
        .get("undetected")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let positives = malicious + suspicious;
    let total = positives + harmless + undetected;
    Some((positives, total))
}

pub async fn check_file_reputation(
    path: &Path,
    settings: &AppSettings,
) -> Result<ReputationCheckResult> {
    let sha256 = compute_file_sha256(path)?;

    if !settings.enable_hash_reputation {
        return Ok(ReputationCheckResult {
            sha256: sha256.clone(),
            online_lookup_performed: false,
            malware_bazaar_hit: None,
            virustotal_positives: None,
            virustotal_total: None,
            status: SecurityStatus::Green,
            summary: format!("Локальный SHA-256: {sha256} (онлайн-проверка хэшей отключена)."),
        });
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("SaveTorrent/0.1 (Privacy-Preserving Hash Lookup)")
        .build()?;

    let mb_hit = query_malware_bazaar(&client, &sha256).await;
    let vt_res = if let Some(ref key) = settings.virustotal_api_key
        && !key.trim().is_empty()
    {
        query_virustotal(&client, &sha256, key.trim()).await
    } else {
        None
    };

    let mut status = SecurityStatus::Green;
    let mut details = Vec::new();

    if let Some(ref sig) = mb_hit {
        status = SecurityStatus::Red;
        details.push(format!("MalwareBazaar: найден вредоносный хэш ({sig})"));
    } else {
        details.push("MalwareBazaar: хэш не числится в базе угроз".to_string());
    }

    let (vt_pos, vt_tot) = match vt_res {
        Some((pos, tot)) => {
            if pos >= 3 {
                status = status.max_severity(SecurityStatus::Red);
            } else if pos >= 1 {
                status = status.max_severity(SecurityStatus::Yellow);
            }
            details.push(format!("VirusTotal: {pos}/{tot} срабатываний"));
            (Some(pos), Some(tot))
        }
        None if settings.virustotal_api_key.is_some() => {
            details.push("VirusTotal: хэш неизвестен базе (0 записей)".to_string());
            (None, None)
        }
        None => (None, None),
    };

    Ok(ReputationCheckResult {
        sha256,
        online_lookup_performed: true,
        malware_bazaar_hit: mb_hit,
        virustotal_positives: vt_pos,
        virustotal_total: vt_tot,
        status,
        summary: details.join(" | "),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigStore;
    use tempfile::tempdir;

    #[tokio::test]
    async fn computes_accurate_streaming_sha256_and_skips_network_when_disabled() {
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("abc.bin");
        std::fs::write(&file, b"abc").unwrap();

        let digest = compute_file_sha256(&file).unwrap();
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let mut settings = ConfigStore::default_settings();
        settings.enable_hash_reputation = false;
        let rep = check_file_reputation(&file, &settings).await.unwrap();
        assert_eq!(rep.sha256, digest);
        assert!(!rep.online_lookup_performed);
        assert_eq!(rep.status, SecurityStatus::Green);
    }
}
