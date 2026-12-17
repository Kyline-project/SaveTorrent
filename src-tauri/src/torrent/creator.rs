use crate::models::{CreateTorrentRequest, CreateTorrentResultInfo};
use anyhow::{Context, Result, bail};
use librqbit::spawn_utils::BlockingSpawner;
use librqbit::{CreateTorrentOptions, create_torrent};
use std::fs;
use std::path::Path;

pub async fn create_torrent_file(req: CreateTorrentRequest) -> Result<CreateTorrentResultInfo> {
    let source = Path::new(req.source_path.trim());
    if !source.exists() {
        bail!("Исходный файл или папка не найдены: {}", source.display());
    }

    let output = Path::new(req.output_path.trim());
    if output.as_os_str().is_empty() {
        bail!("Укажите путь сохранения .torrent-файла");
    }

    let trackers: Vec<String> = req
        .trackers
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();

    let piece_length = req.piece_length_kb.map(|kb| kb.clamp(16, 16384) * 1024);
    let custom_name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let opts = CreateTorrentOptions {
        name: custom_name,
        trackers,
        piece_length,
    };

    let spawner = BlockingSpawner::new(1);
    let created = create_torrent(source, opts, &spawner)
        .await
        .with_context(|| format!("Не удалось создать .torrent из {}", source.display()))?;

    let bytes = created
        .as_bytes()
        .context("Не удалось сериализовать .torrent в Bencode")?;

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Не удалось создать папку {}", parent.display()))?;
    }
    fs::write(output, &bytes)
        .with_context(|| format!("Не удалось записать {}", output.display()))?;

    let info_hash = created.info_hash().as_string();
    let parsed = crate::analyzer::precheck::analyze_torrent_bytes(&bytes, "created".to_string())?;

    Ok(CreateTorrentResultInfo {
        output_path: output.to_string_lossy().into_owned(),
        info_hash,
        total_size_bytes: parsed.total_size_bytes,
        files_count: parsed.files.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn creates_valid_torrent_parseable_by_precheck() {
        let dir = tempdir().unwrap();
        let src_file = dir.path().join("sample.txt");
        fs::write(&src_file, b"Hello SaveTorrent creator!").unwrap();
        let out_torrent = dir.path().join("sample.torrent");

        let res = create_torrent_file(CreateTorrentRequest {
            source_path: src_file.to_string_lossy().into_owned(),
            output_path: out_torrent.to_string_lossy().into_owned(),
            name: Some("SampleRelease".to_string()),
            trackers: vec!["udp://tracker.example:6969/announce".to_string()],
            piece_length_kb: Some(16),
        })
        .await
        .unwrap();

        assert!(out_torrent.exists());
        assert_eq!(res.files_count, 1);
        assert_eq!(res.total_size_bytes, 26);
        assert_eq!(res.info_hash.len(), 40);

        let report = crate::analyzer::precheck::analyze_torrent_file(&out_torrent, "t1".to_string())
            .unwrap();
        assert_eq!(report.torrent_name, "SampleRelease");
        assert_eq!(report.trackers_count, 1);
    }
}
