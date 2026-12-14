pub mod clamav;
pub mod magic;
pub mod pe_elf;
pub mod precheck;
pub mod reputation;
pub mod unpacker;
pub mod yara;

use crate::analyzer::clamav::ClamAvScanner;
use crate::analyzer::yara::YaraEngine;
use crate::models::{AppSettings, SecurityStatus, Stage1Report};
use crate::os_adapter::AvScanner;
use anyhow::Result;
use chrono::Utc;
use std::path::Path;

pub async fn run_stage1_pipeline(
    file_path: &Path,
    declared_file_name: &str,
    settings: &AppSettings,
) -> Result<Stage1Report> {
    let p_owned = file_path.to_path_buf();
    let name_owned = declared_file_name.to_string();
    let custom_yara = settings.custom_yara_rules.clone();

    // Run CPU/IO-bound static, archive, ClamAV, and YARA checks on Tokio blocking pool
    let (magic, static_analysis, unpacker, clamav, yara) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let yara_engine = YaraEngine::new(&custom_yara)?;
            let magic = magic::analyze_magic_file(&p_owned, &name_owned)?;
            let static_analysis = pe_elf::analyze_binary_or_script_file(&p_owned, &name_owned)?;
            let unpacker = unpacker::unpack_and_inspect(&p_owned, &name_owned, &yara_engine)?;
            let clamav = ClamAvScanner::new().scan_file(&p_owned)?;
            let yara = yara_engine.scan_file(&p_owned)?;
            Ok((magic, static_analysis, unpacker, clamav, yara))
        })
        .await??;

    let reputation = reputation::check_file_reputation(file_path, settings).await?;

    let mut overall_status = SecurityStatus::Green;
    let mut reasons = Vec::new();

    for (st, msg) in [
        (magic.status, &magic.summary),
        (static_analysis.status, &static_analysis.summary),
        (unpacker.status, &unpacker.summary),
        (clamav.status, &clamav.summary),
        (yara.status, &yara.summary),
        (reputation.status, &reputation.summary),
    ] {
        overall_status = overall_status.max_severity(st);
        if st > SecurityStatus::Green {
            reasons.push(msg.clone());
        }
    }

    Ok(Stage1Report {
        overall_status,
        reasons,
        magic,
        static_analysis,
        unpacker,
        clamav,
        yara,
        reputation,
        scanned_at: Utc::now().to_rfc3339(),
    })
}
