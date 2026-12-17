pub mod clamav;
pub mod magic;
pub mod pe_elf;
pub mod precheck;
pub mod reputation;
pub mod unpacker;
pub mod windows_defender;
pub mod yara;

use crate::analyzer::clamav::ClamAvScanner;
use crate::analyzer::windows_defender::WindowsDefenderScanner;
use crate::analyzer::yara::YaraEngine;
use crate::models::{AppSettings, MonitorLogLevel, PipelineStage, SecurityStatus, Stage1Report};
use crate::monitor::MonitorLogBus;
use crate::os_adapter::AvScanner;
use anyhow::Result;
use chrono::Utc;
use std::path::Path;
use std::sync::Arc;

pub fn default_av_scanner() -> Box<dyn AvScanner> {
    #[cfg(windows)]
    {
        Box::new(WindowsDefenderScanner::new())
    }
    #[cfg(not(windows))]
    {
        let _ = WindowsDefenderScanner::new();
        Box::new(ClamAvScanner::new())
    }
}

pub async fn run_stage1_pipeline(
    file_path: &Path,
    declared_file_name: &str,
    settings: &AppSettings,
) -> Result<Stage1Report> {
    run_stage1_pipeline_with_monitor(file_path, declared_file_name, settings, None, None).await
}

pub async fn run_stage1_pipeline_with_monitor(
    file_path: &Path,
    declared_file_name: &str,
    settings: &AppSettings,
    monitor: Option<Arc<MonitorLogBus>>,
    session_id: Option<String>,
) -> Result<Stage1Report> {
    let p_owned = file_path.to_path_buf();
    let name_owned = declared_file_name.to_string();
    let custom_yara = settings.custom_yara_rules.clone();
    let mon_blocking = monitor.clone();
    let sid_blocking = session_id.clone();

    if let Some(mon) = monitor.as_ref() {
        mon.log(
            PipelineStage::Stage1,
            "stage1:start",
            MonitorLogLevel::Info,
            session_id.as_deref(),
            Some(declared_file_name),
            "Запущен 6-слойный анализ файла в карантине (0600, без +x)",
        );
    }

    // Run CPU/IO-bound static, archive, ClamAV, and YARA checks on Tokio blocking pool
    let (magic, static_analysis, unpacker, clamav, yara) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let yara_engine = YaraEngine::new(&custom_yara)?;

            let magic = magic::analyze_magic_file(&p_owned, &name_owned)?;
            if let Some(mon) = mon_blocking.as_ref() {
                mon.log_status(
                    PipelineStage::Stage1,
                    "magic",
                    magic.status,
                    sid_blocking.as_deref(),
                    Some(&name_owned),
                    format!("Magic/MIME [{}]: {}", magic.detected_kind, magic.summary),
                );
            }

            let static_analysis = pe_elf::analyze_binary_or_script_file(&p_owned, &name_owned)?;
            if let Some(mon) = mon_blocking.as_ref() {
                let ent = static_analysis
                    .max_section_entropy
                    .map(|e| format!(" (max entropy={e:.2})"))
                    .unwrap_or_default();
                mon.log_status(
                    PipelineStage::Stage1,
                    "pe_elf",
                    static_analysis.status,
                    sid_blocking.as_deref(),
                    Some(&name_owned),
                    format!(
                        "Статика [{}]{ent}: {}",
                        static_analysis.format, static_analysis.summary
                    ),
                );
            }

            let unpacker = unpacker::unpack_and_inspect(&p_owned, &name_owned, &yara_engine)?;
            if let Some(mon) = mon_blocking.as_ref()
                && (unpacker.is_archive_or_installer || unpacker.status > SecurityStatus::Green)
            {
                mon.log_status(
                    PipelineStage::Stage1,
                    "unpacker",
                    unpacker.status,
                    sid_blocking.as_deref(),
                    Some(&name_owned),
                    format!(
                        "Распаковка (файлов: {}): {}",
                        unpacker.unpacked_files_count, unpacker.summary
                    ),
                );
            }

            let clamav = default_av_scanner().scan_file(&p_owned)?;
            if let Some(mon) = mon_blocking.as_ref() {
                mon.log_status(
                    PipelineStage::Stage1,
                    "antivirus",
                    clamav.status,
                    sid_blocking.as_deref(),
                    Some(&name_owned),
                    format!("{}: {}", clamav.engine, clamav.summary),
                );
            }

            let yara = yara_engine.scan_file(&p_owned)?;
            if let Some(mon) = mon_blocking.as_ref() {
                mon.log_status(
                    PipelineStage::Stage1,
                    "yara",
                    yara.status,
                    sid_blocking.as_deref(),
                    Some(&name_owned),
                    format!(
                        "YARA (правил: {}, совпадений: {}): {}",
                        yara.rules_evaluated,
                        yara.matches.len(),
                        yara.summary
                    ),
                );
            }

            Ok((magic, static_analysis, unpacker, clamav, yara))
        })
        .await??;

    let reputation = reputation::check_file_reputation(file_path, settings).await?;
    if let Some(mon) = monitor.as_ref() {
        mon.log_status(
            PipelineStage::Stage1,
            "reputation",
            reputation.status,
            session_id.as_deref(),
            Some(declared_file_name),
            format!(
                "SHA-256 {}…: {}",
                &reputation.sha256[..16.min(reputation.sha256.len())],
                reputation.summary
            ),
        );
    }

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

    if let Some(mon) = monitor.as_ref() {
        let verdict_msg = if reasons.is_empty() {
            "Этап 1 завершён: файл чист".to_string()
        } else {
            format!("Этап 1 вердикт ({overall_status:?}): {}", reasons.join("; "))
        };
        mon.log_status(
            PipelineStage::Stage1,
            "stage1:verdict",
            overall_status,
            session_id.as_deref(),
            Some(declared_file_name),
            verdict_msg,
        );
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
