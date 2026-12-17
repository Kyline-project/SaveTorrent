use crate::models::{
    DownloadSessionSnapshot, FileStageState, ReportExportFormat, SecurityStatus,
};
use anyhow::Result;
use chrono::Utc;
use std::fmt::Write as _;

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn status_ru(status: SecurityStatus) -> &'static str {
    match status {
        SecurityStatus::Green => "ЧИСТО (Green)",
        SecurityStatus::Yellow => "ПОДОЗРИТЕЛЬНО (Yellow)",
        SecurityStatus::Red => "УГРОЗА (Red)",
    }
}

fn state_ru(state: FileStageState) -> &'static str {
    match state {
        FileStageState::Excluded => "Исключён до загрузки",
        FileStageState::Queued => "В очереди",
        FileStageState::Downloading => "Скачивается в карантин",
        FileStageState::Scanning => "Сканируется",
        FileStageState::Clean => "Проверен (чисто)",
        FileStageState::Suspicious => "Требует внимания",
        FileStageState::Threat => "Заблокирована угроза",
        FileStageState::DeletedInQuarantine => "Удалён в карантине",
        FileStageState::Released => "Выпущен в Загрузки",
    }
}

fn render_markdown(snap: &DownloadSessionSnapshot) -> String {
    let mut md = String::new();
    let clean_cnt = snap
        .files
        .iter()
        .filter(|f| f.selected && f.effective_status == SecurityStatus::Green)
        .count();
    let yellow_cnt = snap
        .files
        .iter()
        .filter(|f| f.selected && f.effective_status == SecurityStatus::Yellow)
        .count();
    let red_cnt = snap
        .files
        .iter()
        .filter(|f| f.effective_status == SecurityStatus::Red)
        .count();
    let excluded_cnt = snap
        .files
        .iter()
        .filter(|f| {
            matches!(
                f.state,
                FileStageState::Excluded | FileStageState::DeletedInQuarantine
            )
        })
        .count();

    let _ = writeln!(md, "# Отчёт безопасности SaveTorrent\n");
    let _ = writeln!(md, "- **Раздача:** `{}`", snap.torrent_name);
    let _ = writeln!(md, "- **Info-Hash (SHA-1):** `{}`", snap.info_hash);
    let _ = writeln!(md, "- **ID сессии:** `{}`", snap.session_id);
    let _ = writeln!(md, "- **Сформирован:** `{}`", Utc::now().to_rfc3339());
    if let Some(ref rel) = snap.released_to {
        let _ = writeln!(md, "- **Выпущено в папку:** `{rel}`");
    }
    let _ = writeln!(
        md,
        "\n## Сводка\n- Чистых файлов: **{clean_cnt}**\n- С предупреждениями (Yellow): **{yellow_cnt}**\n- Обнаружено угроз (Red): **{red_cnt}**\n- Исключено / удалено в карантине: **{excluded_cnt}**\n"
    );

    let _ = writeln!(md, "## Пофайловый вердикт\n");
    for f in &snap.files {
        let _ = writeln!(
            md,
            "### {}. `{}` ({} байт)\n- **Статус:** {}\n- **Состояние:** {}",
            f.file_id + 1,
            f.display_name,
            f.size_bytes,
            status_ru(f.effective_status),
            state_ru(f.state)
        );
        for alert in &f.precheck_alerts {
            let _ = writeln!(md, "- **Pre-check:** {}", alert.message);
        }
        if let Some(ref s1) = f.stage1 {
            let _ = writeln!(md, "- **SHA-256:** `{}`", s1.reputation.sha256);
            let _ = writeln!(md, "- **Magic / MIME:** {}", s1.magic.summary);
            let _ = writeln!(md, "- **Статический анализ:** {}", s1.static_analysis.summary);
            if s1.unpacker.is_archive_or_installer {
                let _ = writeln!(md, "- **Распаковка вложений:** {}", s1.unpacker.summary);
            }
            let _ = writeln!(md, "- **ClamAV:** {}", s1.clamav.summary);
            let _ = writeln!(md, "- **YARA:** {}", s1.yara.summary);
            let _ = writeln!(md, "- **Репутация хэша:** {}", s1.reputation.summary);
        }
        if let Some(ref sb) = f.sandbox {
            let _ = writeln!(
                md,
                "- **Песочница ({}):** код={:?}, таймаут={}, процессов={}, файлов={}, сетевых попыток={}",
                sb.backend,
                sb.exit_code,
                sb.timed_out,
                sb.spawned_processes.len(),
                sb.file_changes.len(),
                sb.network_attempts.len()
            );
            for flag in &sb.risk_flags {
                let _ = writeln!(md, "  - Флаг поведения: {flag}");
            }
        }
        let _ = writeln!(md);
    }
    md
}

fn render_html(snap: &DownloadSessionSnapshot) -> String {
    let mut html = String::new();
    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>Отчёт безопасности SaveTorrent — {}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; line-height: 1.5; }}
  h1, h2 {{ color: #f8fafc; }}
  .meta {{ background: #1e293b; padding: 1rem 1.25rem; border-radius: 10px; margin-bottom: 1.5rem; border: 1px solid #334155; }}
  .card {{ background: #1e293b; padding: 1rem 1.25rem; border-radius: 10px; margin-bottom: 1rem; border-left: 5px solid #64748b; }}
  .green {{ border-left-color: #10b981; }}
  .yellow {{ border-left-color: #f59e0b; }}
  .red {{ border-left-color: #ef4444; }}
  code {{ background: #0b1120; padding: 0.15rem 0.4rem; border-radius: 4px; color: #93c5fd; word-break: break-all; }}
  ul {{ margin: 0.5rem 0 0 1.2rem; }}
</style>
</head>
<body>
<h1>Отчёт безопасности SaveTorrent</h1>
<div class="meta">
  <div><strong>Раздача:</strong> <code>{}</code></div>
  <div><strong>Info-Hash:</strong> <code>{}</code></div>
  <div><strong>ID сессии:</strong> <code>{}</code></div>
  <div><strong>Дата отчёта:</strong> <code>{}</code></div>
</div>
<h2>Файлы раздачи ({})</h2>
"#,
        escape_html(&snap.torrent_name),
        escape_html(&snap.torrent_name),
        escape_html(&snap.info_hash),
        escape_html(&snap.session_id),
        escape_html(&Utc::now().to_rfc3339()),
        snap.files.len()
    );

    for f in &snap.files {
        let cls = match f.effective_status {
            SecurityStatus::Green => "green",
            SecurityStatus::Yellow => "yellow",
            SecurityStatus::Red => "red",
        };
        let _ = write!(
            html,
            r#"<div class="card {cls}">
  <div><strong>#{id} — <code>{name}</code></strong> ({size} байт)</div>
  <div>Статус: <strong>{status}</strong> | Состояние: {state}</div>
  <ul>"#,
            id = f.file_id + 1,
            name = escape_html(&f.display_name),
            size = f.size_bytes,
            status = status_ru(f.effective_status),
            state = state_ru(f.state),
        );
        for alert in &f.precheck_alerts {
            let _ = write!(html, "<li>Pre-check: {}</li>", escape_html(&alert.message));
        }
        if let Some(ref s1) = f.stage1 {
            let _ = write!(
                html,
                "<li>SHA-256: <code>{}</code></li>",
                escape_html(&s1.reputation.sha256)
            );
            let _ = write!(html, "<li>Magic/MIME: {}</li>", escape_html(&s1.magic.summary));
            let _ = write!(
                html,
                "<li>Статический анализ: {}</li>",
                escape_html(&s1.static_analysis.summary)
            );
            if s1.unpacker.is_archive_or_installer {
                let _ = write!(
                    html,
                    "<li>Распаковка: {}</li>",
                    escape_html(&s1.unpacker.summary)
                );
            }
            let _ = write!(html, "<li>ClamAV: {}</li>", escape_html(&s1.clamav.summary));
            let _ = write!(html, "<li>YARA: {}</li>", escape_html(&s1.yara.summary));
            let _ = write!(
                html,
                "<li>Репутация хэша: {}</li>",
                escape_html(&s1.reputation.summary)
            );
        }
        if let Some(ref sb) = f.sandbox {
            let _ = write!(
                html,
                "<li>Песочница ({}): код={:?}, процессов={}, изменений ФС={}, сетевых попыток={}</li>",
                escape_html(&sb.backend),
                sb.exit_code,
                sb.spawned_processes.len(),
                sb.file_changes.len(),
                sb.network_attempts.len()
            );
        }
        let _ = writeln!(html, "</ul></div>");
    }

    html.push_str("</body>\n</html>\n");
    html
}

pub fn render_report(
    snapshot: &DownloadSessionSnapshot,
    format: ReportExportFormat,
) -> Result<String> {
    match format {
        ReportExportFormat::Json => Ok(serde_json::to_string_pretty(snapshot)?),
        ReportExportFormat::Markdown => Ok(render_markdown(snapshot)),
        ReportExportFormat::Html => Ok(render_html(snapshot)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{PipelineFileStatus, SessionPhase};

    #[test]
    fn exports_json_markdown_and_xss_safe_html_reports() {
        let snap = DownloadSessionSnapshot {
            session_id: "s-exp".to_string(),
            torrent_name: " XSS_Test_<script>alert(1)</script> ".to_string(),
            info_hash: "c".repeat(40),
            phase: SessionPhase::AwaitingRelease,
            download_speed_bps: 0,
            downloaded_bytes: 42,
            total_selected_bytes: 42,
            active_file_id: None,
            threat_prompt: None,
            files: vec![PipelineFileStatus {
                file_id: 0,
                display_name: "<img src=x onerror=alert(1)>.mkv".to_string(),
                sanitized_relative_path: Some("safe.mkv".to_string()),
                size_bytes: 42,
                downloaded_bytes: 42,
                selected: true,
                state: FileStageState::Clean,
                precheck_status: SecurityStatus::Green,
                precheck_alerts: vec![],
                dependency_hint: None,
                stage1: None,
                sandbox: None,
                effective_status: SecurityStatus::Green,
            }],
            released_to: None,
            error_message: None,
            category: String::new(),
            tags: vec![],
            added_at: String::new(),
            eta_seconds: None,
            queue_position: 0,
            download_limit_kbps: 0,
            peers_connected: 0,
            peers_total: 0,
            trackers: vec![],
            peers: vec![],
            speed_history: vec![],
            piece_length: 16384,
            is_private: false,
        };

        let json_out = render_report(&snap, ReportExportFormat::Json).unwrap();
        assert!(json_out.contains("\"sessionId\": \"s-exp\""));

        let md_out = render_report(&snap, ReportExportFormat::Markdown).unwrap();
        assert!(md_out.contains("# Отчёт безопасности SaveTorrent"));

        let html_out = render_report(&snap, ReportExportFormat::Html).unwrap();
        assert!(html_out.contains("<!DOCTYPE html>"));
        assert!(
            !html_out.contains("<script>alert(1)</script>"),
            "HTML export must escape untrusted torrent names against XSS"
        );
        assert!(
            !html_out.contains("<img src=x"),
            "HTML export must escape untrusted file names against XSS"
        );
        assert!(html_out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}
