use crate::models::{
    AppSettings, MonitorLogLevel, PipelineStage, SandboxChangeKind, SandboxFileChange,
    SandboxReport, SecurityStatus,
};
use crate::monitor::MonitorLogBus;
use crate::os_adapter::SandboxBackend;
use anyhow::{Context, Result};
use chrono::Utc;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

#[derive(Debug, Clone, Default)]
pub struct WindowsSandboxBackend;

impl WindowsSandboxBackend {
    pub fn new() -> Self {
        Self
    }
}

fn is_windows_persistence_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase().replace('\\', "/");
    lower.contains("start menu/programs/startup")
        || lower.contains("/startup/")
        || lower.ends_with(".lnk")
        || lower.ends_with(".reg")
        || lower.contains("autorun.inf")
        || lower.contains("tasks/")
}

fn collect_windows_overlay_changes(root: &Path, dir: &Path, out: &mut Vec<SandboxFileChange>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .into_owned();
        if meta.is_dir() {
            collect_windows_overlay_changes(root, &p, out);
        } else {
            out.push(SandboxFileChange {
                path: format!("%SANDBOX_PROFILE%\\{rel}"),
                change_kind: SandboxChangeKind::Created,
                persistence_suspect: is_windows_persistence_path(&rel),
            });
        }
    }
}

fn drain_windows_stream<R: Read + Send + 'static>(
    reader: R,
    substage: &'static str,
    monitor: Option<Arc<MonitorLogBus>>,
    session_id: Option<String>,
    file_name: String,
) -> thread::JoinHandle<(String, Vec<String>)> {
    thread::spawn(move || {
        let mut buf = BufReader::new(reader);
        let mut line = String::new();
        let mut preview = String::new();
        let mut truncated = false;
        let mut net = Vec::new();
        let mut streamed = 0usize;

        loop {
            line.clear();
            match buf.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if preview.len() < 2048 {
                        preview.push_str(&line);
                    } else if !truncated {
                        preview.push_str("\n...[вывод усечён]...");
                        truncated = true;
                    }
                    let trimmed = line.trim();
                    if !trimmed.is_empty()
                        && streamed < 120
                        && let Some(mon) = monitor.as_ref()
                    {
                        streamed += 1;
                        mon.log(
                            PipelineStage::Stage2,
                            substage,
                            MonitorLogLevel::Stream,
                            session_id.as_deref(),
                            Some(&file_name),
                            trimmed.chars().take(240).collect::<String>(),
                        );
                    }
                    let lower = trimmed.to_ascii_lowercase();
                    if (lower.contains("http://")
                        || lower.contains("https://")
                        || lower.contains("connect")
                        || lower.contains("socket")
                        || lower.contains("dns"))
                        && net.len() < 60
                    {
                        let snippet: String = trimmed.chars().take(180).collect();
                        if let Some(mon) = monitor.as_ref()
                            && mon.sandbox_record_network(&snippet)
                        {
                            mon.log(
                                PipelineStage::Stage2,
                                "win:net",
                                MonitorLogLevel::Warn,
                                session_id.as_deref(),
                                Some(&file_name),
                                format!("Сетевой индикатор в выводе: {snippet}"),
                            );
                        }
                        net.push(snippet);
                    }
                }
            }
        }

        (preview, net)
    })
}

fn classify_windows_invocation(staged_sample: &Path, original_name: &str) -> (String, Vec<String>, String) {
    let ext = original_name
        .rsplit(['/', '\\'])
        .next()
        .and_then(|b| b.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();

    let s = staged_sample.to_string_lossy().into_owned();
    match ext.as_str() {
        "bat" | "cmd" => (
            "cmd.exe".to_string(),
            vec!["/C".to_string(), s.clone()],
            format!("cmd.exe /C \"{s}\""),
        ),
        "ps1" => (
            "powershell.exe".to_string(),
            vec![
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                s.clone(),
            ],
            format!("powershell.exe -NoProfile -File \"{s}\""),
        ),
        "msi" => (
            "msiexec.exe".to_string(),
            vec!["/i".to_string(), s.clone(), "/qn".to_string()],
            format!("msiexec.exe /i \"{s}\" /qn"),
        ),
        "vbs" | "js" | "wsf" => (
            "cscript.exe".to_string(),
            vec!["//Nologo".to_string(), s.clone()],
            format!("cscript.exe //Nologo \"{s}\""),
        ),
        _ => (s.clone(), Vec::new(), format!("\"{s}\"")),
    }
}

impl SandboxBackend for WindowsSandboxBackend {
    fn backend_name(&self) -> &'static str {
        "Windows Isolated Profile Sandbox"
    }

    fn is_available(&self) -> bool {
        cfg!(windows)
    }

    fn run_file(
        &self,
        file_path: &Path,
        original_file_name: &str,
        settings: &AppSettings,
    ) -> Result<SandboxReport> {
        self.run_file_with_monitor(file_path, original_file_name, settings, None, None, None)
    }

    fn run_file_with_monitor(
        &self,
        file_path: &Path,
        original_file_name: &str,
        settings: &AppSettings,
        monitor: Option<Arc<MonitorLogBus>>,
        session_id: Option<String>,
        file_id: Option<usize>,
    ) -> Result<SandboxReport> {
        let staging = tempdir().context("failed to allocate disposable Windows sandbox tempdir")?;
        let iso_profile = staging.path().join("profile");
        let iso_temp = iso_profile.join("Temp");
        let iso_appdata = iso_profile.join("AppData").join("Roaming");
        let iso_local_appdata = iso_profile.join("AppData").join("Local");
        let iso_work = staging.path().join("work");
        fs::create_dir_all(&iso_temp)?;
        fs::create_dir_all(&iso_appdata)?;
        fs::create_dir_all(&iso_local_appdata)?;
        fs::create_dir_all(&iso_work)?;

        let clean_tail: String = original_file_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("sample.bin")
            .trim_start_matches('.')
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let sample_name = if clean_tail.is_empty() {
            "sample_payload.bin".to_string()
        } else {
            format!("sample_{clean_tail}")
        };
        let staged_sample = iso_work.join(&sample_name);
        fs::copy(file_path, &staged_sample)?;

        // Verify unreadable/non-executable check
        let _ = File::open(&staged_sample)?;

        let (program, args, display_cmd) =
            classify_windows_invocation(&staged_sample, original_file_name);

        let flags = vec![
            "isolated USERPROFILE/APPDATA".to_string(),
            "disposable TEMP".to_string(),
            format!("timeout={}s", settings.sandbox_timeout_secs),
            "taskkill /F /T tree-kill".to_string(),
        ];

        if let Some(mon) = monitor.as_ref() {
            mon.sandbox_started(
                session_id.as_deref(),
                file_id,
                original_file_name,
                self.backend_name(),
                &display_cmd,
                flags,
            );
            mon.log(
                PipelineStage::Stage2,
                "win:init",
                MonitorLogLevel::Info,
                session_id.as_deref(),
                Some(original_file_name),
                format!(
                    "Запуск в изолированном профиле Windows: `{display_cmd}`, таймаут {}с",
                    settings.sandbox_timeout_secs
                ),
            );
            mon.sandbox_record_process(&display_cmd);
        }

        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .current_dir(&iso_profile)
            .env("USERPROFILE", &iso_profile)
            .env("HOME", &iso_profile)
            .env("APPDATA", &iso_appdata)
            .env("LOCALAPPDATA", &iso_local_appdata)
            .env("TEMP", &iso_temp)
            .env("TMP", &iso_temp)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let started = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                if let Some(mon) = monitor.as_ref() {
                    mon.sandbox_failed(&format!("Ошибка запуска процесса в Windows: {err}"));
                }
                return Err(err).context("Не удалось запустить файл в изолированном профиле Windows");
            }
        };

        #[cfg(windows)]
        let pid = child.id();
        let fname = original_file_name.to_string();
        let out_h = child.stdout.take().map(|r| {
            drain_windows_stream(
                r,
                "win:stdout",
                monitor.clone(),
                session_id.clone(),
                fname.clone(),
            )
        });
        let err_h = child.stderr.take().map(|r| {
            drain_windows_stream(
                r,
                "win:stderr",
                monitor.clone(),
                session_id.clone(),
                fname,
            )
        });

        let timeout_dur = Duration::from_secs(settings.sandbox_timeout_secs.max(1));
        let mut timed_out = false;
        let exit_status = loop {
            if let Some(st) = child.try_wait()? {
                break Some(st);
            }
            if started.elapsed() >= timeout_dur {
                timed_out = true;
                #[cfg(windows)]
                {
                    let _ = Command::new("taskkill")
                        .args(["/F", "/T", "/PID", &pid.to_string()])
                        .output();
                }
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            thread::sleep(Duration::from_millis(30));
        };
        let duration_ms = started.elapsed().as_millis() as u64;

        let (stdout_preview, out_net) = out_h
            .and_then(|h| h.join().ok())
            .unwrap_or_else(|| (String::new(), Vec::new()));
        let (stderr_preview, err_net) = err_h
            .and_then(|h| h.join().ok())
            .unwrap_or_else(|| (String::new(), Vec::new()));

        let mut net_set = BTreeSet::new();
        for n in out_net.into_iter().chain(err_net) {
            net_set.insert(n);
        }

        let mut file_changes = Vec::new();
        collect_windows_overlay_changes(&iso_profile, &iso_profile, &mut file_changes);

        let mut risk_flags = Vec::new();
        let mut status = SecurityStatus::Green;

        if file_changes.iter().any(|f| f.persistence_suspect) {
            status = SecurityStatus::Red;
            risk_flags.push(
                "Попытка записи в автозапуск Windows (Startup / .lnk / .reg)".to_string(),
            );
        }
        if !net_set.is_empty() {
            status = status.max_severity(SecurityStatus::Yellow);
            risk_flags.push(format!(
                "В выводе зафиксированы сетевые индикаторы: {}",
                net_set.len()
            ));
        }
        if timed_out {
            status = status.max_severity(SecurityStatus::Yellow);
            risk_flags.push(format!(
                "Процесс превысил таймаут ({} сек) и был принудительно завершён (taskkill /F /T)",
                settings.sandbox_timeout_secs
            ));
        }
        if !file_changes.is_empty() && status == SecurityStatus::Green {
            status = SecurityStatus::Yellow;
            risk_flags.push(format!(
                "Созданы файлы в изолированном профиле: {}",
                file_changes.len()
            ));
        }

        let report = SandboxReport {
            backend: self.backend_name().to_string(),
            executed_command: display_cmd.clone(),
            timed_out,
            exit_code: exit_status.and_then(|s| s.code()),
            duration_ms,
            spawned_processes: vec![display_cmd],
            file_changes,
            network_attempts: net_set.into_iter().take(30).collect(),
            stdout_preview,
            stderr_preview,
            risk_flags,
            status,
            executed_at: Utc::now().to_rfc3339(),
        };

        if let Some(mon) = monitor.as_ref() {
            for fc in &report.file_changes {
                mon.log(
                    PipelineStage::Stage2,
                    "win:fs",
                    if fc.persistence_suspect {
                        MonitorLogLevel::Threat
                    } else {
                        MonitorLogLevel::Info
                    },
                    session_id.as_deref(),
                    Some(original_file_name),
                    if fc.persistence_suspect {
                        format!("PERSISTENCE: файл в автозапуске Windows: {}", fc.path)
                    } else {
                        format!("Файл в изолированном профиле: {}", fc.path)
                    },
                );
            }
            mon.sandbox_finished(&report);
            mon.log_status(
                PipelineStage::Stage2,
                "win:verdict",
                report.status,
                session_id.as_deref(),
                Some(original_file_name),
                format!(
                    "Изолированный запуск Windows завершён за {} мс (exit={:?}, timeout={})",
                    report.duration_ms, report.exit_code, report.timed_out
                ),
            );
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_windows_startup_and_registry_persistence_paths() {
        assert!(is_windows_persistence_path(
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\updater.lnk"
        ));
        assert!(is_windows_persistence_path("Temp/install.reg"));
        assert!(!is_windows_persistence_path("Temp/readme.txt"));
    }
}
