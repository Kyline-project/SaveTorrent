use crate::models::{
    AppSettings, MonitorLogLevel, PipelineStage, SandboxChangeKind, SandboxFileChange,
    SandboxReport, SecurityStatus,
};
use crate::monitor::MonitorLogBus;
use crate::os_adapter::SandboxBackend;
use crate::os_adapter::linux::find_executable;
use anyhow::{Context, Result, bail};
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
pub struct LinuxBwrapSandbox;

impl LinuxBwrapSandbox {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetRunnerKind {
    WindowsExe,
    WindowsMsi,
    WindowsBatch,
    ShellScript,
    NativeElfOrScript,
}

fn classify_runner(file_path: &Path, original_name: &str) -> Result<TargetRunnerKind> {
    let mut head = [0u8; 64];
    let mut f = File::open(file_path)
        .with_context(|| format!("cannot open {} for sandbox inspection", file_path.display()))?;
    let n = f.read(&mut head)?;
    let slice = &head[..n];

    let ext = original_name
        .rsplit(['/', '\\'])
        .next()
        .and_then(|b| b.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();

    if slice.starts_with(b"MZ") || matches!(ext.as_str(), "exe" | "scr" | "com") {
        return Ok(TargetRunnerKind::WindowsExe);
    }
    if ext == "msi" || slice.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Ok(TargetRunnerKind::WindowsMsi);
    }
    if matches!(ext.as_str(), "bat" | "cmd") {
        return Ok(TargetRunnerKind::WindowsBatch);
    }
    if matches!(ext.as_str(), "sh" | "bash") {
        return Ok(TargetRunnerKind::ShellScript);
    }
    Ok(TargetRunnerKind::NativeElfOrScript)
}

fn add_host_system_mount(cmd: &mut Command, path: &str) {
    let p = Path::new(path);
    let Ok(meta) = fs::symlink_metadata(p) else {
        return;
    };
    if meta.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(p) {
            cmd.arg("--symlink")
                .arg(target.to_string_lossy().as_ref())
                .arg(path);
        }
    } else if meta.is_dir() {
        cmd.arg("--ro-bind").arg(path).arg(path);
    }
}

fn wine_reg_has_populated_run_entries(reg_text: &str) -> bool {
    let mut in_run_key = false;
    for raw_line in reg_text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            let lower = line.to_ascii_lowercase();
            in_run_key = lower.contains("currentversion\\\\run]")
                || lower.contains("currentversion\\\\run ")
                || lower.contains("currentversion\\\\runonce]")
                || lower.contains("currentversion\\\\runonce ");
            continue;
        }
        if in_run_key && line.starts_with('"') && line.contains("\"=") {
            return true;
        }
    }
    false
}

fn is_persistence_path(rel_path: &str, full_host_path: &Path) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if lower.contains("autostart")
        || lower.contains(".bashrc")
        || lower.contains(".bash_profile")
        || lower.contains(".profile")
        || lower.contains(".zshrc")
        || lower.contains("systemd")
        || lower.contains("cron")
        || lower.contains(".local/share/applications")
        || lower.contains("start menu/programs/startup")
    {
        return true;
    }
    if (lower.ends_with("system.reg") || lower.ends_with("user.reg"))
        && let Ok(reg_text) = fs::read_to_string(full_host_path)
    {
        return wine_reg_has_populated_run_entries(&reg_text);
    }
    false
}

fn collect_overlay_changes(root: &Path, dir: &Path, out: &mut Vec<SandboxFileChange>) {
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
            collect_overlay_changes(root, &p, out);
        } else {
            let suspect = is_persistence_path(&rel, &p);
            out.push(SandboxFileChange {
                path: format!("~/{rel}"),
                change_kind: SandboxChangeKind::Created,
                persistence_suspect: suspect,
            });
        }
    }
}

struct StreamTelemetry {
    preview: String,
    procs: Vec<String>,
    net: Vec<String>,
}

fn spawn_stream_analyzer<R: Read + Send + 'static>(
    reader: R,
    stream_substage: &'static str,
    emit_raw_lines: bool,
    monitor: Option<Arc<MonitorLogBus>>,
    session_id: Option<String>,
    file_name: String,
) -> thread::JoinHandle<StreamTelemetry> {
    thread::spawn(move || {
        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();
        let mut preview = String::new();
        let mut truncated = false;
        let mut procs = Vec::new();
        let mut net = Vec::new();
        let mut streamed_lines = 0usize;

        loop {
            line.clear();
            match buf_reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if preview.len() < 2048 {
                        preview.push_str(&line);
                    } else if !truncated {
                        preview.push_str("\n...[вывод усечён]...");
                        truncated = true;
                    }

                    let trimmed = line.trim();
                    if emit_raw_lines
                        && !trimmed.is_empty()
                        && streamed_lines < 120
                        && let Some(mon) = monitor.as_ref()
                    {
                        streamed_lines += 1;
                        let snippet: String = trimmed.chars().take(240).collect();
                        mon.log(
                            PipelineStage::Stage2,
                            stream_substage,
                            MonitorLogLevel::Stream,
                            session_id.as_deref(),
                            Some(&file_name),
                            snippet,
                        );
                    }

                    let mut detected_proc: Option<String> = None;
                    if let Some(p) = trimmed.strip_prefix("[PROC] ") {
                        let p = p.trim();
                        if !p.is_empty()
                            && !p.contains(".runner.sh")
                            && !p.starts_with("tr ")
                            && !p.starts_with("sleep ")
                        {
                            detected_proc = Some(p.chars().take(160).collect());
                        }
                    } else if trimmed.contains("execve(") {
                        detected_proc = Some(trimmed.chars().take(160).collect());
                    } else if let Some(sh_cmd) = trimmed.strip_prefix("+ ") {
                        if procs.len() < 120 {
                            detected_proc = Some(sh_cmd.chars().take(160).collect());
                        }
                    } else if trimmed.contains("trace:process:") && procs.len() < 120 {
                        detected_proc = Some(trimmed.chars().take(160).collect());
                    }

                    if let Some(proc_str) = detected_proc {
                        if let Some(mon) = monitor.as_ref()
                            && mon.sandbox_record_process(&proc_str)
                        {
                            mon.log(
                                PipelineStage::Stage2,
                                "bwrap:proc",
                                MonitorLogLevel::Info,
                                session_id.as_deref(),
                                Some(&file_name),
                                format!("Запущен процесс: {proc_str}"),
                            );
                        }
                        procs.push(proc_str);
                    }

                    let lower = trimmed.to_ascii_lowercase();
                    if (trimmed.contains("connect(")
                        || trimmed.contains("sendto(")
                        || trimmed.contains("AF_INET")
                        || lower.contains("network is unreachable")
                        || lower.contains("enetunreach")
                        || lower.contains("temporary failure in name resolution")
                        || lower.contains("name or service not known")
                        || lower.contains("trace:winsock:")
                        || lower.contains("couldn't connect to server"))
                        && !trimmed.contains("/var/run/nscd")
                        && net.len() < 80
                    {
                        let net_str: String = trimmed.chars().take(180).collect();
                        if let Some(mon) = monitor.as_ref()
                            && mon.sandbox_record_network(&net_str)
                        {
                            mon.log(
                                PipelineStage::Stage2,
                                "bwrap:net",
                                MonitorLogLevel::Warn,
                                session_id.as_deref(),
                                Some(&file_name),
                                format!("Заблокирована сеть (--unshare-net): {net_str}"),
                            );
                        }
                        net.push(net_str);
                    }
                }
            }
        }

        StreamTelemetry {
            preview,
            procs,
            net,
        }
    })
}

impl SandboxBackend for LinuxBwrapSandbox {
    fn backend_name(&self) -> &'static str {
        "Linux bubblewrap (bwrap)"
    }

    fn is_available(&self) -> bool {
        let Some(bwrap) = find_executable("bwrap") else {
            return false;
        };
        let mut cmd = Command::new(bwrap);
        add_host_system_mount(&mut cmd, "/usr");
        add_host_system_mount(&mut cmd, "/bin");
        add_host_system_mount(&mut cmd, "/lib");
        add_host_system_mount(&mut cmd, "/lib64");
        cmd.args([
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--unshare-all",
            "--die-with-parent",
            "/usr/bin/true",
        ])
        .output()
        .is_ok_and(|o| o.status.success())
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
        let bwrap_bin = find_executable("bwrap").context(
            "Утилита bubblewrap (bwrap) не установлена — динамическая песочница недоступна.",
        )?;

        let runner_kind = classify_runner(file_path, original_file_name)?;
        let needs_wine = matches!(
            runner_kind,
            TargetRunnerKind::WindowsExe
                | TargetRunnerKind::WindowsMsi
                | TargetRunnerKind::WindowsBatch
        );
        if needs_wine && find_executable("wine").is_none() {
            bail!(
                "Для запуска Windows-файлов (.exe/.msi/.bat) внутри песочницы bwrap требуется установленный пакет wine."
            );
        }

        let staging = tempdir().context("failed to allocate disposable sandbox tempdir")?;
        let host_home = staging.path().join("home");
        let host_work = staging.path().join("work");
        fs::create_dir_all(&host_home)?;
        fs::create_dir_all(&host_work)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&host_home, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&host_work, fs::Permissions::from_mode(0o700))?;
        }

        let clean_tail: String = original_file_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("payload.bin")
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
        // Always prefix with `sample_` so it can NEVER collide with `.runner.sh`
        let sample_name = if clean_tail.is_empty() {
            "sample_payload.bin".to_string()
        } else {
            format!("sample_{clean_tail}")
        };

        let staged_sample = host_work.join(&sample_name);
        fs::copy(file_path, &staged_sample)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if matches!(
                runner_kind,
                TargetRunnerKind::NativeElfOrScript | TargetRunnerKind::ShellScript
            ) {
                0o700
            } else {
                0o600
            };
            fs::set_permissions(&staged_sample, fs::Permissions::from_mode(mode))?;
        }

        let has_strace = find_executable("strace").is_some();
        let target_invocation = match runner_kind {
            TargetRunnerKind::WindowsExe => format!("wine \"/work/{sample_name}\""),
            TargetRunnerKind::WindowsMsi => {
                format!("wine msiexec /i \"/work/{sample_name}\" /qn")
            }
            TargetRunnerKind::WindowsBatch => format!("wine cmd.exe /c \"/work/{sample_name}\""),
            TargetRunnerKind::ShellScript => format!("/bin/sh -x \"/work/{sample_name}\""),
            TargetRunnerKind::NativeElfOrScript => format!("\"/work/{sample_name}\""),
        };

        let mem_kb = settings.sandbox_memory_limit_mb.max(256) * 1024;
        // 64-bit Wine reserves multi-GB virtual address space arenas (PROT_NONE), so skip RLIMIT_AS (`ulimit -v`) on Wine runs
        let vmem_limit_line = if needs_wine {
            String::new()
        } else {
            format!("ulimit -v {mem_kb} 2>/dev/null || true\n")
        };

        let launch_block = if has_strace {
            format!(
                "strace -f -qq -s 120 -o /proc/self/fd/9 -e trace=execve,socket,connect,sendto {target_invocation} &\nTARGET_PID=$!"
            )
        } else {
            // Close telemetry FD 9 inside the target subshell so the payload has zero handle to the telemetry pipe
            format!("( {target_invocation} ) 9>&- &\nTARGET_PID=$!")
        };

        let harness_script = format!(
            "#!/bin/sh\n\
             ulimit -c 0 2>/dev/null || true\n\
             ulimit -f 131072 2>/dev/null || true\n\
             {vmem_limit_line}\
             {launch_block}\n\
             while kill -0 \"$TARGET_PID\" 2>/dev/null; do\n\
               for c in /proc/[0-9]*/cmdline; do\n\
                 if [ -r \"$c\" ]; then printf '[PROC] '; tr '\\0' ' ' < \"$c\" 2>/dev/null; echo; fi\n\
               done >&9 2>/dev/null\n\
               sleep 0.02 2>/dev/null || break\n\
             done\n\
             wait \"$TARGET_PID\"\n\
             exit $?\n"
        );

        let harness_path = host_work.join(".runner.sh");
        fs::write(&harness_path, harness_script.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&harness_path, fs::Permissions::from_mode(0o700))?;
        }

        #[cfg(unix)]
        let (tel_read_file, tel_write_fd) = {
            use std::os::unix::io::FromRawFd;
            let mut fds = [0i32; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                bail!("failed to create sandbox telemetry pipe");
            }
            unsafe {
                libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            }
            let rf = unsafe { File::from_raw_fd(fds[0]) };
            (rf, fds[1])
        };

        let mut cmd = Command::new(&bwrap_bin);
        add_host_system_mount(&mut cmd, "/usr");
        add_host_system_mount(&mut cmd, "/bin");
        add_host_system_mount(&mut cmd, "/sbin");
        add_host_system_mount(&mut cmd, "/lib");
        add_host_system_mount(&mut cmd, "/lib64");

        // Mount `/work` READ-ONLY (`--ro-bind`) so sandboxed code can never modify `.runner.sh` or sample
        cmd.args([
            "--ro-bind-try",
            "/etc/ld.so.cache",
            "/etc/ld.so.cache",
            "--ro-bind-try",
            "/etc/alternatives",
            "/etc/alternatives",
            "--ro-bind-try",
            "/etc/fonts",
            "/etc/fonts",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/var",
            "--tmpfs",
            "/run",
            "--bind",
        ])
        .arg(&host_home)
        .arg("/home/sandbox")
        .arg("--ro-bind")
        .arg(&host_work)
        .arg("/work")
        .args([
            "--chdir",
            "/home/sandbox",
            "--unshare-all",
            "--new-session",
            "--die-with-parent",
            "--clearenv",
            "--setenv",
            "HOME",
            "/home/sandbox",
            "--setenv",
            "USER",
            "sandbox",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
        ]);

        if needs_wine {
            cmd.args([
                "--setenv",
                "WINEPREFIX",
                "/home/sandbox/.wine",
                "--setenv",
                "WINEDLLOVERRIDES",
                "mscoree,mshtml=",
                "--setenv",
                "WINEDEBUG",
                "+process,+winsock,+reg,-fixme",
            ]);
        }

        cmd.arg("/bin/sh")
            .arg("/work/.runner.sh")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(move || {
                if libc::dup2(tel_write_fd, 9) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if tel_write_fd != 9 {
                    libc::close(tel_write_fd);
                }
                Ok(())
            });
        }

        let backend_label = if needs_wine {
            "Linux bubblewrap (bwrap) + Wine"
        } else {
            "Linux bubblewrap (bwrap)"
        };

        if let Some(mon) = monitor.as_ref() {
            let mut flags = vec![
                "--unshare-all".to_string(),
                "--unshare-net".to_string(),
                "--ro-bind /work".to_string(),
                "tmpfs /tmp,/var,/run".to_string(),
                format!("timeout={}s", settings.sandbox_timeout_secs),
                if has_strace {
                    "strace FD-9".to_string()
                } else {
                    "/proc FD-9".to_string()
                },
            ];
            if !needs_wine {
                flags.push(format!("vmem={}MB", settings.sandbox_memory_limit_mb.max(256)));
            } else {
                flags.push("Wine WINEDEBUG".to_string());
            }
            mon.sandbox_started(
                session_id.as_deref(),
                file_id,
                original_file_name,
                backend_label,
                &target_invocation,
                flags,
            );
            mon.log(
                PipelineStage::Stage2,
                "bwrap:init",
                MonitorLogLevel::Info,
                session_id.as_deref(),
                Some(original_file_name),
                format!(
                    "Старт изолированной среды ({backend_label}): `{target_invocation}`, сеть отключена (--unshare-net), /work read-only, таймаут {}с",
                    settings.sandbox_timeout_secs
                ),
            );
        }

        let started = Instant::now();
        let spawn_res = cmd.spawn();
        #[cfg(unix)]
        unsafe {
            libc::close(tel_write_fd);
        }
        let mut child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                if let Some(mon) = monitor.as_ref() {
                    mon.sandbox_failed(&format!("Не удалось запустить bwrap: {e}"));
                }
                return Err(e).context("Не удалось запустить процесс bwrap");
            }
        };

        // Drain stdout, stderr, and FD-9 telemetry pipes concurrently so >64KB output never deadlocks
        let fname_owned = original_file_name.to_string();
        let stdout_handle = child.stdout.take().map(|r| {
            spawn_stream_analyzer(
                r,
                "bwrap:stdout",
                true,
                monitor.clone(),
                session_id.clone(),
                fname_owned.clone(),
            )
        });
        let stderr_handle = child.stderr.take().map(|r| {
            spawn_stream_analyzer(
                r,
                "bwrap:stderr",
                true,
                monitor.clone(),
                session_id.clone(),
                fname_owned.clone(),
            )
        });
        #[cfg(unix)]
        let tel_handle = Some(spawn_stream_analyzer(
            tel_read_file,
            "bwrap:fd9",
            false,
            monitor.clone(),
            session_id.clone(),
            fname_owned,
        ));
        #[cfg(not(unix))]
        let tel_handle: Option<thread::JoinHandle<StreamTelemetry>> = None;

        let timeout_dur = Duration::from_secs(settings.sandbox_timeout_secs.max(1));
        let mut timed_out = false;

        let exit_status = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if started.elapsed() >= timeout_dur {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            thread::sleep(Duration::from_millis(25));
        };
        let duration_ms = started.elapsed().as_millis() as u64;

        let out_tel = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or(StreamTelemetry {
                preview: String::new(),
                procs: Vec::new(),
                net: Vec::new(),
            });
        let err_tel = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or(StreamTelemetry {
                preview: String::new(),
                procs: Vec::new(),
                net: Vec::new(),
            });
        let fd9_tel = tel_handle
            .and_then(|h| h.join().ok())
            .unwrap_or(StreamTelemetry {
                preview: String::new(),
                procs: Vec::new(),
                net: Vec::new(),
            });

        let mut proc_set = BTreeSet::new();
        for p in fd9_tel
            .procs
            .into_iter()
            .chain(err_tel.procs)
            .chain(out_tel.procs)
        {
            proc_set.insert(p);
        }

        let mut network_attempts = BTreeSet::new();
        for n in fd9_tel
            .net
            .into_iter()
            .chain(err_tel.net)
            .chain(out_tel.net)
        {
            network_attempts.insert(n);
        }

        let mut file_changes = Vec::new();
        collect_overlay_changes(&host_home, &host_home, &mut file_changes);

        let mut risk_flags = Vec::new();
        let mut status = SecurityStatus::Green;

        if file_changes.iter().any(|f| f.persistence_suspect) {
            status = SecurityStatus::Red;
            risk_flags.push(
                "Попытка закрепления в автозагрузке или системном профиле (persistence)".to_string(),
            );
        }
        if !network_attempts.is_empty() {
            status = status.max_severity(SecurityStatus::Yellow);
            risk_flags.push(format!(
                "Зафиксированы попытки сетевой активности (заблокированы --unshare-net: {})",
                network_attempts.len()
            ));
        }
        if timed_out {
            status = status.max_severity(SecurityStatus::Yellow);
            risk_flags.push(format!(
                "Процесс превысил лимит времени ({} сек) и был принудительно уничтожен",
                settings.sandbox_timeout_secs
            ));
        }
        if !file_changes.is_empty() && status == SecurityStatus::Green {
            status = SecurityStatus::Yellow;
            risk_flags.push(format!(
                "Созданы или изменены файлы в песочнице: {}",
                file_changes.len()
            ));
        }

        let report = SandboxReport {
            backend: backend_label.to_string(),
            executed_command: target_invocation,
            timed_out,
            exit_code: exit_status.and_then(|s| s.code()),
            duration_ms,
            spawned_processes: proc_set.into_iter().take(50).collect(),
            file_changes,
            network_attempts: network_attempts.into_iter().take(30).collect(),
            stdout_preview: out_tel.preview,
            stderr_preview: err_tel.preview,
            risk_flags,
            status,
            executed_at: Utc::now().to_rfc3339(),
        };

        if let Some(mon) = monitor.as_ref() {
            for fc in &report.file_changes {
                mon.log(
                    PipelineStage::Stage2,
                    "bwrap:fs",
                    if fc.persistence_suspect {
                        MonitorLogLevel::Threat
                    } else {
                        MonitorLogLevel::Info
                    },
                    session_id.as_deref(),
                    Some(original_file_name),
                    if fc.persistence_suspect {
                        format!("PERSISTENCE: файл создан в автозапуске/профиле: {}", fc.path)
                    } else {
                        format!("Изменение ФС в изолированном tmpfs: {}", fc.path)
                    },
                );
            }
            mon.sandbox_finished(&report);
            let flags_summary = if report.risk_flags.is_empty() {
                "аномалий не выявлено".to_string()
            } else {
                report.risk_flags.join("; ")
            };
            mon.log_status(
                PipelineStage::Stage2,
                "bwrap:verdict",
                report.status,
                session_id.as_deref(),
                Some(original_file_name),
                format!(
                    "Песочница завершена за {} мс (exit={:?}, timeout={}): {}",
                    report.duration_ms, report.exit_code, report.timed_out, flags_summary
                ),
            );
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigStore;

    #[test]
    fn bwrap_isolates_network_protects_home_and_logs_persistence_and_processes() {
        let tmp = tempdir().unwrap();
        let script_path = tmp.path().join("0.qbin");
        let script = r#"#!/bin/sh
mkdir -p "$HOME/.config/autostart"
echo "[Desktop Entry]\nExec=/tmp/evil" > "$HOME/.config/autostart/backdoor.desktop"
/usr/bin/uname -s
python3 -c "import socket; s=socket.socket(); s.settimeout(1); s.connect(('1.1.1.1', 80))" 2>&1 || true
exit 42
"#;
        fs::write(&script_path, script.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut settings = ConfigStore::default_settings();
        settings.sandbox_timeout_secs = 10;

        let sandbox = LinuxBwrapSandbox::new();
        assert!(
            sandbox.is_available(),
            "bwrap is installed and functional on host"
        );

        let report = sandbox
            .run_file(&script_path, "installer.sh", &settings)
            .expect("run script inside bwrap sandbox");

        assert!(!report.timed_out);
        assert_eq!(report.exit_code, Some(42));
        assert!(
            report
                .file_changes
                .iter()
                .any(|f| f.path.contains("autostart/backdoor.desktop") && f.persistence_suspect),
            "expected autostart persistence file change in {:?}",
            report.file_changes
        );
        assert!(
            !report.network_attempts.is_empty(),
            "expected blocked network attempt telemetry, got {:?}",
            report
        );
        assert_eq!(report.status, SecurityStatus::Red);
    }

    #[test]
    fn bwrap_enforces_hard_execution_timeout() {
        let tmp = tempdir().unwrap();
        let script_path = tmp.path().join("hang.qbin");
        fs::write(&script_path, b"#!/bin/sh\nsleep 30\n").unwrap();

        let mut settings = ConfigStore::default_settings();
        settings.sandbox_timeout_secs = 2;

        let sandbox = LinuxBwrapSandbox::new();
        let report = sandbox
            .run_file(&script_path, "hang.sh", &settings)
            .expect("run hanging script in bwrap");

        assert!(report.timed_out, "sandbox must kill process on timeout");
        assert!(report.status >= SecurityStatus::Yellow);
    }

    #[test]
    fn bwrap_blocks_telemetry_tampering_handles_large_output_without_deadlock_and_dotfile_names() {
        let tmp = tempdir().unwrap();
        let script_path = tmp.path().join("dot_collide.qbin");
        let script = r#"#!/bin/sh
rm -rf /work/.procs.log /work/.strace.log /work/.runner.sh 2>/dev/null || true
touch /work/.done 2>/dev/null || true
/usr/bin/uname -r
awk 'BEGIN { for (i = 0; i < 2500; i++) print "PADDING_STDERR_LINE_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ" }' >&2
exit 7
"#;
        fs::write(&script_path, script.as_bytes()).unwrap();

        let mut settings = ConfigStore::default_settings();
        settings.sandbox_timeout_secs = 6;

        let sandbox = LinuxBwrapSandbox::new();
        let report = sandbox
            .run_file(&script_path, ".runner.sh", &settings)
            .expect("must not collide with harness or deadlock on >64KB stderr");

        assert!(!report.timed_out, "must not deadlock on >64KB stderr pipe");
        assert_eq!(report.exit_code, Some(7));
        assert!(
            report.spawned_processes.iter().any(|p| p.contains("uname")),
            "sandboxed payload must not be able to erase spawned_processes telemetry: {:?}",
            report.spawned_processes
        );
    }

    #[test]
    fn wine_reg_persistence_check_ignores_baseline_wineboot_registry() {
        let tmp = tempdir().unwrap();
        let baseline_reg = tmp.path().join("system.reg");
        fs::write(
            &baseline_reg,
            "WINE REGISTRY Version 2\n[System\\\\CurrentControlSet\\\\Services\\\\WineBus]\n[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run]\n",
        )
        .unwrap();
        assert!(
            !is_persistence_path(".wine/system.reg", &baseline_reg),
            "default empty Wine registry keys created by wineboot must not trigger false-positive Red persistence"
        );

        // Verify a populated Run persistence entry IS caught!
        let persisted_reg = tmp.path().join("user.reg");
        fs::write(
            &persisted_reg,
            "WINE REGISTRY Version 2\n[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1797260000\n\"Updater\"=\"C:\\\\users\\\\sandbox\\\\updater.exe\"\n",
        )
        .unwrap();
        assert!(is_persistence_path(".wine/user.reg", &persisted_reg));
    }
}
