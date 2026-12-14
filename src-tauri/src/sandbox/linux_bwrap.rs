use crate::models::{
    AppSettings, SandboxChangeKind, SandboxFileChange, SandboxReport, SecurityStatus,
};
use crate::os_adapter::SandboxBackend;
use crate::os_adapter::linux::find_executable;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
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
    if ext == "msi"
        || slice.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    {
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
        let reg_lower = reg_text.to_ascii_lowercase();
        if reg_lower.contains("currentversion\\\\run") || reg_lower.contains("services\\\\") {
            return true;
        }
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

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let cleaned: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        format!("{cleaned}\n...[вывод усечён]...")
    } else {
        cleaned
    }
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

        let safe_base_name: String = original_file_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("sample.bin")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let sample_name = if safe_base_name.is_empty() {
            "sample.bin".to_string()
        } else {
            safe_base_name
        };

        // Copy quarantined blob into disposable /work directory so the original 0600 quarantine blob is NEVER modified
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
        let wrapped_cmd = if has_strace {
            format!(
                "strace -f -qq -s 120 -o /work/.strace.log -e trace=execve,socket,connect,sendto {target_invocation}"
            )
        } else {
            target_invocation.clone()
        };

        let harness_script = format!(
            "#!/bin/sh\n\
             ulimit -c 0 2>/dev/null || true\n\
             ulimit -f 131072 2>/dev/null || true\n\
             ulimit -v {mem_kb} 2>/dev/null || true\n\
             (\n\
               while [ ! -f /work/.done ]; do\n\
                 for c in /proc/[0-9]*/cmdline; do\n\
                   if [ -r \"$c\" ]; then tr '\\0' ' ' < \"$c\" 2>/dev/null; echo; fi\n\
                 done >> /work/.procs.log\n\
                 sleep 0.02 2>/dev/null || break\n\
               done\n\
             ) &\n\
             MON_PID=$!\n\
             {wrapped_cmd}\n\
             EXIT_CODE=$?\n\
             touch /work/.done\n\
             kill \"$MON_PID\" 2>/dev/null || true\n\
             exit \"$EXIT_CODE\"\n"
        );

        let harness_path = host_work.join(".runner.sh");
        fs::write(&harness_path, harness_script.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&harness_path, fs::Permissions::from_mode(0o700))?;
        }

        let mut cmd = Command::new(&bwrap_bin);
        add_host_system_mount(&mut cmd, "/usr");
        add_host_system_mount(&mut cmd, "/bin");
        add_host_system_mount(&mut cmd, "/sbin");
        add_host_system_mount(&mut cmd, "/lib");
        add_host_system_mount(&mut cmd, "/lib64");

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
        .arg("--bind")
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

        let started = Instant::now();
        let mut child = cmd.spawn().context("Не удалось запустить процесс bwrap")?;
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

        let mut stdout_buf = String::new();
        let mut stderr_buf = String::new();
        if let Some(mut out) = child.stdout.take() {
            let _ = (&mut out).take(65536).read_to_string(&mut stdout_buf);
        }
        if let Some(mut err) = child.stderr.take() {
            let _ = (&mut err).take(65536).read_to_string(&mut stderr_buf);
        }

        // Parse spawned processes from /proc sampler, sh -x trace, WINEDEBUG, and strace
        let mut proc_set = BTreeSet::new();
        if let Ok(procs_raw) = fs::read_to_string(host_work.join(".procs.log")) {
            for line in procs_raw.lines() {
                let t = line.trim();
                if !t.is_empty()
                    && !t.contains(".runner.sh")
                    && !t.starts_with("tr ")
                    && !t.starts_with("sleep ")
                    && !t.starts_with("/bin/sh /work/.runner.sh")
                {
                    proc_set.insert(t.chars().take(160).collect::<String>());
                }
            }
        }
        let mut network_attempts = BTreeSet::new();

        if let Ok(strace_raw) = fs::read_to_string(host_work.join(".strace.log")) {
            for line in strace_raw.lines() {
                if line.contains("execve(") {
                    proc_set.insert(line.trim().chars().take(160).collect());
                }
                if (line.contains("connect(") || line.contains("sendto(") || line.contains("AF_INET"))
                    && !line.contains("/var/run/nscd")
                {
                    network_attempts.insert(line.trim().chars().take(160).collect());
                }
            }
        }

        for line in stderr_buf.lines().chain(stdout_buf.lines()) {
            let trimmed = line.trim();
            if let Some(sh_cmd) = trimmed.strip_prefix("+ ") {
                proc_set.insert(sh_cmd.chars().take(160).collect());
            }
            if trimmed.contains("trace:process:") {
                proc_set.insert(trimmed.chars().take(160).collect());
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("network is unreachable")
                || lower.contains("enetunreach")
                || lower.contains("temporary failure in name resolution")
                || lower.contains("name or service not known")
                || lower.contains("trace:winsock:")
                || lower.contains("couldn't connect to server")
            {
                network_attempts.insert(trimmed.chars().take(180).collect());
            }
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

        let backend_label = if needs_wine {
            "Linux bubblewrap (bwrap) + Wine"
        } else {
            "Linux bubblewrap (bwrap)"
        };

        Ok(SandboxReport {
            backend: backend_label.to_string(),
            executed_command: target_invocation,
            timed_out,
            exit_code: exit_status.and_then(|s| s.code()),
            duration_ms,
            spawned_processes: proc_set.into_iter().take(50).collect(),
            file_changes,
            network_attempts: network_attempts.into_iter().take(30).collect(),
            stdout_preview: truncate_preview(&stdout_buf, 2000),
            stderr_preview: truncate_preview(&stderr_buf, 2000),
            risk_flags,
            status,
            executed_at: Utc::now().to_rfc3339(),
        })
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
}
