use crate::models::{
    LiveSandboxState, MonitorLogEntry, MonitorLogLevel, MonitorSnapshot, PipelineStage,
    SandboxReport, SecurityStatus,
};
use chrono::Utc;
use parking_lot::RwLock;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_LOG_ENTRIES: usize = 1500;

type LogListener = Arc<dyn Fn(MonitorLogEntry) + Send + Sync>;
type SandboxListener = Arc<dyn Fn(LiveSandboxState) + Send + Sync>;

pub struct MonitorLogBus {
    next_id: AtomicU64,
    logs: RwLock<VecDeque<MonitorLogEntry>>,
    sandbox: RwLock<LiveSandboxState>,
    log_listener: RwLock<Option<LogListener>>,
    sandbox_listener: RwLock<Option<SandboxListener>>,
}

impl Default for MonitorLogBus {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorLogBus {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            logs: RwLock::new(VecDeque::with_capacity(256)),
            sandbox: RwLock::new(LiveSandboxState {
                backend: if cfg!(windows) {
                    "Windows Isolated Profile Sandbox".to_string()
                } else {
                    "Linux bubblewrap (bwrap)".to_string()
                },
                isolation_flags: if cfg!(windows) {
                    vec![
                        "isolated USERPROFILE/APPDATA".to_string(),
                        "disposable TEMP".to_string(),
                        "taskkill /F /T tree-kill".to_string(),
                    ]
                } else {
                    vec![
                        "--unshare-all".to_string(),
                        "--unshare-net".to_string(),
                        "--ro-bind /work".to_string(),
                        "tmpfs /tmp,/var,/run".to_string(),
                        "FD-9 telemetry".to_string(),
                    ]
                },
                ..Default::default()
            }),
            log_listener: RwLock::new(None),
            sandbox_listener: RwLock::new(None),
        }
    }

    pub fn set_listeners<FL, FS>(&self, on_log: FL, on_sandbox: FS)
    where
        FL: Fn(MonitorLogEntry) + Send + Sync + 'static,
        FS: Fn(LiveSandboxState) + Send + Sync + 'static,
    {
        *self.log_listener.write() = Some(Arc::new(on_log));
        *self.sandbox_listener.write() = Some(Arc::new(on_sandbox));
    }

    pub fn log(
        &self,
        stage: PipelineStage,
        substage: impl Into<String>,
        level: MonitorLogLevel,
        session_id: Option<&str>,
        file_name: Option<&str>,
        message: impl Into<String>,
    ) -> MonitorLogEntry {
        let entry = MonitorLogEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now().to_rfc3339(),
            stage,
            substage: substage.into(),
            level,
            session_id: session_id.map(|s| s.to_string()),
            file_name: file_name.map(|s| s.to_string()),
            message: message.into(),
        };
        {
            let mut buf = self.logs.write();
            if buf.len() >= MAX_LOG_ENTRIES {
                buf.pop_front();
            }
            buf.push_back(entry.clone());
        }
        if let Some(cb) = self.log_listener.read().clone() {
            cb(entry.clone());
        }
        entry
    }

    pub fn log_status(
        &self,
        stage: PipelineStage,
        substage: impl Into<String>,
        status: SecurityStatus,
        session_id: Option<&str>,
        file_name: Option<&str>,
        message: impl Into<String>,
    ) -> MonitorLogEntry {
        let level = match status {
            SecurityStatus::Green => MonitorLogLevel::Ok,
            SecurityStatus::Yellow => MonitorLogLevel::Warn,
            SecurityStatus::Red => MonitorLogLevel::Threat,
        };
        self.log(stage, substage, level, session_id, file_name, message)
    }

    pub fn sandbox_started(
        &self,
        session_id: Option<&str>,
        file_id: Option<usize>,
        file_name: &str,
        backend: &str,
        runner_command: &str,
        isolation_flags: Vec<String>,
    ) {
        let state = {
            let mut sb = self.sandbox.write();
            *sb = LiveSandboxState {
                running: true,
                session_id: session_id.map(|s| s.to_string()),
                file_id,
                file_name: Some(file_name.to_string()),
                backend: backend.to_string(),
                runner_command: Some(runner_command.to_string()),
                isolation_flags,
                started_at: Some(Utc::now().to_rfc3339()),
                duration_ms: 0,
                exit_code: None,
                timed_out: false,
                status: None,
                spawned_processes: Vec::new(),
                file_changes: Vec::new(),
                network_attempts: Vec::new(),
                risk_flags: Vec::new(),
            };
            sb.clone()
        };
        if let Some(cb) = self.sandbox_listener.read().clone() {
            cb(state);
        }
    }

    pub fn sandbox_record_process(&self, proc_line: &str) -> bool {
        let updated = {
            let mut sb = self.sandbox.write();
            if sb.spawned_processes.len() >= 120 || sb.spawned_processes.iter().any(|p| p == proc_line)
            {
                None
            } else {
                sb.spawned_processes.push(proc_line.to_string());
                Some(sb.clone())
            }
        };
        if let Some(state) = updated {
            if let Some(cb) = self.sandbox_listener.read().clone() {
                cb(state);
            }
            true
        } else {
            false
        }
    }

    pub fn sandbox_record_network(&self, net_line: &str) -> bool {
        let updated = {
            let mut sb = self.sandbox.write();
            if sb.network_attempts.len() >= 80 || sb.network_attempts.iter().any(|n| n == net_line) {
                None
            } else {
                sb.network_attempts.push(net_line.to_string());
                Some(sb.clone())
            }
        };
        if let Some(state) = updated {
            if let Some(cb) = self.sandbox_listener.read().clone() {
                cb(state);
            }
            true
        } else {
            false
        }
    }

    pub fn sandbox_finished(&self, report: &SandboxReport) {
        let state = {
            let mut sb = self.sandbox.write();
            sb.running = false;
            sb.backend = report.backend.clone();
            sb.runner_command = Some(report.executed_command.clone());
            sb.duration_ms = report.duration_ms;
            sb.exit_code = report.exit_code;
            sb.timed_out = report.timed_out;
            sb.status = Some(report.status);
            sb.spawned_processes = report.spawned_processes.clone();
            sb.file_changes = report.file_changes.clone();
            sb.network_attempts = report.network_attempts.clone();
            sb.risk_flags = report.risk_flags.clone();
            sb.clone()
        };
        if let Some(cb) = self.sandbox_listener.read().clone() {
            cb(state);
        }
    }

    pub fn sandbox_failed(&self, error_msg: &str) {
        let state = {
            let mut sb = self.sandbox.write();
            sb.running = false;
            sb.status = Some(SecurityStatus::Red);
            sb.risk_flags.push(error_msg.to_string());
            sb.clone()
        };
        if let Some(cb) = self.sandbox_listener.read().clone() {
            cb(state);
        }
    }

    pub fn clear_logs(&self) -> MonitorSnapshot {
        self.logs.write().clear();
        self.snapshot()
    }

    pub fn snapshot(&self) -> MonitorSnapshot {
        MonitorSnapshot {
            logs: self.logs.read().iter().cloned().collect(),
            sandbox: self.sandbox.read().clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn monitor_bus_caps_ring_buffer_and_notifies_listeners() {
        let bus = MonitorLogBus::new();
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = seen.clone();
        bus.set_listeners(
            move |_| {
                seen_clone.fetch_add(1, Ordering::Relaxed);
            },
            |_| {},
        );

        for i in 0..(MAX_LOG_ENTRIES + 25) {
            bus.log(
                PipelineStage::Stage1,
                "clamav",
                MonitorLogLevel::Info,
                Some("s1"),
                Some("demo.bin"),
                format!("entry #{i}"),
            );
        }

        let snap = bus.snapshot();
        assert_eq!(snap.logs.len(), MAX_LOG_ENTRIES);
        assert_eq!(seen.load(Ordering::Relaxed), MAX_LOG_ENTRIES + 25);
        assert_eq!(snap.logs.first().unwrap().message, "entry #25");

        let cleared = bus.clear_logs();
        assert!(cleared.logs.is_empty());
    }

    #[test]
    fn sandbox_live_state_deduplicates_processes_and_records_completion() {
        let bus = MonitorLogBus::new();
        bus.sandbox_started(
            Some("s1"),
            Some(0),
            "test.sh",
            "Linux bubblewrap (bwrap)",
            "/bin/sh -x /work/sample_test.sh",
            vec!["--unshare-net".to_string()],
        );
        assert!(bus.snapshot().sandbox.running);
        assert!(bus.sandbox_record_process("/usr/bin/id"));
        assert!(!bus.sandbox_record_process("/usr/bin/id"));
        assert!(bus.sandbox_record_network("connect(AF_INET) ENETUNREACH"));

        let snap = bus.snapshot();
        assert_eq!(snap.sandbox.spawned_processes, vec!["/usr/bin/id"]);
        assert_eq!(
            snap.sandbox.network_attempts,
            vec!["connect(AF_INET) ENETUNREACH"]
        );
    }
}
