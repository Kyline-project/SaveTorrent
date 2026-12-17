use crate::models::{AvCheckResult, DiagnosticStatus, EnvDiagnosticItem, SecurityStatus};
use crate::os_adapter::{AvScanner, find_executable};
use crate::os_adapter::linux::detect_install_command;
use anyhow::Result;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct ClamAvScanner;

impl ClamAvScanner {
    pub fn new() -> Self {
        Self
    }

    fn parse_signature(stdout: &str) -> Option<String> {
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(without_found) = trimmed.strip_suffix(" FOUND")
                && let Some((_, sig)) = without_found.rsplit_once(": ")
            {
                return Some(sig.trim().to_string());
            }
        }
        None
    }
}

impl AvScanner for ClamAvScanner {
    fn engine_name(&self) -> &'static str {
        "ClamAV"
    }

    fn health_check(&self) -> EnvDiagnosticItem {
        if let Some(bin) = find_executable("clamdscan").or_else(|| find_executable("clamscan")) {
            EnvDiagnosticItem {
                id: "clamav".to_string(),
                name: "ClamAV".to_string(),
                available: true,
                status: DiagnosticStatus::Ready,
                version_or_detail: format!("Готов: {}", bin.display()),
                install_hint: None,
            }
        } else {
            EnvDiagnosticItem {
                id: "clamav".to_string(),
                name: "ClamAV".to_string(),
                available: false,
                status: DiagnosticStatus::Missing,
                version_or_detail: "Не установлен".to_string(),
                install_hint: Some(detect_install_command(
                    "clamav",
                    "clamav clamav-daemon",
                    "clamav clamd",
                )),
            }
        }
    }

    fn scan_file(&self, path: &Path) -> Result<AvCheckResult> {
        // 1. Try fast daemon client `clamdscan --fdpass --no-summary` first if daemon is active
        if let Some(clamd) = find_executable("clamdscan")
            && let Ok(out) = Command::new(&clamd)
                .arg("--fdpass")
                .arg("--no-summary")
                .arg(path)
                .output()
        {
            match out.status.code() {
                Some(0) => {
                    return Ok(AvCheckResult {
                        engine: "ClamAV (clamdscan)".to_string(),
                        scanned: true,
                        infected: false,
                        signature: None,
                        status: SecurityStatus::Green,
                        summary: "ClamAV (демон clamd): угроз не обнаружено.".to_string(),
                    });
                }
                Some(1) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let sig = Self::parse_signature(&stdout)
                        .unwrap_or_else(|| "ClamAV.DetectedThreat".to_string());
                    return Ok(AvCheckResult {
                        engine: "ClamAV (clamdscan)".to_string(),
                        scanned: true,
                        infected: true,
                        signature: Some(sig.clone()),
                        status: SecurityStatus::Red,
                        summary: format!("ClamAV обнаружил вредоносную сигнатуру: {sig}"),
                    });
                }
                _ => {
                    // Exit code 2 usually means clamd socket is inactive; fall through to standalone clamscan
                }
            }
        }

        // 2. Standalone `clamscan --no-summary`
        let Some(clamscan) = find_executable("clamscan") else {
            return Ok(AvCheckResult {
                engine: "ClamAV".to_string(),
                scanned: false,
                infected: false,
                signature: None,
                status: SecurityStatus::Yellow,
                summary: "ClamAV не установлен в системе — проверка выполнена только через YARA и статический анализ."
                    .to_string(),
            });
        };

        let out = Command::new(&clamscan)
            .arg("--no-summary")
            .arg(path)
            .output();

        match out {
            Ok(output) => match output.status.code() {
                Some(0) => Ok(AvCheckResult {
                    engine: "ClamAV (clamscan)".to_string(),
                    scanned: true,
                    infected: false,
                    signature: None,
                    status: SecurityStatus::Green,
                    summary: "ClamAV: сигнатурных угроз не обнаружено.".to_string(),
                }),
                Some(1) => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let sig = Self::parse_signature(&stdout)
                        .unwrap_or_else(|| "ClamAV.DetectedThreat".to_string());
                    Ok(AvCheckResult {
                        engine: "ClamAV (clamscan)".to_string(),
                        scanned: true,
                        infected: true,
                        signature: Some(sig.clone()),
                        status: SecurityStatus::Red,
                        summary: format!("ClamAV обнаружил вредоносную сигнатуру: {sig}"),
                    })
                }
                code => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    Ok(AvCheckResult {
                        engine: "ClamAV (clamscan)".to_string(),
                        scanned: false,
                        infected: false,
                        signature: None,
                        status: SecurityStatus::Yellow,
                        summary: format!(
                            "ClamAV завершился с кодом {:?} (проверьте базы freshclam): {}",
                            code,
                            stderr.lines().next().unwrap_or("неизвестная ошибка")
                        ),
                    })
                }
            },
            Err(err) => Ok(AvCheckResult {
                engine: "ClamAV".to_string(),
                scanned: false,
                infected: false,
                signature: None,
                status: SecurityStatus::Yellow,
                summary: format!("Не удалось запустить clamscan: {err}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn build_eicar_in_memory() -> Vec<u8> {
        let part_a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
        let part_b = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        format!("{part_a}{part_b}").into_bytes()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn clamav_scanner_detects_eicar_test_file_and_passes_clean_file() {
        let tmp = tempdir().unwrap();
        let eicar_file = tmp.path().join("eicar_sample.bin");
        std::fs::write(&eicar_file, build_eicar_in_memory()).unwrap();

        let clean_file = tmp.path().join("clean_note.txt");
        std::fs::write(&clean_file, b"SaveTorrent clean verification text").unwrap();

        let scanner = ClamAvScanner::new();
        let res_eicar = scanner.scan_file(&eicar_file).unwrap();
        assert!(
            res_eicar.scanned,
            "clamscan + ClamAV DB are installed on host and must scan test file: {}",
            res_eicar.summary
        );
        assert!(res_eicar.infected, "ClamAV must detect EICAR signature");
        assert_eq!(res_eicar.status, SecurityStatus::Red);
        assert!(
            res_eicar
                .signature
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("eicar")),
            "expected Eicar signature name, got {:?}",
            res_eicar.signature
        );

        let res_clean = scanner.scan_file(&clean_file).unwrap();
        assert!(!res_clean.infected);
        assert_eq!(res_clean.status, SecurityStatus::Green);
    }
}
