use crate::analyzer::clamav::ClamAvScanner;
use crate::models::{AvCheckResult, DiagnosticStatus, EnvDiagnosticItem, SecurityStatus};
use crate::os_adapter::AvScanner;
use crate::os_adapter::windows::find_defender_cli;
use anyhow::Result;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct WindowsDefenderScanner;

impl WindowsDefenderScanner {
    pub fn new() -> Self {
        Self
    }

    pub fn parse_defender_threat(output: &str) -> Option<String> {
        for line in output.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("Threat")
                .and_then(|s| s.trim_start().strip_prefix(':'))
            {
                let sig = rest.trim();
                if !sig.is_empty() {
                    return Some(sig.to_string());
                }
            }
            if let Some(idx) = trimmed.find("ThreatName") {
                let after = &trimmed[idx + "ThreatName".len()..];
                if let Some((_, val)) = after.split_once(':') {
                    let sig = val.trim();
                    if !sig.is_empty() {
                        return Some(sig.to_string());
                    }
                }
            }
        }
        None
    }
}

impl AvScanner for WindowsDefenderScanner {
    fn engine_name(&self) -> &'static str {
        "Windows Defender"
    }

    fn health_check(&self) -> EnvDiagnosticItem {
        if let Some(cli) = find_defender_cli() {
            EnvDiagnosticItem {
                id: "clamav".to_string(),
                name: "Windows Defender (MpCmdRun.exe)".to_string(),
                available: true,
                status: DiagnosticStatus::Ready,
                version_or_detail: format!("Готов: {}", cli.display()),
                install_hint: None,
            }
        } else {
            ClamAvScanner::new().health_check()
        }
    }

    fn scan_file(&self, path: &Path) -> Result<AvCheckResult> {
        let Some(mpcmd) = find_defender_cli() else {
            return ClamAvScanner::new().scan_file(path);
        };

        let mut cmd = Command::new(&mpcmd);
        cmd.args([
            "-Scan",
            "-ScanType",
            "3",
            "-DisableRemediation",
            "-File",
        ])
        .arg(path);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        match cmd.output() {
            Ok(out) => {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                match out.status.code() {
                    Some(0) => Ok(AvCheckResult {
                        engine: "Windows Defender (MpCmdRun)".to_string(),
                        scanned: true,
                        infected: false,
                        signature: None,
                        status: SecurityStatus::Green,
                        summary: "Windows Defender: угроз не обнаружено.".to_string(),
                    }),
                    Some(2) => {
                        let sig = Self::parse_defender_threat(&combined)
                            .unwrap_or_else(|| "WindowsDefender.DetectedThreat".to_string());
                        Ok(AvCheckResult {
                            engine: "Windows Defender (MpCmdRun)".to_string(),
                            scanned: true,
                            infected: true,
                            signature: Some(sig.clone()),
                            status: SecurityStatus::Red,
                            summary: format!(
                                "Windows Defender обнаружил вредоносную сигнатуру: {sig}"
                            ),
                        })
                    }
                    code => {
                        // Fall back to ClamAV if Defender service is disabled or returned error
                        let clam = ClamAvScanner::new().scan_file(path)?;
                        if clam.scanned {
                            return Ok(clam);
                        }
                        Ok(AvCheckResult {
                            engine: "Windows Defender (MpCmdRun)".to_string(),
                            scanned: false,
                            infected: false,
                            signature: None,
                            status: SecurityStatus::Yellow,
                            summary: format!(
                                "Windows Defender завершился с кодом {:?}: {}",
                                code,
                                combined.lines().find(|l| !l.trim().is_empty()).unwrap_or("служба недоступна")
                            ),
                        })
                    }
                }
            }
            Err(_) => ClamAvScanner::new().scan_file(path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_defender_threat_name_from_mpcmdrun_output() {
        let sample = "Scanning C:\\quarantine\\0.qbin found 1 threats.\n\
                      <===========================LIST OF DETECTED THREATS==========================>\n\
                      Threat                  : Virus:DOS/EICAR_Test_File\n\
                      Resources               : 1 total\n";
        assert_eq!(
            WindowsDefenderScanner::parse_defender_threat(sample).as_deref(),
            Some("Virus:DOS/EICAR_Test_File")
        );
        assert_eq!(
            WindowsDefenderScanner::parse_defender_threat("Scanning finished. found no threats."),
            None
        );
    }
}
