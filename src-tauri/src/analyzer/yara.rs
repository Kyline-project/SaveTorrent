use crate::models::{SecurityStatus, YaraCheckResult, YaraMatchInfo};
use anyhow::{Context, Result};
use boreal::{Compiler, MetadataValue, Scanner};
use std::path::Path;

const BUILTIN_RULES: &str = include_str!("../../rules/default_crossplatform.yar");

pub struct YaraEngine {
    scanner: Scanner,
    rules_count: usize,
}

impl YaraEngine {
    pub fn new(custom_rules: &str) -> Result<Self> {
        let mut compiler = Compiler::new();
        compiler
            .add_rules_str(BUILTIN_RULES)
            .map_err(|e| anyhow::anyhow!("Ошибка компиляции встроенных YARA-правил: {e:?}"))?;

        let mut count = BUILTIN_RULES.matches("rule ").count();
        if !custom_rules.trim().is_empty() {
            compiler.add_rules_str(custom_rules).map_err(|e| {
                anyhow::anyhow!("Ошибка компиляции пользовательских YARA-правил: {e:?}")
            })?;
            count += custom_rules.matches("rule ").count();
        }

        Ok(Self {
            scanner: compiler.finalize(),
            rules_count: count,
        })
    }

    fn collect_matches(&self, scan_res: boreal::scanner::ScanResult<'_>) -> YaraCheckResult {
        let mut matches = Vec::new();
        let mut status = SecurityStatus::Green;

        for rule in scan_res.rules {
            let mut severity = "high".to_string();
            let mut description = format!("Сработало правило YARA {}", rule.name);

            for meta in rule.metadatas {
                let key = self.scanner.get_string_symbol(meta.name);
                if let MetadataValue::Bytes(sym) = meta.value {
                    let val = String::from_utf8_lossy(self.scanner.get_bytes_symbol(sym)).into_owned();
                    if key == "severity" {
                        severity = val;
                    } else if key == "description" {
                        description = val;
                    }
                }
            }

            let rule_status = match severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => SecurityStatus::Red,
                _ => SecurityStatus::Yellow,
            };
            status = status.max_severity(rule_status);

            matches.push(YaraMatchInfo {
                rule_name: rule.name.to_string(),
                severity,
                description,
            });
        }

        let summary = if matches.is_empty() {
            format!("Проверено правил YARA: {} — совпадений нет.", self.rules_count)
        } else {
            let names: Vec<&str> = matches.iter().map(|m| m.rule_name.as_str()).collect();
            format!(
                "Сработали правила YARA ({}): {}",
                matches.len(),
                names.join(", ")
            )
        };

        YaraCheckResult {
            rules_evaluated: self.rules_count,
            matches,
            status,
            summary,
        }
    }

    pub fn scan_bytes(&self, data: &[u8]) -> YaraCheckResult {
        match self.scanner.scan_mem(data) {
            Ok(res) => self.collect_matches(res),
            Err(err) => YaraCheckResult {
                rules_evaluated: self.rules_count,
                matches: Vec::new(),
                status: SecurityStatus::Yellow,
                summary: format!("Предупреждение сканера YARA: {err:?}"),
            },
        }
    }

    pub fn scan_file(&self, path: &Path) -> Result<YaraCheckResult> {
        let _meta = std::fs::metadata(path)
            .with_context(|| format!("YARA cannot stat {}", path.display()))?;
        match self.scanner.scan_file(path) {
            Ok(res) => Ok(self.collect_matches(res)),
            Err(err) => Ok(YaraCheckResult {
                rules_evaluated: self.rules_count,
                matches: Vec::new(),
                status: SecurityStatus::Yellow,
                summary: format!("Предупреждение сканера YARA: {err:?}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_eicar_in_memory() -> Vec<u8> {
        let part_a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
        let part_b = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        format!("{part_a}{part_b}").into_bytes()
    }

    #[test]
    fn detects_eicar_signature_and_custom_user_yara_rules() {
        let custom = r#"
rule Custom_SaveTorrent_Marker {
    meta:
        description = "Custom user test rule"
        severity = "high"
    strings:
        $m = "SAVETORRENT_CUSTOM_BAD_PAYLOAD"
    condition:
        $m
}
"#;
        let engine = YaraEngine::new(custom).expect("compile built-in + custom YARA rules");

        let eicar = build_eicar_in_memory();
        let r_eicar = engine.scan_bytes(&eicar);
        assert_eq!(r_eicar.status, SecurityStatus::Red);
        assert!(
            r_eicar
                .matches
                .iter()
                .any(|m| m.rule_name == "EICAR_Test_File")
        );

        let r_custom = engine.scan_bytes(b"prefix SAVETORRENT_CUSTOM_BAD_PAYLOAD suffix");
        assert_eq!(r_custom.status, SecurityStatus::Red);
        assert!(
            r_custom
                .matches
                .iter()
                .any(|m| m.rule_name == "Custom_SaveTorrent_Marker")
        );

        let r_clean =
            engine.scan_bytes(b"Hello clean subtitle track 00:01:02,000 --> 00:01:05,000");
        assert_eq!(r_clean.status, SecurityStatus::Green);
        assert!(r_clean.matches.is_empty());
    }
}
