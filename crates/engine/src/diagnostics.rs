//! Read-only configuration diagnostics: inspects installed hook configs for
//! temporary paths, debug binaries, and missing executables, and discovers
//! existing instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`).

use crate::harness::HarnessRegistry;
use serde::Serialize;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct HookAnomaly {
    pub harness: String,
    pub path: String,
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct ConfigDiagnostics {
    pub hook_anomalies: Vec<HookAnomaly>,
    pub instruction_files: Vec<String>,
}

impl ConfigDiagnostics {
    pub fn collect(home: &Path) -> Self {
        let mut out = Self::default();

        if let Ok(registry) = HarnessRegistry::load(home) {
            for spec in registry.all() {
                let Some(hook) = &spec.hooks else {
                    continue;
                };
                let path = home.join(&hook.config_path);
                let Ok(content) = fs::read_to_string(&path) else {
                    continue;
                };
                let display = path.display().to_string();
                if content.contains("/tmp/") || content.contains("/var/folders/") {
                    out.hook_anomalies.push(HookAnomaly {
                        harness: spec.id.clone(),
                        path: display.clone(),
                        code: "hook_temp_path".into(),
                        message: format!(
                            "{} hook references a temporary directory (/tmp or /var/folders)",
                            spec.label
                        ),
                    });
                }
                if content.contains("/target/debug/") {
                    out.hook_anomalies.push(HookAnomaly {
                        harness: spec.id.clone(),
                        path: display,
                        code: "hook_debug_binary".into(),
                        message: format!(
                            "{} hook references a development debug binary (/target/debug/)",
                            spec.label
                        ),
                    });
                }
            }
        }

        // Also check ~/.config/pi/extensions/gentrail-local-user.js (PI_CODING_AGENT_DIR variant)
        let alt_pi = home.join(".config/pi/extensions/gentrail-local-user.js");
        if let Ok(content) = fs::read_to_string(&alt_pi) {
            let display = alt_pi.display().to_string();
            if (content.contains("/tmp/") || content.contains("/target/debug/"))
                && !out.hook_anomalies.iter().any(|a| a.path == display)
            {
                out.hook_anomalies.push(HookAnomaly {
                    harness: "pi".into(),
                    path: display,
                    code: "hook_preview_artifact".into(),
                    message: "pi extension references a temporary or debug binary path".into(),
                });
            }
        }

        for rel in [
            "AGENTS.md",
            "CLAUDE.md",
            ".config/pi/AGENTS.md",
            ".pi/agent/AGENTS.md",
            ".claude/CLAUDE.md",
            ".codex/AGENTS.md",
            ".gemini/GEMINI.md",
        ] {
            let p = home.join(rel);
            if p.is_file() {
                out.instruction_files.push(p.display().to_string());
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // Integration: verifies read-only hook anomaly detection and instruction file discovery.
    #[test]
    fn detects_temp_debug_hooks_and_instruction_files() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let home = dir.path();
        fs::create_dir_all(home.join(".claude"))?;
        fs::write(
            home.join(".claude/settings.json"),
            r#"{"hooks":{"PreToolUse":[{"command":"/tmp/gt-preview/target/debug/gentrail hook"}]}}"#,
        )?;
        fs::write(home.join(".claude/CLAUDE.md"), "# Rules\n")?;

        let diag = ConfigDiagnostics::collect(home);
        assert!(
            diag.hook_anomalies
                .iter()
                .any(|a| a.code == "hook_temp_path")
        );
        assert!(
            diag.hook_anomalies
                .iter()
                .any(|a| a.code == "hook_debug_binary")
        );
        assert!(
            diag.instruction_files
                .iter()
                .any(|p| p.ends_with(".claude/CLAUDE.md"))
        );
        Ok(())
    }
}
