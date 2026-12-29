//! Read-only configuration diagnostics: inspects installed hook configs for
//! temporary paths and debug binaries across default, XDG, and environment
//! locations, and discovers existing instruction files (`AGENTS.md`,
//! `CLAUDE.md`, `GEMINI.md`).

use crate::harness::HarnessRegistry;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const HOOK_FILE_BYTES_MAX: u64 = 2 * 1024 * 1024;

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

const XDG_HOOK_PATHS: &[(&str, &str, &str)] = &[
    ("claude", "Claude Code", "claude/settings.json"),
    ("claude", "Claude Code", "claude/settings.local.json"),
    ("codex", "Codex", "codex/hooks.json"),
    ("pi", "pi", "pi/extensions/gentrail-local-user.js"),
    ("pi", "pi", "pi/agent/extensions/gentrail-local-user.js"),
    ("omp", "omp", "omp/extensions/gentrail-local-user.js"),
    ("omp", "omp", "omp/agent/extensions/gentrail-local-user.js"),
];

const INSTRUCTION_PATHS: &[&str] = &[
    "AGENTS.md",
    "CLAUDE.md",
    ".claude/CLAUDE.md",
    ".config/claude/CLAUDE.md",
    ".pi/agent/AGENTS.md",
    ".config/pi/AGENTS.md",
    ".omp/agent/AGENTS.md",
    ".config/omp/AGENTS.md",
    ".codex/AGENTS.md",
    ".config/codex/AGENTS.md",
    ".gemini/GEMINI.md",
];

fn active_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn is_active_home(home: &Path) -> bool {
    let Some(env_home) = active_home() else {
        return false;
    };
    if home == env_home {
        return true;
    }
    match (fs::canonicalize(home), fs::canonicalize(env_home)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn inspect_hook_file(
    harness: &str,
    label: &str,
    path: &Path,
    seen: &mut BTreeSet<PathBuf>,
    out: &mut ConfigDiagnostics,
) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if !meta.is_file() || meta.len() > HOOK_FILE_BYTES_MAX {
        return;
    }
    let key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !seen.insert(key) {
        return;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let display = path.display().to_string();
    if content.contains("/tmp/") || content.contains("/var/folders/") {
        out.hook_anomalies.push(HookAnomaly {
            harness: harness.to_owned(),
            path: display.clone(),
            code: "hook_temp_path".into(),
            message: format!(
                "{label} hook references a temporary directory (/tmp or /var/folders)"
            ),
        });
    }
    if content.contains("/target/debug/") {
        out.hook_anomalies.push(HookAnomaly {
            harness: harness.to_owned(),
            path: display,
            code: "hook_debug_binary".into(),
            message: format!("{label} hook references a development debug binary (/target/debug/)"),
        });
    }
}

impl ConfigDiagnostics {
    pub fn collect(home: &Path) -> Self {
        let mut out = Self::default();
        let mut seen = BTreeSet::new();

        if let Ok(registry) = HarnessRegistry::load(home) {
            for spec in registry.all() {
                let Some(hook) = &spec.hooks else {
                    continue;
                };
                let path = home.join(&hook.config_path);
                inspect_hook_file(&spec.id, &spec.label, &path, &mut seen, &mut out);
            }
        }

        // Check XDG-style locations under `home/.config` across built-in harnesses.
        let xdg_default = home.join(".config");
        for &(harness, label, rel) in XDG_HOOK_PATHS {
            inspect_hook_file(harness, label, &xdg_default.join(rel), &mut seen, &mut out);
        }

        // Only inspect environment-overridden directories for the active home so
        // isolated `--home` / test directories never leak host configuration.
        if is_active_home(home) {
            if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|v| !v.is_empty()) {
                let base = PathBuf::from(dir);
                for file in ["settings.json", "settings.local.json"] {
                    inspect_hook_file(
                        "claude",
                        "Claude Code",
                        &base.join(file),
                        &mut seen,
                        &mut out,
                    );
                }
            }
            if let Some(dir) = std::env::var_os("CODEX_HOME").filter(|v| !v.is_empty()) {
                let path = PathBuf::from(dir).join("hooks.json");
                inspect_hook_file("codex", "Codex", &path, &mut seen, &mut out);
            }
            if let Some(dir) = std::env::var_os("PI_CODING_AGENT_DIR").filter(|v| !v.is_empty()) {
                let path = PathBuf::from(dir).join("extensions/gentrail-local-user.js");
                inspect_hook_file("pi", "pi", &path, &mut seen, &mut out);
            }
            if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
                let base = PathBuf::from(dir);
                for &(harness, label, rel) in XDG_HOOK_PATHS {
                    inspect_hook_file(harness, label, &base.join(rel), &mut seen, &mut out);
                }
            }
        }

        let mut seen_instructions = BTreeSet::new();
        for rel in INSTRUCTION_PATHS {
            let path = home.join(rel);
            if path.is_file() {
                let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                if seen_instructions.insert(key) {
                    out.instruction_files.push(path.display().to_string());
                }
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // Integration: verifies read-only hook anomaly detection across default and XDG locations and instruction file discovery.
    #[test]
    fn detects_temp_debug_hooks_across_default_and_xdg_locations()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let home = dir.path();
        fs::create_dir_all(home.join(".claude"))?;
        fs::write(
            home.join(".claude/settings.json"),
            r#"{"hooks":{"PreToolUse":[{"command":"/tmp/gt-preview/target/debug/gentrail hook"}]}}"#,
        )?;
        fs::create_dir_all(home.join(".config/claude"))?;
        fs::write(
            home.join(".config/claude/settings.json"),
            r#"{"hooks":{"PreToolUse":[{"command":"/tmp/gt-xdg/target/debug/gentrail hook"}]}}"#,
        )?;
        fs::create_dir_all(home.join(".config/pi/extensions"))?;
        fs::write(
            home.join(".config/pi/extensions/gentrail-local-user.js"),
            "const bin = '/tmp/preview/target/debug/gentrail';",
        )?;
        fs::write(home.join(".claude/CLAUDE.md"), "# Rules\n")?;
        fs::write(home.join(".config/claude/CLAUDE.md"), "# XDG Rules\n")?;

        let diag = ConfigDiagnostics::collect(home);
        assert!(diag.hook_anomalies.iter().any(|a| a.harness == "claude"
            && a.path.ends_with(".claude/settings.json")
            && a.code == "hook_temp_path"));
        assert!(diag.hook_anomalies.iter().any(|a| a.harness == "claude"
            && a.path.ends_with(".config/claude/settings.json")
            && a.code == "hook_debug_binary"));
        assert!(diag.hook_anomalies.iter().any(|a| {
            a.harness == "pi"
                && a.path
                    .ends_with(".config/pi/extensions/gentrail-local-user.js")
                && a.code == "hook_temp_path"
        }));
        assert!(
            diag.instruction_files
                .iter()
                .any(|p| p.ends_with(".claude/CLAUDE.md"))
        );
        assert!(
            diag.instruction_files
                .iter()
                .any(|p| p.ends_with(".config/claude/CLAUDE.md"))
        );
        Ok(())
    }
}
