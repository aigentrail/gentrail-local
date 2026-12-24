//! Read-only environment, session, hook, instruction, and SaaS health checks
//! shared by `gentrail doctor` (CLI / agent) and the TUI `3 Control` view.

use crate::diagnostics::ConfigDiagnostics;
use crate::fix::Agent;
use crate::harness::HarnessRegistry;
use crate::saas::{self, Connection};
use crate::scan;
use crate::scope::Scope;
use serde::Serialize;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorCheck {
    pub id: &'static str,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_command: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorReport {
    pub status: CheckStatus,
    pub version: &'static str,
    pub checks: Vec<DoctorCheck>,
    pub diagnostics: ConfigDiagnostics,
}

impl DoctorReport {
    pub fn render_text(&self) -> String {
        let mut out = format!("Gentrail Doctor (v{})\n", self.version);
        for c in &self.checks {
            let badge = match c.status {
                CheckStatus::Ok => "[OK]  ",
                CheckStatus::Warn => "[WARN]",
                CheckStatus::Error => "[ERR] ",
            };
            out.push_str(&format!("{badge} {}: {}\n", c.id, c.summary));
            if let Some(fix) = &c.fix_command {
                out.push_str(&format!("       fix: {fix}\n"));
            }
        }
        out
    }
}

/// Run read-only health checks for `home` and `scope`. Makes zero network calls
/// unless `online` is true.
pub fn run(home: &Path, scope: &Scope, online: bool) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Binary & PATH check.
    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    let on_path = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join("gentrail").is_file()))
        .unwrap_or(false);
    checks.push(DoctorCheck {
        id: "binary",
        status: if on_path {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        summary: if on_path {
            format!("gentrail {} at {exe} (on PATH)", env!("CARGO_PKG_VERSION"))
        } else {
            format!(
                "gentrail {} at {exe} (not on PATH)",
                env!("CARGO_PKG_VERSION")
            )
        },
        fix_command: (!on_path).then(|| "export PATH=\"$HOME/.local/bin:$PATH\"".to_owned()),
    });

    // 2. Harnesses & session coverage check (read-only).
    let registry_count = HarnessRegistry::load(home)
        .map(|r| r.all().count())
        .unwrap_or(0);
    let end = scan::window_end(None).unwrap_or_default();
    match scan::scan_scoped(home, end, scope) {
        Ok(report) => {
            let files = report.coverage.files;
            let skipped = report.coverage.unreadable_entries + report.coverage.unsupported_files;
            let (status, summary, fix_command) = if skipped > 0 {
                (
                    CheckStatus::Warn,
                    format!(
                        "{files} session file(s) scanned across {registry_count} configured harnesses, {skipped} skipped (corrupt or oversized)"
                    ),
                    Some("gentrail scan --scope user --json".to_owned()),
                )
            } else if files == 0 {
                (
                    CheckStatus::Warn,
                    format!(
                        "0 session files found in this scope ({registry_count} harnesses configured)"
                    ),
                    Some("gentrail scan --scope user".to_owned()),
                )
            } else {
                (
                    CheckStatus::Ok,
                    format!(
                        "{files} session file(s) readable across {registry_count} configured harnesses"
                    ),
                    None,
                )
            };
            checks.push(DoctorCheck {
                id: "sessions",
                status,
                summary,
                fix_command,
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "sessions",
                status: CheckStatus::Error,
                summary: format!("session scan failed: {err}"),
                fix_command: Some("gentrail scan --scope user --json".to_owned()),
            });
        }
    }

    // 3. Hook & configuration diagnostics (read-only).
    let diag = ConfigDiagnostics::collect(home);
    if diag.hook_anomalies.is_empty() {
        checks.push(DoctorCheck {
            id: "hooks",
            status: CheckStatus::Ok,
            summary: "no stale, temporary, or broken hook commands detected".to_owned(),
            fix_command: None,
        });
    } else {
        let count = diag.hook_anomalies.len();
        checks.push(DoctorCheck {
            id: "hooks",
            status: CheckStatus::Warn,
            summary: format!(
                "{count} hook anomaly(ies) detected (stale /tmp, debug binary, or missing target)"
            ),
            fix_command: Some("gentrail hooks status --scope user".to_owned()),
        });
    }

    // Agent-specific directories apply only to the person's own home.
    let native = std::env::var_os("HOME").as_deref() == Some(home.as_os_str());
    for upgrade in crate::hooks::upgrades(home, scope, !native) {
        checks.push(DoctorCheck {
            id: "live_reporting",
            status: CheckStatus::Warn,
            summary: upgrade.warning,
            fix_command: Some(upgrade.fix_command),
        });
    }

    // 4. Instruction files check.
    let instr_count = diag.instruction_files.len();
    checks.push(DoctorCheck {
        id: "instructions",
        status: CheckStatus::Ok,
        summary: format!(
            "{instr_count} instruction file(s) discovered (AGENTS.md / CLAUDE.md / GEMINI.md)"
        ),
        fix_command: None,
    });

    // 5. SaaS connection check (offline by default) tracked via BitSet64.
    let mut connected_mask = crate::structures::BitSet64::EMPTY;
    let mut saas_err: Option<String> = None;
    for (idx, agent) in Agent::ALL.iter().copied().enumerate() {
        if let Ok(Some(conn)) = Connection::load(home, agent) {
            connected_mask.set(idx);
            if online && let Err(e) = saas::verify_access(&conn) {
                saas_err = Some(format!("{}: {e}", agent.name()));
            }
        }
    }
    let connected: Vec<&str> = Agent::ALL
        .iter()
        .enumerate()
        .filter(|(idx, _)| connected_mask.contains(*idx))
        .map(|(_, a)| a.name())
        .collect();
    let saas_check = if let Some(err) = saas_err {
        DoctorCheck {
            id: "saas",
            status: CheckStatus::Error,
            summary: format!("SaaS access check failed ({err})"),
            fix_command: Some("gentrail saas login".to_owned()),
        }
    } else if connected_mask.is_empty() {
        DoctorCheck {
            id: "saas",
            status: CheckStatus::Ok,
            summary: "local-only mode (no SaaS connection configured)".to_owned(),
            fix_command: None,
        }
    } else {
        let suffix = if online {
            " (verified online)"
        } else {
            " (offline check)"
        };
        DoctorCheck {
            id: "saas",
            status: CheckStatus::Ok,
            summary: format!("connected for {}{suffix}", connected.join(", ")),
            fix_command: None,
        }
    };
    checks.push(saas_check);

    let status = if checks.iter().any(|c| c.status == CheckStatus::Error) {
        CheckStatus::Error
    } else if checks.iter().any(|c| c.status == CheckStatus::Warn) {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };

    DoctorReport {
        status,
        version: env!("CARGO_PKG_VERSION"),
        checks,
        diagnostics: diag,
    }
}
