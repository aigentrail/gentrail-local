//! Read-only environment, session, hook, instruction, and SaaS health checks
//! shared by `gentrail doctor` (CLI / agent) and the TUI `3 Control` view.

use crate::diagnostics::ConfigDiagnostics;
use crate::fix::Agent;
use crate::harness::HarnessRegistry;
use crate::hooks;
use crate::saas::{self, Connection};
use crate::scan;
use crate::scope::{Mode, Scope};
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

/// The command that shows whether live reporting and enforcement are on.
pub fn command(scope: &Scope, home: Option<&Path>) -> String {
    let mut command = String::from("gentrail doctor --online");
    if *scope != Scope::User {
        command.push_str(&format!(" --scope {}", scope.name()));
    }
    if let Some(home) = home.and_then(|home| hooks::quote(home).ok()) {
        command.push_str(&format!(" --home {home}"));
    }
    command
}

/// Saved credentials alone report and enforce nothing, so say for each connected
/// agent what its installed hook does. `hooks::upgrades` covers hooks that work
/// but cannot report.
fn live_reporting(home: &Path, scope: &Scope, explicit_home: bool) -> Vec<DoctorCheck> {
    let hook_home = explicit_home.then_some(home);
    let mut scopes = vec![scope];
    if *scope != Scope::User {
        scopes.push(&Scope::User);
    }
    let places = scopes.iter().map(|scope| scope.name());
    let places = places.collect::<Vec<_>>().join(" or ");
    let mut checks = Vec::new();
    for agent in hooks::Agent::ALL {
        if !Connection::saved(home, agent.name()) {
            continue;
        }
        let label = agent.label();
        let rows: Vec<_> = scopes
            .iter()
            .filter_map(|scope| hooks::status(agent, scope, hook_home))
            .collect();
        for row in rows.iter().filter(|row| row.saas && !row.outdated) {
            let enforcement = match row.mode {
                Some(Mode::Enforce) => "on",
                _ => "off (observe mode)",
            };
            checks.push(DoctorCheck {
                id: "live_reporting",
                status: CheckStatus::Ok,
                summary: format!(
                    "{label}: live reporting is on and enforcement is {enforcement} in the {} hook. Just installed? {}",
                    row.scope,
                    hooks::reload_step(agent)
                ),
                fix_command: None,
            });
        }
        if rows.iter().any(|row| row.state == hooks::State::Configured) {
            continue;
        }
        let mut options = format!("--agent {}", agent.name());
        if *scope != Scope::User {
            options.push_str(&format!(" --scope {}", scope.name()));
        }
        let explicit = hook_home.and_then(|home| hooks::quote(home).ok());
        let explicit = explicit.map_or_else(String::new, |home| format!(" --home {home}"));
        let absent =
            rows.len() == scopes.len() && rows.iter().all(|row| row.state == hooks::State::Absent);
        let (summary, fix) = if absent {
            (
                format!(
                    "{label} is connected, but it has no {places} hook. Live reporting and enforcement are off. The fix command turns on reporting. Use --mode enforce to enforce policies too."
                ),
                format!("gentrail setup {options} --mode observe --import no{explicit}"),
            )
        } else {
            (
                format!(
                    "{label} is connected, but its {places} hook settings were edited or cannot be read. Live reporting and enforcement cannot be confirmed."
                ),
                format!("gentrail hooks status {options}{explicit}"),
            )
        };
        checks.push(DoctorCheck {
            id: "live_reporting",
            status: CheckStatus::Warn,
            summary,
            fix_command: Some(fix),
        });
    }
    checks
}

fn saas_check(home: &Path, online: bool) -> DoctorCheck {
    let mut connected = Vec::new();
    let mut problems = Vec::new();
    let mut fix_command = None;
    for agent in Agent::ALL {
        let (origin, problem) = match Connection::load(home, agent) {
            Ok(None) => continue,
            Ok(Some(conn)) => {
                connected.push(agent.name());
                let checked = if online {
                    saas::verify_access(&conn).and_then(|()| saas::live::verify_reporting(&conn))
                } else {
                    Ok(())
                };
                let origin = conn.endpoint.trim_end_matches("/api/v1/decide").to_owned();
                (Some(origin), checked.err())
            }
            Err(error) => (None, Some(error)),
        };
        let Some(problem) = problem else { continue };
        // Signing in again cannot help when the server did not answer.
        if !problem.contains("check failed: ") {
            let url = origin.map_or_else(String::new, |origin| format!(" --url {origin}"));
            fix_command.get_or_insert(format!("gentrail saas login --agent {}{url}", agent.name()));
        }
        problems.push(format!("{}: {problem}", agent.name()));
    }
    let (status, summary) = if !problems.is_empty() {
        (
            CheckStatus::Error,
            format!("SaaS access check failed ({})", problems.join(". ")),
        )
    } else if connected.is_empty() {
        (
            CheckStatus::Ok,
            "local-only mode (no SaaS connection configured)".to_owned(),
        )
    } else {
        let suffix = if online {
            "verified online: the server accepts policy checks and live reports"
        } else {
            "offline check, add --online to ask the server"
        };
        (
            CheckStatus::Ok,
            format!("connected for {} ({suffix})", connected.join(", ")),
        )
    };
    DoctorCheck {
        id: "saas",
        status,
        summary,
        fix_command,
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
    let native = hooks::user_home().as_deref() == Some(home);
    for upgrade in hooks::upgrades(home, scope, !native) {
        checks.push(DoctorCheck {
            id: "live_reporting",
            status: CheckStatus::Warn,
            summary: upgrade.warning,
            fix_command: Some(upgrade.fix_command),
        });
    }
    checks.extend(live_reporting(home, scope, !native));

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

    // 5. SaaS connection check (offline by default).
    checks.push(saas_check(home, online));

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
