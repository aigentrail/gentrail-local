//! Read-only environment, session, hook, instruction, and SaaS health checks
//! shared by `gentrail doctor` (CLI / agent) and the TUI `3 Control` view.

use crate::fix::Agent;
use crate::guard::{self, Health};
use crate::hooks;
use crate::session_guard;
use engine::diagnostics::ConfigDiagnostics;
use engine::harness::HarnessRegistry;
use engine::report::{Report, Source};
use engine::scan;
use engine::scope::{Mode, Scope};
use saas::saas::{Connection, guard_controls, live, verify_access};
use serde::Serialize;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    /// A fact about the setup that is a normal choice either way.
    Info,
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
                CheckStatus::Info => "[INFO]",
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
            let mode = match row.mode {
                Some(Mode::Enforce) => {
                    "in enforce mode, so it applies your policies if you have any"
                }
                _ => "in observe mode, so it does not enforce policies",
            };
            checks.push(DoctorCheck {
                id: "live_reporting",
                status: CheckStatus::Ok,
                summary: format!(
                    "{label}: live reporting is on. The {} hook is {mode}. Just installed? {}",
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

/// The controls of each connected workspace, from the settings its hook saved.
/// Only an online check asks the server.
fn guard_controls(
    home: &Path,
    scope: &Scope,
    explicit_home: bool,
    online: bool,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    for agent in hooks::Agent::ALL {
        let Ok(connected) = Agent::parse(agent.name()) else {
            continue;
        };
        if !Connection::saved(home, agent.name()) {
            continue;
        }
        let Ok(Some(conn)) = Connection::load(home, connected) else {
            continue;
        };
        let Some(controls) = guard_controls::summary(home, &conn, online) else {
            continue;
        };
        let hook_home = explicit_home.then_some(home);
        let mut rows: Vec<_> = hooks::status(agent, scope, hook_home).into_iter().collect();
        if *scope != Scope::User {
            rows.extend(hooks::status(agent, &Scope::User, hook_home));
        }
        let live: Vec<_> = rows
            .iter()
            .filter(|row| row.saas && row.state == hooks::State::Configured)
            .collect();
        let enforcing = live.iter().any(|row| row.mode == Some(Mode::Enforce));
        let current = live.iter().any(|row| row.sees_task_end());
        checks.push(describe_controls(
            agent,
            &controls,
            !live.is_empty(),
            enforcing,
            current,
        ));
    }
    checks
}

/// What the workspace has on, and for each whether this machine applies it.
fn describe_controls(
    agent: hooks::Agent,
    controls: &guard_controls::Summary,
    connected: bool,
    enforcing: bool,
    current: bool,
) -> DoctorCheck {
    let mode = |enforce: bool| if enforce { "enforce" } else { "watch" };
    let mut applied = true;
    let mut apply = |reason: Option<&str>| match reason {
        None => "applied here".to_owned(),
        Some(reason) => {
            applied = false;
            format!("not applied here: {reason}")
        }
    };
    let hook = if !connected {
        Some("no connected hook")
    } else if !enforcing {
        Some("the hook is in observe mode")
    } else {
        None
    };
    let mut parts = Vec::new();
    if let Some((enforce, max)) = controls.repeat {
        parts.push(format!(
            "stop after {max} identical calls ({}, {})",
            mode(enforce),
            apply(hook)
        ));
    }
    if let Some(enforce) = controls.failing {
        let reason = if guard_controls::reports_failures(agent.name()) {
            hook
        } else {
            Some("this agent doesn't say when a call failed")
        };
        parts.push(format!(
            "pause a failing tool ({}, {})",
            mode(enforce),
            apply(reason)
        ));
    }
    if let Some((enforce, usd)) = controls.task_alert {
        let reason = match agent {
            hooks::Agent::Claude | hooks::Agent::Codex if !connected => Some("no connected hook"),
            hooks::Agent::Claude | hooks::Agent::Codex if !current => {
                Some("the hook is from an earlier version")
            }
            hooks::Agent::Claude | hooks::Agent::Codex => None,
            _ => Some("this agent's hook doesn't say when a task ends"),
        };
        parts.push(format!(
            "alert when a task costs over ${usd} ({}, {})",
            mode(enforce),
            apply(reason)
        ));
    }
    DoctorCheck {
        id: "guard_controls",
        status: if applied {
            CheckStatus::Ok
        } else {
            CheckStatus::Info
        },
        summary: format!("{}: {}.", agent.label(), parts.join("; ")),
        fix_command: None,
    }
}

/// The mode of each rule hook that has no account to report to. Connected
/// agents have it in their `live_reporting` line.
fn hook_modes(home: &Path, scope: &Scope, explicit_home: bool) -> Vec<DoctorCheck> {
    let mut scopes = vec![scope];
    if *scope != Scope::User {
        scopes.push(&Scope::User);
    }
    let mut checks = Vec::new();
    for agent in hooks::Agent::ALL {
        if Connection::saved(home, agent.name()) {
            continue;
        }
        for scope in &scopes {
            let Some(row) = hooks::status(agent, scope, explicit_home.then_some(home)) else {
                continue;
            };
            if row.state != hooks::State::Configured {
                continue;
            }
            let mode = match row.mode {
                Some(Mode::Enforce) => {
                    "in enforce mode, so it applies your local rules if you have any"
                }
                Some(Mode::Observe) => "in observe mode, so it does not enforce rules",
                None => continue,
            };
            checks.push(DoctorCheck {
                id: "hook_mode",
                status: CheckStatus::Info,
                summary: format!("{}: the {} hook is {mode}.", agent.label(), row.scope),
                fix_command: None,
            });
        }
    }
    checks
}

/// Counts the rules on this machine. An unreadable file is never counted as empty.
fn local_rules(home: &Path, scope: &Scope, explicit_home: bool) -> DoctorCheck {
    let name = scope.name();
    let list = || {
        let explicit = explicit_home.then(|| hooks::quote(home).ok()).flatten();
        let explicit = explicit.map_or_else(String::new, |home| format!(" --home {home}"));
        Some(format!("gentrail rules list --scope {name}{explicit}"))
    };
    let (status, summary, fix_command) = match session_guard::list_rules(home, scope) {
        Ok((_, rules)) => {
            let unread = rules
                .iter()
                .filter(|rule| rule.enabled && rule.error.is_some())
                .count();
            let disabled = rules.iter().filter(|rule| !rule.enabled).count();
            let enabled = rules.len() - disabled - unread;
            let count = match (enabled, disabled) {
                (0, 0) => "none".to_owned(),
                (0, _) => format!("none enabled ({disabled} disabled)"),
                (_, 0) => format!("{enabled} enabled"),
                _ => format!("{enabled} enabled ({disabled} disabled)"),
            };
            let (status, unread, fix_command) = match unread {
                0 => (CheckStatus::Info, String::new(), None),
                _ => (
                    CheckStatus::Warn,
                    format!(" Skipped because they can't be read: {unread}."),
                    list(),
                ),
            };
            (
                status,
                format!(
                    "Local rules: {count} in the {name} scope.{unread} Policies from the web app aren't listed here."
                ),
                fix_command,
            )
        }
        Err(error) => (
            CheckStatus::Warn,
            format!("Local rules: could not read the {name} rules file ({error})."),
            list(),
        ),
    };
    DoctorCheck {
        id: "local_rules",
        status,
        summary,
        fix_command,
    }
}

/// Sensitive-data protection hooks are user-wide and work with or without rules.
fn protection(home: &Path, explicit_home: bool) -> Vec<DoctorCheck> {
    let hook_home = explicit_home.then_some(home);
    let explicit = hook_home.and_then(|home| hooks::quote(home).ok());
    let explicit = explicit.map_or_else(String::new, |home| format!(" --home {home}"));
    hooks::Agent::ALL
        .into_iter()
        .map(|agent| {
            let on = |mode: &str| (CheckStatus::Info, format!("is on ({mode} mode)"), None);
            let verify = format!("gentrail verify --agent {}{explicit}", agent.name());
            let (status, state, fix_command) = match guard::health(agent, hook_home) {
                Ok(Health::Off) => (CheckStatus::Info, "is off".to_owned(), None),
                Ok(Health::Block) => on("block"),
                Ok(Health::Ask) => on("ask"),
                Ok(Health::Warn) => on("warn"),
                Ok(Health::Redact) => on("redact"),
                Ok(Health::Tokenize) => on("tokenize"),
                Ok(Health::Legacy) => (
                    CheckStatus::Info,
                    "is set up with an older hook".to_owned(),
                    None,
                ),
                Ok(Health::Stale) => (
                    CheckStatus::Warn,
                    "points to another gentrail executable and may not run".to_owned(),
                    Some(format!(
                        "gentrail verify --repair --agent {}{explicit}",
                        agent.name()
                    )),
                ),
                Ok(Health::Review) => (
                    CheckStatus::Warn,
                    "has a changed or disabled hook and cannot be confirmed".to_owned(),
                    Some(verify),
                ),
                Err(_) => (
                    CheckStatus::Warn,
                    "could not be checked".to_owned(),
                    Some(verify),
                ),
            };
            DoctorCheck {
                id: "protection",
                status,
                summary: format!("{}: sensitive-data protection {state}.", agent.label()),
                fix_command,
            }
        })
        .collect()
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
                    verify_access(&conn).and_then(|()| live::verify_reporting(&conn))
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

/// Says how many session files of `scope` a scan can read. Files of other
/// folders are neither readable nor broken, so they have their own count.
fn sessions(report: &Report, scope: &Scope, registry_count: usize) -> DoctorCheck {
    let coverage = &report.coverage;
    // Antigravity doesn't record a folder, so a narrower scope reads none of its files.
    let no_folder = match scope {
        Scope::User => 0,
        Scope::Repo(_) | Scope::Dir(_) => report
            .by_agent
            .get(&Source::Agy)
            .map_or(0, |agent| agent.coverage.unsupported_files),
    };
    let elsewhere = coverage.outside_scope_files;
    let files = coverage.files.saturating_sub(elsewhere + no_folder);
    let skipped =
        coverage.unreadable_entries + coverage.unsupported_files.saturating_sub(no_folder);
    let mut others = Vec::new();
    if elsewhere > 0 {
        others.push(format!("{elsewhere} from other folders"));
    }
    if no_folder > 0 {
        others.push(format!(
            "{no_folder} from Antigravity, which records no folder"
        ));
    }
    let others = if others.is_empty() {
        String::new()
    } else {
        format!(". Not in this scope: {}", others.join("; "))
    };
    let (status, summary, fix_command) = if skipped > 0 {
        let why = match scope {
            Scope::User => "corrupt or oversized",
            Scope::Repo(_) | Scope::Dir(_) => "corrupt, oversized or without a folder",
        };
        (
            CheckStatus::Warn,
            format!(
                "{files} session file(s) scanned across {registry_count} configured harnesses, {skipped} skipped ({why}){others}"
            ),
            Some("gentrail scan --scope user --json".to_owned()),
        )
    } else if files > 0 {
        (
            CheckStatus::Ok,
            format!(
                "{files} session file(s) readable across {registry_count} configured harnesses{others}"
            ),
            None,
        )
    } else if others.is_empty() {
        (
            CheckStatus::Warn,
            format!("0 session files found in this scope ({registry_count} harnesses configured)"),
            Some("gentrail scan --scope user".to_owned()),
        )
    } else {
        // A folder that no agent has worked in yet is not a fault.
        (
            CheckStatus::Info,
            format!("0 session files found in this scope{others}"),
            None,
        )
    };
    DoctorCheck {
        id: "sessions",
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
            format!("gentrail {} at {exe} (on PATH)", engine::VERSION)
        } else {
            format!("gentrail {} at {exe} (not on PATH)", engine::VERSION)
        },
        fix_command: (!on_path).then(|| "export PATH=\"$HOME/.local/bin:$PATH\"".to_owned()),
    });

    // 2. Harnesses & session coverage check (read-only).
    let registry_count = HarnessRegistry::load(home)
        .map(|r| r.all().count())
        .unwrap_or(0);
    let end = scan::window_end(None).unwrap_or_default();
    match scan::scan_scoped(home, end, scope) {
        Ok(report) => checks.push(sessions(&report, scope, registry_count)),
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
        let mut locations = Vec::new();
        for anomaly in &diag.hook_anomalies {
            let entry = format!("{} ({})", anomaly.harness, anomaly.path);
            if !locations.contains(&entry) {
                locations.push(entry);
            }
        }
        checks.push(DoctorCheck {
            id: "hooks",
            status: CheckStatus::Warn,
            summary: format!(
                "{count} hook anomaly(ies) detected in {}",
                locations.join(", ")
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
    checks.extend(hook_modes(home, scope, !native));
    checks.push(local_rules(home, scope, !native));
    checks.extend(protection(home, !native));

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
    checks.extend(guard_controls(home, scope, !native, online));

    let status = if checks.iter().any(|c| c.status == CheckStatus::Error) {
        CheckStatus::Error
    } else if checks.iter().any(|c| c.status == CheckStatus::Warn) {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };

    DoctorReport {
        status,
        version: engine::VERSION,
        checks,
        diagnostics: diag,
    }
}
