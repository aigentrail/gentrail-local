use super::{
    HarnessesAction, INPUT_BYTES_MAX, PiiAction, PlanLimitsAction, RuleInput, RulesAction,
    read_file, read_json, scan_inputs, write_json, write_output, write_text,
};
use crate::tokenize;
use gentrail_local::{
    cel::{Condition, Matcher},
    fix, harness, hook, hooks, pii, presidio,
    saas::plan_limits,
    scope::{Mode, Scope},
    session_guard, status_line,
};
use serde::Serialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Serialize)]
struct HookRow {
    #[serde(flatten)]
    status: hooks::Status,
    #[serde(flatten)]
    upgrade: Option<hooks::Upgrade>,
}

pub(crate) fn run_rules(action: RulesAction) -> Result<(), String> {
    match action {
        RulesAction::InstallPack {
            pack,
            action,
            scope,
            json,
            home,
        } => {
            let (home, _) = scan_inputs(home, None)?;
            let report = session_guard::install_pack(&home, &scope, pack, action)?;
            if json {
                write_json(&report)?;
            } else {
                let mut out = format!(
                    "Installed '{}' rule pack in {} ({} total rule(s)).\n",
                    report.pack, report.path, report.total_rules
                );
                if !report.installed.is_empty() {
                    out.push_str(&format!("  added: {}\n", report.installed.join(", ")));
                }
                if !report.updated.is_empty() {
                    out.push_str(&format!("  updated: {}\n", report.updated.join(", ")));
                }
                out.push_str(
                    "Ensure enforce hooks are active with `gentrail hooks install --mode enforce` or `gentrail setup`.\n",
                );
                write_output(out.as_bytes())?;
            }
        }
        RulesAction::RemovePack {
            pack,
            scope,
            json,
            home,
        } => {
            let (home, _) = scan_inputs(home, None)?;
            let report = session_guard::remove_pack(&home, &scope, pack)?;
            if json {
                write_json(&report)?;
            } else if report.removed.is_empty() {
                write_text!(
                    "No '{}' pack rules found in {}.\n",
                    report.pack,
                    report.path
                )?;
            } else {
                write_text!(
                    "Removed {} rule(s) from {} ({} remaining): {}\n",
                    report.removed.len(),
                    report.path,
                    report.total_rules,
                    report.removed.join(", ")
                )?;
            }
        }
        RulesAction::List { scope, json, home } => {
            let (home, _) = scan_inputs(home, None)?;
            let (path, rules) = session_guard::list_rules(&home, &scope).map_err(|error| {
                let path = session_guard::rules_path(&home, &scope);
                format!(
                    "cannot read {}: {error}. No local rule is applied until it is fixed",
                    path.display()
                )
            })?;
            if json {
                write_json(&serde_json::json!({
                    "path": path.display().to_string(),
                    "scope": scope.name(),
                    "rules": rules,
                }))?;
            } else if rules.is_empty() {
                write_text!("No local rules configured in {}.\n", path.display())?;
            } else {
                let mut out = format!("Local rules in {} ({}):\n", path.display(), rules.len());
                for (index, rule) in rules.into_iter().enumerate() {
                    if let Some(error) = rule.error {
                        let name = match rule.name.as_str() {
                            "" => format!("rule {}", index + 1),
                            name => name.to_owned(),
                        };
                        out.push_str(&format!("- [skipped] {name}: can't be read ({error})\n"));
                        continue;
                    }
                    let status = if rule.enabled { "enabled" } else { "disabled" };
                    let cel = rule
                        .condition
                        .get("cel")
                        .and_then(Value::as_str)
                        .unwrap_or("<structured>");
                    out.push_str(&format!(
                        "- [{} · {}] {}  ({})\n",
                        rule.action, status, rule.name, cel
                    ));
                }
                write_output(out.as_bytes())?;
            }
        }
    }
    Ok(())
}

pub(crate) fn run_harnesses(action: HarnessesAction) -> Result<(), String> {
    match action {
        HarnessesAction::List { json, home } => {
            let (home, _) = scan_inputs(home, None)?;
            let registry = harness::HarnessRegistry::load(&home)?;
            let specs: Vec<_> = registry.all().collect();
            if json {
                let summaries: Vec<_> = specs.iter().map(|s| s.summary()).collect();
                write_json(&serde_json::json!({
                    "config_path": home.join(".config/gentrail/harnesses.json").display().to_string(),
                    "harnesses": summaries,
                }))?;
            } else {
                let mut out = String::from("Configured harnesses:\n");
                for spec in specs {
                    let origin = if spec.builtin { "builtin" } else { "custom" };
                    let hook_info = spec
                        .hooks
                        .as_ref()
                        .map(|h| format!("{} ({})", h.config_path, h.event_key))
                        .unwrap_or_else(|| "none".to_owned());
                    out.push_str(&format!(
                        "- {} [{}] ({})  roots: {}  hook: {}\n",
                        spec.id,
                        origin,
                        spec.label,
                        spec.sessions.roots.join(", "),
                        hook_info
                    ));
                }
                out.push_str(
                    "Add custom harnesses in ~/.config/gentrail/harnesses.json (run `gentrail harnesses schema` for a template).\n",
                );
                write_output(out.as_bytes())?;
            }
        }
        HarnessesAction::Schema => {
            write_json(&harness::HarnessRegistry::schema_document())?;
        }
        HarnessesAction::InstallHook { id, mode, home } => {
            let (home, _) = scan_inputs(home, None)?;
            let registry = harness::HarnessRegistry::load(&home)?;
            let spec = registry.get(&id).ok_or_else(|| {
                format!("unknown harness '{id}' (check `gentrail harnesses list`)")
            })?;
            if spec.builtin {
                return Err(format!(
                    "'{}' is a built-in harness. Use `gentrail hooks install --agent {} --mode {}` or `gentrail setup --agent {}`.",
                    spec.id,
                    spec.id,
                    mode.name(),
                    spec.id
                ));
            }
            let exe = std::env::current_exe()
                .map_err(|e| format!("resolve gentrail binary path: {e}"))?;
            let target = spec.install_hook(&home, &exe, mode.name())?;
            write_text!(
                "Installed {} ({}) hook for '{}' at {}.\n",
                spec.label,
                mode.name(),
                spec.id,
                target.display()
            )?;
        }
    }
    Ok(())
}

pub(crate) fn run_hooks(
    action: hooks::Action,
    selection: hooks::Selection,
    scope: Scope,
    mode: Mode,
    home: Option<PathBuf>,
) -> Result<(), String> {
    let rows = hooks::run(action, selection, &scope, mode, home.as_deref())?;
    let account_home = home.clone().or_else(hooks::user_home);
    let rows: Vec<_> = rows
        .into_iter()
        .map(|status| HookRow {
            upgrade: account_home
                .as_deref()
                .and_then(|path| hooks::upgrade(&status, path, home.is_some())),
            status,
        })
        .collect();
    write_json(&rows)
}

pub(crate) fn run_pii(
    action: PiiAction,
    input: Option<PathBuf>,
    presidio: Option<presidio::Client>,
) -> Result<(), String> {
    let bytes = if let Some(path) = input {
        read_file(&path)?
    } else {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(INPUT_BYTES_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read PII input")?;
        if bytes.len() as u64 > INPUT_BYTES_MAX {
            return Err("PII input exceeds one MiB".into());
        }
        bytes
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| "PII input must be UTF-8")?;
    let detector = || match (presidio, hooks::user_home()) {
        (None, Some(home)) => presidio::Client::for_text(&home),
        (explicit, _) => Ok(explicit),
    };
    match action {
        PiiAction::Tokenize(path) => write_output(tokenize::save(text, &path)?.as_bytes()),
        PiiAction::Detokenize(path) => write_output(tokenize::load(text, &path)?.as_bytes()),
        PiiAction::Detect => {
            let findings = match detector()? {
                Some(client) => client.detect(text)?,
                None => pii::detect(text)?,
            };
            write_json(&serde_json::json!({"detected":!findings.is_empty(),"findings":findings}))
        }
        PiiAction::Redact => {
            let output = match detector()? {
                Some(client) => client.redact(text)?,
                None => pii::redact(text)?,
            };
            write_output(output.as_bytes())
        }
    }
}

pub(crate) fn run_hook(
    home: Option<PathBuf>,
    scope: Scope,
    mode: Mode,
    agy: bool,
    agent: Option<fix::Agent>,
) -> Result<ExitCode, String> {
    let home = home.or_else(hooks::user_home);
    // Of the agents that wait for this, only Codex has plan limits in its session file.
    if let (Some(fix::Agent::Codex), Some(home), false) = (agent, &home, agy) {
        let mut event = Vec::new();
        std::io::stdin()
            .take(INPUT_BYTES_MAX + 1)
            .read_to_end(&mut event)
            .map_err(|_| "cannot read hook input")?;
        let outcome = hook::run_for_agent(&scope, Some(home), mode, agent, &mut event.as_slice());
        let answered = answer_hook(outcome);
        plan_limits::after_hook(home, event);
        return answered;
    }
    if agy {
        if agent.is_some_and(|a| a != fix::Agent::Agy) {
            return Err("--agy requires --agent agy".into());
        }
        write_json(&hook::agy_for_agent(
            &scope,
            home.as_deref(),
            mode,
            agent,
            &mut std::io::stdin().lock(),
        ))?;
        return Ok(ExitCode::SUCCESS);
    }
    answer_hook(hook::run_for_agent(
        &scope,
        home.as_deref(),
        mode,
        agent,
        &mut std::io::stdin().lock(),
    ))
}

pub(crate) fn run_status_line(
    action: hooks::Action,
    scope: Scope,
    home: Option<PathBuf>,
    preview: bool,
) -> Result<(), String> {
    let report = status_line::change(action, &scope, home.as_deref(), preview)?;
    let (home, _) = scan_inputs(home, None)?;
    write_output(status_line_text(action, preview, &report, &home).as_bytes())
}

pub(crate) fn run_plan_limits(
    action: PlanLimitsAction,
    home: Option<PathBuf>,
) -> Result<(), String> {
    let explicit = home.is_some();
    let (home, _) = scan_inputs(home, None)?;
    match action {
        PlanLimitsAction::Send(agent) => {
            plan_limits::send(&home, agent, std::io::stdin().lock());
            Ok(())
        }
        PlanLimitsAction::Switch(enabled) => {
            plan_limits::set_enabled(&home, enabled)?;
            write_output(plan_limits_text(&home, explicit).as_bytes())
        }
        PlanLimitsAction::Status => write_output(plan_limits_text(&home, explicit).as_bytes()),
    }
}

pub(crate) fn run_eval(rule: RuleInput, event: PathBuf, mode: Mode) -> Result<ExitCode, String> {
    let matcher = match rule {
        RuleInput::Condition(path) => {
            let condition: Condition = serde_json::from_value(read_json(&path)?)
                .map_err(|_| "invalid rule condition JSON")?;
            Matcher::new(&condition).map_err(|_| "invalid or unsupported rule condition")?
        }
        RuleInput::Expression(expression) => Matcher::from_expression(&expression)
            .map_err(|_| "invalid or unsupported CEL expression")?,
    };
    let event = read_json(&event)?;
    if !event.is_object() {
        return Err("event must be a JSON object".into());
    }
    let matched = matcher
        .matches(&event)
        .map_err(|_| "event exceeds CEL evaluation bounds")?;
    #[derive(Serialize)]
    struct ResultValue {
        matched: bool,
    }
    write_json(&ResultValue { matched })?;
    if mode == Mode::Enforce && matched {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

/// The last step of every connection flow, so that nobody has to guess.
fn answer_hook(outcome: hook::Outcome) -> Result<ExitCode, String> {
    match outcome {
        hook::Outcome::Allow => {}
        hook::Outcome::Block(reason) => {
            writeln!(std::io::stderr().lock(), "gentrail: blocked: {reason}")
                .map_err(|_| "cannot write hook reason")?;
            return Ok(ExitCode::from(2));
        }
        hook::Outcome::Warn(reason) => {
            write_json(&serde_json::json!({"hookSpecificOutput":{
                "hookEventName":"PreToolUse",
                "additionalContext":format!("Gentrail warning: {reason} Review the proposed tool call before proceeding.")
            }}))?;
            let _ = writeln!(std::io::stderr().lock(), "gentrail: warning: {reason}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Only a person can decide to change their status line, so this only says that
/// it is possible.
pub(crate) fn status_line_hint(agent: fix::Agent, home: Option<&Path>) -> &'static str {
    let missing = agent == fix::Agent::Claude
        && status_line::change(hooks::Action::Status, &Scope::User, home, true)
            .is_ok_and(|report| report.state == hooks::State::Absent);
    if missing {
        "Optional: `gentrail status-line install` also shows how much of your Claude Code plan is used, here and on your Gentrail Home.\n"
    } else {
        ""
    }
}

fn status_line_text(
    action: hooks::Action,
    preview: bool,
    report: &status_line::Report,
    home: &Path,
) -> String {
    let file = format!("{} ({} scope)", report.path.display(), report.scope);
    let value = |line: &Option<Value>| match line {
        Some(line) => serde_json::to_string_pretty(line).unwrap_or_default(),
        None => "none".to_owned(),
    };
    if preview && action != hooks::Action::Status {
        return format!(
            "Preview of statusLine in {file}. Nothing was changed.\n\nNow: {}\n\nAfter: {}\n",
            value(&report.before),
            value(&report.after)
        );
    }
    use plan_limits::Delivery;
    let sending = match plan_limits::delivery(home, fix::Agent::Claude) {
        _ if !plan_limits::LIVE => {
            "Nothing is sent, because Gentrail can't do that on Windows yet."
        }
        Delivery::NotConnected => {
            "Nothing is sent, because Claude Code is not connected to Gentrail."
        }
        _ if !plan_limits::enabled(home) => {
            "Nothing is sent, because `gentrail plan-limits off` was used."
        }
        Delivery::NeedsSignIn => {
            "Your Gentrail Home can't show them, because your API key doesn't belong to a person. Connect with `gentrail saas login --agent claude`."
        }
        Delivery::NothingYet => {
            "They are also sent to your own Gentrail Home if you connected with `gentrail saas login`. To stop that, run `gentrail plan-limits off`."
        }
        Delivery::Sent(_) => {
            "They are also sent to your own Gentrail Home. To stop that, run `gentrail plan-limits off`."
        }
    };
    let installed = |state: &str| {
        let earlier = match &report.earlier {
            Some(_) => "Your own status line command still runs, and its output is unchanged.",
            None => {
                "It shows a line such as `5h 42% · week 12%` after the first answer of a session."
            }
        };
        format!(
            "Gentrail's Claude Code status line is {state} in {file}.\n{earlier}\nIt keeps your plan limits for `gentrail scan`. {sending}\n"
        )
    };
    match (action, report.state) {
        (hooks::Action::Install, _) => format!(
            "{}Undo with `gentrail status-line remove`.\n",
            installed("installed")
        ),
        (hooks::Action::Status, hooks::State::Configured) => installed("installed"),
        (hooks::Action::Status, hooks::State::Modified) => {
            format!("Gentrail's Claude Code status line in {file} was edited by hand.\n")
        }
        (hooks::Action::Remove, hooks::State::Configured) => {
            let now = match &report.earlier {
                Some(_) => "Your earlier status line is back.",
                None => "There was no status line before, so there is none now.",
            };
            format!("Removed Gentrail's Claude Code status line from {file}. {now}\n")
        }
        (hooks::Action::Status | hooks::Action::Remove, _) => {
            let other = if report.other {
                " The status line there is not from Gentrail and was not changed."
            } else {
                ""
            };
            format!("Gentrail's Claude Code status line is not installed in {file}.{other}\n")
        }
    }
}

fn plan_limits_text(home: &Path, explicit: bool) -> String {
    use plan_limits::Delivery;
    let sending = plan_limits::LIVE && plan_limits::enabled(home);
    let mut text = if plan_limits::enabled(home) {
        "Plan limits of connected agents are sent to your own Gentrail Home. To stop that, run `gentrail plan-limits off`.\n"
    } else {
        "Plan limits are not sent. To send them again, run `gentrail plan-limits on`.\n"
    }
    .to_owned();
    if !plan_limits::LIVE {
        text.push_str("On Windows, only an import sends them, and not those of Claude Code.\n");
    }
    for agent in plan_limits::AGENTS {
        let delivery = plan_limits::delivery(home, agent);
        let state = match delivery {
            Delivery::NotConnected => "not connected".to_owned(),
            Delivery::NothingYet => "connected, nothing sent yet".to_owned(),
            Delivery::Sent(at) => format!(
                "last sent {}",
                at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            ),
            Delivery::NeedsSignIn => format!(
                "refused, because the API key doesn't belong to a person. Connect with `gentrail saas login --agent {}`",
                agent.name()
            ),
        };
        text.push_str(&format!("  {}: {state}\n", agent.label()));
        if sending && matches!(delivery, Delivery::NothingYet | Delivery::Sent(_)) {
            let missing = missing_limits(agent, delivery, home, explicit)
                .unwrap_or_else(|error| format!("Its settings can't be read: {error}"));
            for line in missing.lines() {
                text.push_str(&format!("    {}\n", line.trim_start()));
            }
        }
    }
    text
}

/// Why an agent that ran may have sent no plan limits, and what to do about it.
/// Empty if nothing is wrong.
fn missing_limits(
    agent: fix::Agent,
    delivery: plan_limits::Delivery,
    home: &Path,
    explicit: bool,
) -> Result<String, String> {
    let hook_home = explicit.then_some(home);
    let option = match hook_home {
        Some(home) => format!(" --home {}", hooks::quote(home)?),
        None => String::new(),
    };
    if agent == fix::Agent::Claude {
        let current = matches!(delivery, plan_limits::Delivery::Sent(at)
            if chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()) - at < chrono::Duration::hours(1));
        if current {
            return Ok(String::new());
        }
        let report = status_line::change(hooks::Action::Status, &Scope::User, hook_home, true)?;
        return Ok(if report.state == hooks::State::Absent {
            format!(
                "Claude Code gives them only to its status line, and your user settings don't have Gentrail's.\nfix: gentrail status-line install{option}"
            )
        } else {
            "Only an interactive session sends them, not `claude -p`.".into()
        });
    }
    let unsent = plan_limits::unsent(home, agent);
    let is_omp = agent == fix::Agent::Omp;
    let agent = hooks::Agent::parse(agent.name())?;
    let row = hooks::run(
        hooks::Action::Status,
        hooks::Selection::One(agent),
        &Scope::User,
        Mode::Observe,
        hook_home,
    )?
    .pop()
    .ok_or("cannot read its hooks")?;
    let recorded = unsent.as_ref().map_or_else(String::new, |unsent| {
        let at = unsent
            .recorded_at
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        format!("It recorded newer limits at {at} that are not sent yet.\n")
    });
    if let Some(upgrade) = hooks::upgrade(&row, home, explicit) {
        return Ok(format!("{recorded}{}", upgrade.render_text()));
    }
    let nothing_sent = delivery == plan_limits::Delivery::NothingYet;
    let reason = match unsent {
        _ if row.state == hooks::State::Modified => format!(
            "Its hook in your user settings was edited by hand. Check it with `gentrail hooks status --agent {}{option}`.",
            agent.name()
        ),
        Some(unsent) if unsent.tried => {
            "The last try to send them failed. The next hook tries again.".into()
        }
        Some(_) if !row.saas => no_user_hook(&option),
        None if !row.saas && nothing_sent => no_user_hook(&option),
        None if nothing_sent && is_omp => {
            "Its own records have none from the last day. It adds them while it runs with a plan of OpenAI, Anthropic, Cursor or Google AI Ultra.".into()
        }
        Some(unsent) if unsent.overdue => {
            let why = if is_omp {
                "The next response in omp sends them. If omp has responded since then, it hasn't loaded the hook."
            } else {
                "If Codex ran after you installed the hooks, its window was closed before you quit it, or it doesn't trust them."
            };
            format!("{why} {}", hooks::reload_step(agent))
        }
        _ => String::new(),
    };
    Ok(format!("{recorded}{reason}"))
}

fn no_user_hook(option: &str) -> String {
    format!(
        "Your user settings have no connected hook for it. `gentrail doctor{option}` says how to add one."
    )
}
