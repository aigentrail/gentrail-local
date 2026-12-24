mod tokenize;

use chrono::{DateTime, Utc};
use gentrail_local::{
    activity, analysis,
    cel::Condition,
    cel::Matcher,
    connect, fix, guard, harness, hook, hooks, legacy, pii, presidio,
    saas::ImportAgent,
    scan,
    scope::{Mode, Scope},
    session_guard, tui, update,
};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let command = std::env::args_os().nth(1);
    match run(std::env::args_os().skip(1)) {
        Ok(status) => status,
        Err(_) if command.as_deref() == Some("hook".as_ref()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(std::io::stderr().lock(), "gentrail: {message}");
            if command.as_deref() == Some("setup".as_ref()) {
                let _ = writeln!(std::io::stderr().lock(), "gentrail setup status: failed");
            }
            ExitCode::from(2)
        }
    }
}

const HELP: &str = "Gentrail local edition. Offline by default. No account or service required.

Usage:
  gentrail setup --agent claude|claude-code|codex|pi|omp|agy|all [--url HTTPS_URL] [--mode observe|enforce] [--scope repo|dir|user] [--import yes|no] [--strip-args] [--login-timeout SECONDS] [--home DIRECTORY]
  gentrail saas login|connect|sync|status|disconnect --agent claude|codex|pi|omp|agy|all [--url HTTPS_URL] [--api-key KEY] [--scope repo|dir|user] [--days N|--all] [--strip-args] [--concurrency N] [--batch-size N] [--no-resume] [--reset-cursor] [--home DIRECTORY]
  gentrail history-import --agent claude|codex|pi|omp|agy|all [--scope repo|dir|user] [--days N|--all] [--dry-run] [--json] [--strip-args] [--concurrency N] [--batch-size N] [--no-resume] [--reset-cursor] [--home DIRECTORY]
  gentrail replay --expression CEL [--home DIRECTORY]
  gentrail feedback [--output FILE] [--scope repo|dir|user] [--home DIRECTORY]
  gentrail backup NEW_FILE [--home DIRECTORY]
  gentrail restore FILE [--home DIRECTORY] [--replace]
  gentrail mcp [--scope repo|dir|user] [--home DIRECTORY]
  gentrail activity [--home DIRECTORY]
  gentrail hooks install --protection --agent claude|agy|pi|omp --ask [--home DIRECTORY]
  gentrail hooks install --protection --agent pi|omp --tokenize [--home DIRECTORY]
  gentrail verify [--agent claude|codex|pi|omp|agy|all] [--home DIRECTORY]
  gentrail verify --repair --agent claude|codex|pi|omp|agy [--home DIRECTORY]
  gentrail hooks install|remove|uninstall|status --protection --agent claude|claude-code|codex|pi|omp|agy [--home DIRECTORY]
  gentrail hooks install|remove|uninstall|status [--agent claude|claude-code|codex|pi|omp|agy|all] [--scope repo|dir|user] [--mode observe|enforce] [--home DIRECTORY]
  gentrail rules install-pack|remove-pack [--pack trust|verification|thrash] [--action block|warn] [--scope repo|dir|user] [--json] [--home DIRECTORY]
  gentrail rules list [--scope repo|dir|user] [--json] [--home DIRECTORY]
  gentrail harnesses list [--json] [--home DIRECTORY]
  gentrail harnesses schema
  gentrail harnesses install-hook --id ID [--mode observe|enforce] [--home DIRECTORY]
  gentrail hook [--scope repo|dir|user] [--mode observe|enforce] [--home DIRECTORY]
  gentrail pii [FILE|-] [--presidio-url LOOPBACK_ORIGIN]
  gentrail redact [FILE|-] [--presidio-url LOOPBACK_ORIGIN]
  gentrail tokenize --map NEW_FILE [FILE|-]
  gentrail detokenize --map FILE [FILE|-]
  gentrail fix [--recommendation ID] [--agent claude|codex|pi|omp|agy] [--dry-run] [--scope repo|dir|user] [--home DIRECTORY] [--as-of RFC3339]
  gentrail scan [--agent claude|claude-code|codex|pi|omp|agy|all] [--scope repo|dir|user] [--mode observe] [--home DIRECTORY] [--as-of RFC3339] [--text|--json] [--recommendations]
  gentrail eval --condition FILE --event FILE [--mode observe|enforce]
  gentrail eval --expression CEL --event FILE [--mode observe|enforce]
  gentrail status [--scope repo|dir|user] [--mode observe|enforce]
  gentrail tui [--scope repo|dir|user] [--mode observe|enforce] [--home DIRECTORY] [--as-of RFC3339] [--theme auto|dark|light]
  gentrail connect [--scope repo|dir|user] [--home DIRECTORY] [--as-of RFC3339] [--output FILE] [--history-target TARGET | --endpoint HTTPS_URL] [--dry-run|--yes]
  gentrail update [--check]
  gentrail --help
  gentrail --version

scan reads the last 30 days of local Claude Code, Codex, pi, omp and Antigravity sessions.
scan shows recommendations and activity in terminals. Pipes default to aggregate JSON.
--recommendations includes ranked suggestions and hashed session references in JSON.
fix --recommendation ID reviews one open suggestion. --dry-run prints the exact prompt without launching an agent.
PII counters cover normalized email, SSNs, cards, IBANs, phones and typed placeholders.
--as-of fixes the exclusive window end for deterministic comparisons.
The TUI defaults to the nearest Git worktree or current directory. Other commands default to user.
Local rules default to observe. Hosted setup installs hooks. It keeps an installed hook's mode, otherwise it enforces.
setup --mode observe reports tool outcomes without enforcing policies.
setup --import yes uploads the last 30 days of activity for this agent and scope.
Use --import no to skip history entirely. Omitting the flag previews locally.
saas login and saas connect save credentials and leave existing hooks unchanged.
eval binds a JSON event object to e. Evaluation errors are non-matches.
Explicit eval --mode enforce exits 1 for a match, 0 for a non-match.
hook reads one tool event from stdin. Errors fail open.
Observe hooks never enforce rules. Enforce: BLOCK exits 2, WARN adds agent context with exit 0.
status reports invocation settings and capabilities without reading transcripts.
With no arguments, interactive stdin/stdout launch the TUI. Otherwise help is printed.
TUI: Home 1-4 actions, 5 Settings, 6 Protection activity, Enter activate, Tab views, arrows select, r scan, q quit. Esc returns from actions, Ctrl-C quits anywhere.
TUI theme defaults to auto: COLORFGBG hint, otherwise dark. Canvas inherits terminal background.
Rule hooks default to observe. Separate --protection hooks block sensitive prompts and tool calls
and withhold matching text results (Claude Bash/Read only). Restart and review hook trust.
--ask requests approval for sensitive tool calls, plus prompts and results in interactive pi and omp.
--tokenize replaces block mode in pi or omp. It masks prompt and result text, not tool arguments.
activity shows seven UTC days of local protection counters. Verification does not count as activity.
pii prints types and byte offsets, never matched values. redact writes masked text, never edits files.
--presidio-url explicitly sends this input to a trusted local Presidio /analyze service (English). Settings → PII detection can also opt scans, text checks and hooks into Presidio.
tokenize uses built-in detection only. Keep the new plaintext map private. detokenize restores exact tokens locally.
Text commands accept UTF-8 stdin or one regular file within one MiB. Supported: normalized email, SSNs, Luhn cards, IBANs, phones, AWS access keys, common secrets and placeholders.
connect --history-target TARGET exports new redacted session summaries locally and advances that target's export cursor after saving.
It cannot upload. --dry-run leaves the export cursor unchanged.
connect saves and prints an aggregate-only JSON summary. Without --endpoint, it stays local.
Upload requires an explicit HTTPS endpoint and confirmation (or --yes). --dry-run never connects.
update explicitly checks aigentrail/gentrail-local releases and installs only a newer binary verified against SHA256SUMS.
update --check and the TUI update action check version metadata only. No automatic update checks.
history-import and saas sync upload redacted gzipped OTLP batches with resumable checkpoints. --strip-args sends metadata only without tool arguments.
Both commands print a report and exit 2 for rejected spans. Missing receipts are reported as unverified.
";

const INPUT_BYTES_MAX: u64 = 1 << 20;

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum ProtectionMode {
    Ask,
    Tokenize,
}

enum Command {
    Help,
    Version,
    Feedback {
        output: PathBuf,
        scope: Scope,
        home: Option<PathBuf>,
        note: Option<String>,
        stdout: bool,
    },
    Doctor {
        scope: Scope,
        home: Option<PathBuf>,
        online: bool,
        json: bool,
    },
    HistoryImport {
        agent: ImportAgent,
        scope: Scope,
        options: gentrail_local::saas::ImportOptions,
        json: bool,
        home: Option<PathBuf>,
    },
    Replay {
        expression: String,
        fault_suite: bool,
        home: Option<PathBuf>,
    },
    Scan {
        home: Option<PathBuf>,
        end: Option<String>,
        scope: Scope,
        selection: Option<hooks::Selection>,
        format: Option<ScanFormat>,
        recommendations: bool,
    },
    Guard {
        agent: hooks::Agent,
        action: hooks::Action,
        home: Option<PathBuf>,
    },
    Backup {
        path: PathBuf,
        home: Option<PathBuf>,
    },
    Restore {
        path: PathBuf,
        home: Option<PathBuf>,
        replace: bool,
    },
    Mcp {
        home: Option<PathBuf>,
        scope: Scope,
    },
    Verify {
        repair: bool,
        selection: Option<hooks::Selection>,
        home: Option<PathBuf>,
    },
    Activity {
        home: Option<PathBuf>,
    },
    ProtectText {
        check: activity::TextCheck,
        home: PathBuf,
    },
    Session {
        mode: ProtectionMode,
        agent: hooks::Agent,
        home: Option<PathBuf>,
    },
    LegacyHook {
        config: Option<PathBuf>,
    },
    GuardEvent {
        agent: Option<hooks::Agent>,
        check: guard::Request,
        home: PathBuf,
    },
    Hooks {
        action: hooks::Action,
        selection: hooks::Selection,
        scope: Scope,
        mode: Mode,
        home: Option<PathBuf>,
    },
    Pii {
        action: PiiAction,
        input: Option<PathBuf>,
        presidio: Option<presidio::Client>,
    },
    Connect {
        home: Option<PathBuf>,
        end: Option<String>,
        scope: Scope,
        options: connect::Options,
        history_target: Option<String>,
    },
    Update {
        check_only: bool,
    },
    Fix {
        home: Option<PathBuf>,
        end: Option<String>,
        scope: Scope,
        agent: Option<fix::Agent>,
        dry_run: bool,
        recommendation: Option<String>,
    },
    Hook {
        agy: bool,
        agent: Option<fix::Agent>,
        home: Option<PathBuf>,
        scope: Scope,
        mode: Mode,
    },
    Evaluate {
        rule: RuleInput,
        event: PathBuf,
        mode: Mode,
    },
    Status {
        scope: Scope,
        mode: Mode,
    },
    Tui {
        home: Option<PathBuf>,
        end: Option<String>,
        scope: Scope,
        mode: Mode,
        theme: tui::Theme,
    },
    Saas(SaasAction),
    Rules(RulesAction),
    Harnesses(HarnessesAction),
    Setup {
        agent: ImportAgent,
        mode: Option<Mode>,
        scope: Scope,
        import: Option<bool>,
        strip_args: bool,
        login_timeout: Option<u64>,
        server: Option<String>,
        home: Option<PathBuf>,
    },
}

enum SaasAction {
    Login {
        agent: fix::Agent,
        server: String,
        home: Option<PathBuf>,
    },
    Connect {
        agent: fix::Agent,
        server: String,
        api_key: String,
        ingest: Option<String>,
        when_unreachable: gentrail_local::saas::WhenUnreachable,
        home: Option<PathBuf>,
    },
    Sync {
        agent: ImportAgent,
        scope: Scope,
        home: Option<PathBuf>,
        end: Option<String>,
        options: gentrail_local::saas::ImportOptions,
    },
    Status {
        agent: Option<fix::Agent>,
        home: Option<PathBuf>,
    },
    Disconnect {
        agent: fix::Agent,
        home: Option<PathBuf>,
    },
}

enum PiiAction {
    Tokenize(PathBuf),
    Detokenize(PathBuf),
    Detect,
    Redact,
}

enum ScanFormat {
    Text,
    Json,
}

#[derive(Serialize)]
struct HookRow {
    #[serde(flatten)]
    status: hooks::Status,
    #[serde(flatten)]
    upgrade: Option<hooks::Upgrade>,
}

enum RuleInput {
    Condition(PathBuf),
    Expression(String),
}

fn run(arguments: impl Iterator<Item = OsString>) -> Result<ExitCode, String> {
    let mut arguments = arguments.peekable();
    let command = if arguments.peek().is_none() && tui::interactive() {
        Command::Tui {
            home: None,
            end: None,
            scope: Scope::tui_default()?,
            mode: Mode::Observe,
            theme: tui::Theme::Auto,
        }
    } else {
        parse(arguments)?
    };
    match command {
        Command::Help => write_output(HELP.as_bytes())?,
        Command::Version => {
            write_output(concat!("gentrail ", env!("CARGO_PKG_VERSION"), "\n").as_bytes())?
        }
        Command::Doctor {
            scope,
            home,
            online,
            json,
        } => {
            let (home, _) = scan_inputs(home, None)?;
            let report = gentrail_local::doctor::run(&home, &scope, online);
            if json {
                write_json(&report)?;
            } else {
                write_output(report.render_text().as_bytes())?;
            }
            if report.status == gentrail_local::doctor::CheckStatus::Error {
                return Err("doctor found one or more errors".to_owned());
            }
        }
        Command::HistoryImport {
            agent,
            scope,
            options,
            json,
            home,
        } => {
            let (home, _) = scan_inputs(home, None)?;
            let show_progress = !json && !options.dry_run && std::io::stderr().is_terminal();
            // A terminal upload error still has a useful partial receipt. Keep
            // numeric acknowledgements separate from the diagnostic on stderr.
            let progress = TerminalImportProgress::new(show_progress);
            let rejected = match agent {
                ImportAgent::One(agent) => {
                    let progress_cb = progress.callback(None);
                    let last = Mutex::new(None);
                    let remember = |p: gentrail_local::saas::ImportProgress| {
                        *last.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
                    };
                    let result = gentrail_local::saas::import_history_in_scope(
                        &home,
                        agent,
                        &options,
                        if json {
                            Some(&remember)
                        } else {
                            progress_cb.as_deref()
                        },
                        std::time::SystemTime::now(),
                        &scope,
                    );
                    progress.finish();
                    let report = match result {
                        Ok(report) => report,
                        Err(error) => {
                            if json
                                && let Some(p) =
                                    last.into_inner().unwrap_or_else(|e| e.into_inner())
                            {
                                write_json(&gentrail_local::saas::InterruptedImport::new(
                                    agent,
                                    p,
                                    String::new(),
                                ))?;
                            }
                            return Err(error);
                        }
                    };
                    if json {
                        write_json(&report)?;
                    } else {
                        write_output(import_text(&report).as_bytes())?;
                        write_coverage(&report)?;
                        write_import_hint(&home, agent, &scope, &report)?;
                    }
                    report.spans_rejected
                }
                ImportAgent::All => {
                    let progress_cb = progress.multi_callback();
                    let result = gentrail_local::saas::import_all_history_in_scope(
                        &home,
                        &options,
                        progress_cb.as_deref(),
                        std::time::SystemTime::now(),
                        &scope,
                    );
                    progress.finish();
                    let multi = result?;
                    if json {
                        write_json(&multi)?;
                    } else {
                        for report in &multi.reports {
                            write_output(import_text(report).as_bytes())?;
                            write_coverage(report)?;
                        }
                        if multi.dry_run {
                            write_output(
                                format!(
                                    "Total (all, {}): {} session(s), {} tool call(s), {} model usage record(s) across {} harness(es).\n",
                                    window_label(multi.window_days),
                                    multi.sessions_found(),
                                    multi.tool_calls_found(),
                                    multi.usage_records_found(),
                                    multi.reports.iter().filter(|r| r.sessions_found > 0).count(),
                                )
                                .as_bytes(),
                            )?;
                        }
                        write_unconnected(&multi)?;
                    }
                    if let Some(error) = multi.error() {
                        return Err(error);
                    }
                    multi.spans_rejected()
                }
            };
            if rejected > 0 {
                return Ok(ExitCode::from(2));
            }
        }
        Command::Replay {
            expression,
            fault_suite,
            home,
        } => {
            let (home, _) = scan_inputs(home, None)?;
            let res =
                gentrail_local::replay::replay_cel_with_options(&home, &expression, fault_suite)?;
            write_json(&res)?
        }
        Command::Feedback {
            output,
            scope,
            home,
            note,
            stdout,
        } => {
            let (home, _) = scan_inputs(home, None)?;
            let bundle = gentrail_local::feedback::build_bundle(&home, &scope, note.as_deref())?;
            if stdout {
                write_json(&bundle)?;
            } else {
                let encoded = serde_json::to_vec_pretty(&bundle)
                    .map_err(|e| format!("encode feedback bundle: {e}"))?;
                std::fs::write(&output, encoded)
                    .map_err(|e| format!("write feedback bundle {}: {e}", output.display()))?;
                let msg = format!(
                    "Saved redacted feedback bundle to {} (no raw transcripts, nothing uploaded).\nReview and edit the tester_feedback fields before sharing.\n",
                    output.display()
                );
                write_output(msg.as_bytes())?;
            }
        }
        Command::Scan {
            home,
            end,
            scope,
            selection,
            format,
            recommendations,
        } => {
            let (home, end) = scan_inputs(home, end)?;
            let end = scan::window_end(end)?;
            let selected_source = match selection {
                Some(hooks::Selection::One(agent)) => Some([agent.source()]),
                Some(hooks::Selection::All) | None => None,
            };
            let sources = selected_source.as_ref().map(|s| s.as_slice());
            let format = format.unwrap_or_else(|| {
                if std::io::stdout().is_terminal() {
                    ScanFormat::Text
                } else {
                    ScanFormat::Json
                }
            });
            match format {
                ScanFormat::Text => {
                    let mut text =
                        scan::analyze_sources(&home, end, &scope, sources)?.plain_text(&scope);
                    let any_saas = gentrail_local::saas::Connection::list(&home)
                        .map(|list| !list.is_empty())
                        .unwrap_or(false);
                    if !any_saas {
                        text.push_str(
                            "\nOptional: connect to Gentrail SaaS for org dashboards and shared policies with `gentrail saas login`.\n",
                        );
                    }
                    write_output(text.as_bytes())?
                }
                ScanFormat::Json if recommendations => {
                    let started = std::time::Instant::now();
                    if std::io::stderr().is_terminal() {
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "gentrail: scanning {} scope...",
                            scope.name()
                        );
                    }
                    let result = scan::analyze_sources(&home, end, &scope, sources)?;
                    let summary = result.summary_json();
                    if std::io::stderr().is_terminal() {
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "gentrail: scanned {} files in {:.1}s ({} skipped)",
                            result.report.coverage.files,
                            started.elapsed().as_secs_f64(),
                            summary["skipped_files"].as_u64().unwrap_or(0),
                        );
                    }
                    let mut val = serde_json::to_value(&result)
                        .map_err(|e| format!("serialize scan analysis: {e}"))?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("summary".to_owned(), summary);
                        obj.insert(
                            "diagnostics".to_owned(),
                            serde_json::to_value(
                                gentrail_local::diagnostics::ConfigDiagnostics::collect(&home),
                            )
                            .unwrap_or_else(|_| serde_json::json!({})),
                        );
                    }
                    write_json(&val)?
                }
                ScanFormat::Json => {
                    write_json(&scan::scan_cached_sources(&home, end, &scope, sources)?)?
                }
            }
        }
        Command::Fix {
            home,
            end,
            scope,
            agent,
            dry_run,
            recommendation,
        } => {
            // The preview path never detects, probes, or spawns a harness.
            let installed = if dry_run {
                None
            } else {
                Some(fix::select(
                    &fix::detect(std::env::var_os("PATH").as_deref()),
                    agent,
                )?)
            };
            let (home, end) = scan_inputs(home, end)?;
            let end = scan::window_end(end)?;
            let handoff = if let Some(id) = recommendation {
                let result = analysis::scan(&home, end, &scope)?;
                let item = result
                    .recommendations
                    .iter()
                    .find(|item| item.id == id && item.state == analysis::State::Open)
                    .ok_or("No open recommendation with that ID in this scope.")?;
                let Some(agent) = installed else {
                    write_output(fix::recommendation_prompt(item).as_bytes())?;
                    return Ok(ExitCode::SUCCESS);
                };
                fix::Handoff::for_recommendation(agent, item, &scope)
            } else {
                let report = scan::scan_scoped(&home, end, &scope)?;
                let Some(agent) = installed else {
                    write_output(fix::prompt(&report, &scope).as_bytes())?;
                    return Ok(ExitCode::SUCCESS);
                };
                fix::Handoff::new(agent, &report, &scope)
            };
            writeln!(std::io::stderr().lock(), "Starting {} with an aggregate-only prompt. The agent can use its own permissions, tools and provider.", handoff.agent().name()).map_err(|_| "cannot write agent notice")?;
            fix::launch(&handoff)?;
        }
        Command::Connect {
            home,
            end,
            scope,
            options,
            history_target,
        } => {
            let (home, end) = scan_inputs(home, end)?;
            let report = scan::scan_cached(&home, scan::window_end(end)?, &scope)?;
            let mut console = connect::Console {
                input: &mut std::io::stdin().lock(),
                preview: &mut std::io::stdout().lock(),
                notice: &mut std::io::stderr().lock(),
            };
            if let Some(target) = history_target {
                connect::export_history(&home, &target, options, &mut console)?;
            } else {
                connect::run(&report, options, &mut console)?;
            }
        }
        Command::Update { check_only } => {
            // A replaced executable can no longer inspect hooks on Linux.
            let upgrades = std::env::var_os("HOME")
                .map(|home| hooks::upgrades(Path::new(&home), &Scope::User, false))
                .unwrap_or_default();
            let result = update::run(check_only)?;
            write_output(format!("{result}\n").as_bytes())?;
            for upgrade in &upgrades {
                write_output(upgrade.render_text().as_bytes())?;
            }
        }
        Command::Setup {
            agent,
            mode,
            scope,
            import,
            strip_args,
            login_timeout,
            server,
            home,
        } => {
            let explicit_home = home.is_some();
            let (home, _) = scan_inputs(home, None)?;
            let agents: Vec<fix::Agent> = match agent {
                ImportAgent::One(single) => vec![single],
                ImportAgent::All => discover_setup_agents(&home),
            };
            if agents.is_empty() {
                return Err(
                    "no supported local agents detected. Specify one with --agent claude|codex|pi|omp|agy"
                        .into(),
                );
            }
            let mut any_pending = false;
            let mut any_needs_import_answer = false;
            let mut any_partial = false;
            let multi = agents.len() > 1;
            for target_agent in agents {
                let mut conn = match gentrail_local::saas::Connection::load(&home, target_agent)? {
                    Some(existing) => {
                        if server
                            .as_ref()
                            .is_some_and(|url| !existing.matches_server(url))
                        {
                            return Err("saved connection uses another server. Run saas login for the requested server before setup".into());
                        }
                        existing
                    }
                    None => match gentrail_local::saas::desktop_login_with_timeout(
                        &home,
                        target_agent,
                        server.as_deref().unwrap_or("https://app.gentrail.ai"),
                        login_timeout,
                        |url| {
                            let mut err = std::io::stderr().lock();
                            let _ = writeln!(
                                err,
                                "Open this link in your browser to approve ({}):\n  {url}",
                                target_agent.name()
                            );
                            let _ = err.flush();
                        },
                    ) {
                        Ok(conn) => conn,
                        Err(err)
                            if err.starts_with("desktop connection expired")
                                || err.starts_with("desktop connection approval pending") =>
                        {
                            let _ = writeln!(std::io::stderr().lock(), "gentrail: {err}");
                            any_pending = true;
                            if !multi {
                                write_output(b"gentrail setup status: approval-pending\n")?;
                                return Ok(ExitCode::from(2));
                            }
                            continue;
                        }
                        Err(err) => return Err(err),
                    },
                };
                gentrail_local::saas::verify_setup_access(&home, &mut conn)?;
                let hook_agent = hooks::Agent::parse(target_agent.name())?;
                let hook_home = explicit_home.then_some(home.as_path());
                // Reconnecting an installed hook must not start blocking calls.
                let kept = match mode {
                    None => hooks::status(hook_agent, &scope, hook_home).and_then(|row| row.mode),
                    Some(_) => None,
                };
                let mode = mode.or(kept).unwrap_or(Mode::Enforce);
                hooks::install_saas(hook_agent, &scope, mode, hook_home)?;
                let kept = if kept == Some(Mode::Observe) {
                    " Kept the installed observe mode. Add --mode enforce to change it."
                } else {
                    ""
                };
                write_output(
                    format!(
                        "SaaS hook configured for {} ({} mode, {} scope).{kept} {}\n",
                        target_agent.name(),
                        mode.name(),
                        scope.name(),
                        hooks::reload_step(hook_agent)
                    )
                    .as_bytes(),
                )?;
                gentrail_local::saas::refresh_policy(&home, target_agent, &conn);
                match setup_history(&home, target_agent, &scope, import, strip_args, !multi)? {
                    SetupHistoryOutcome::Complete => {}
                    SetupHistoryOutcome::NeedsImportAnswer => any_needs_import_answer = true,
                    SetupHistoryOutcome::Partial => any_partial = true,
                }
            }
            if multi {
                if any_pending {
                    write_output(b"gentrail setup status: approval-pending\n")?;
                    return Ok(ExitCode::from(2));
                }
                if any_partial {
                    write_output(b"gentrail setup status: import-partial\n")?;
                    return Ok(ExitCode::from(2));
                }
                if any_needs_import_answer {
                    write_output(b"gentrail setup status: needs-import-answer\n")?;
                    return Ok(ExitCode::SUCCESS);
                }
                write_output(b"gentrail setup status: complete\n")?;
                return Ok(ExitCode::SUCCESS);
            }
            return Ok(if any_partial {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            });
        }
        Command::Rules(action) => match action {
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
                    write_output(
                        format!(
                            "No '{}' pack rules found in {}.\n",
                            report.pack, report.path
                        )
                        .as_bytes(),
                    )?;
                } else {
                    write_output(
                        format!(
                            "Removed {} rule(s) from {} ({} remaining): {}\n",
                            report.removed.len(),
                            report.path,
                            report.total_rules,
                            report.removed.join(", ")
                        )
                        .as_bytes(),
                    )?;
                }
            }
            RulesAction::List { scope, json, home } => {
                let (home, _) = scan_inputs(home, None)?;
                let (path, rules) = session_guard::list_rules(&home, &scope)?;
                if json {
                    write_json(&serde_json::json!({
                        "path": path.display().to_string(),
                        "scope": scope.name(),
                        "rules": rules,
                    }))?;
                } else if rules.is_empty() {
                    write_output(
                        format!("No local rules configured in {}.\n", path.display()).as_bytes(),
                    )?;
                } else {
                    let mut out = format!("Local rules in {} ({}):\n", path.display(), rules.len());
                    for rule in rules {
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
        },
        Command::Harnesses(action) => match action {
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
                write_output(
                    format!(
                        "Installed {} ({}) hook for '{}' at {}.\n",
                        spec.label,
                        mode.name(),
                        spec.id,
                        target.display()
                    )
                    .as_bytes(),
                )?;
            }
        },
        Command::Saas(action) => match action {
            SaasAction::Login {
                agent,
                server,
                home,
            } => {
                let home = home
                    .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
                    .ok_or("HOME is not set")?;
                let conn = gentrail_local::saas::desktop_login(&home, agent, &server, |url| {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "Open this link in your browser to approve:\n  {url}"
                    );
                })?;
                let out = format!(
                    "Saved credentials for {} at {}. Hook settings unchanged.\n",
                    agent.name(),
                    conn.endpoint
                );
                write_output(out.as_bytes())?;
            }
            SaasAction::Connect {
                agent,
                server,
                api_key,
                ingest,
                when_unreachable,
                home,
            } => {
                let (home, _) = scan_inputs(home, None)?;
                let mut conn = gentrail_local::saas::Connection::new(
                    agent,
                    &server,
                    &api_key,
                    ingest.as_deref(),
                    when_unreachable,
                )?;
                gentrail_local::saas::bind_access(&mut conn)?;
                let path = conn.save(&home)?;
                write_output(
                    format!(
                        "Saved credentials for {} at {} ({}). Hook settings unchanged.\n",
                        agent.name(),
                        conn.endpoint,
                        path.display()
                    )
                    .as_bytes(),
                )?;
            }
            SaasAction::Sync {
                agent,
                scope,
                home,
                end,
                options,
            } => {
                let (home, end) = scan_inputs(home, end)?;
                let end = scan::window_end(end)?;
                let show_progress = !options.dry_run && std::io::stderr().is_terminal();
                let progress = TerminalImportProgress::new(show_progress);
                let rejected = match agent {
                    ImportAgent::One(agent) => {
                        let progress_cb = progress.callback(None);
                        let result = gentrail_local::saas::sync_sessions_with_options(
                            &home,
                            end,
                            &scope,
                            agent,
                            &options,
                            progress_cb.as_deref(),
                        );
                        progress.finish();
                        let report = result?;
                        write_output(sync_text(&report).as_bytes())?;
                        write_coverage(&report)?;
                        write_import_hint(&home, agent, &scope, &report)?;
                        report.spans_rejected
                    }
                    ImportAgent::All => {
                        let progress_cb = progress.multi_callback();
                        let result = gentrail_local::saas::sync_all_sessions_with_options(
                            &home,
                            end,
                            &scope,
                            &options,
                            progress_cb.as_deref(),
                        );
                        progress.finish();
                        let multi = result?;
                        for report in &multi.reports {
                            write_output(sync_text(report).as_bytes())?;
                            write_coverage(report)?;
                        }
                        write_unconnected(&multi)?;
                        if let Some(error) = multi.error() {
                            return Err(error);
                        }
                        multi.spans_rejected()
                    }
                };
                if rejected > 0 {
                    return Ok(ExitCode::from(2));
                }
            }
            SaasAction::Status { agent, home } => {
                let explicit_home = home.is_some();
                let (home, _) = scan_inputs(home, None)?;
                let connections = match agent {
                    Some(agent) => gentrail_local::saas::Connection::load(&home, agent)?
                        .into_iter()
                        .collect(),
                    None => gentrail_local::saas::Connection::list(&home)?,
                };
                if connections.is_empty() {
                    write_output(b"No SaaS connections configured.\n")?;
                } else {
                    let hook_home = explicit_home.then_some(home.as_path());
                    for conn in connections {
                        let hook_agent = hooks::Agent::parse(&conn.client)?;
                        write_output(
                            format!(
                                "{}  {}  (agent: {}, ingest: {}, when_unreachable: {}, SaaS user hook: {})\n",
                                conn.client,
                                conn.endpoint,
                                conn.agent_id,
                                conn.trace_url(),
                                conn.when_unreachable.as_str(),
                                hooks::saas_status(hook_agent, hook_home)
                            )
                            .as_bytes(),
                        )?;
                        if let Some(upgrade) = hooks::status(hook_agent, &Scope::User, hook_home)
                            .and_then(|row| hooks::upgrade(&row, &home, explicit_home))
                        {
                            write_output(upgrade.render_text().as_bytes())?;
                        }
                    }
                }
            }
            SaasAction::Disconnect { agent, home } => {
                let (home, _) = scan_inputs(home, None)?;
                if gentrail_local::saas::Connection::remove(&home, agent)? {
                    write_output(format!("Disconnected {}.\n", agent.name()).as_bytes())?;
                } else {
                    write_output(
                        format!("No SaaS connection found for {}.\n", agent.name()).as_bytes(),
                    )?;
                }
            }
        },
        Command::Tui {
            home,
            end,
            scope,
            mode,
            theme,
        } => {
            let use_agent_dirs = home.is_none();
            let (home, end) = scan_inputs(home, end)?;
            tui::run(tui::Configuration {
                use_agent_dirs,
                home,
                end,
                scope,
                mode,
                theme,
            })?;
        }
        Command::Guard {
            agent,
            action,
            home,
        } => {
            let state = guard::configure(agent, action, home.as_deref())?;
            write_json(&serde_json::json!({"agent":agent,"protection":state,"scope":"user"}))?;
        }
        Command::Backup { home, path } => {
            gentrail_local::backup::save(&scan_inputs(home, None)?.0, &path)?;
            write_output(b"Private backup saved. Keep this unencrypted file secure.\n")?;
        }
        Command::Restore {
            home,
            path,
            replace,
        } => {
            gentrail_local::backup::restore(&scan_inputs(home, None)?.0, &path, replace)?;
            write_output(
                b"Restored local state. Review Agent hooks and Settings on this machine.\n",
            )?;
        }
        Command::Mcp { home, scope } => {
            gentrail_local::mcp::run(&scan_inputs(home, None)?.0, &scope)?
        }
        Command::Verify {
            selection,
            home,
            repair,
        } => {
            if repair {
                let Some(hooks::Selection::One(agent)) = selection else {
                    return Err("--repair requires one --agent".into());
                };
                guard::repair(agent, home.as_deref())?;
            }
            let (report, passed) = guard::verify(selection, home.as_deref())?;
            write_json(&report)?;
            if !passed {
                return Ok(ExitCode::from(1));
            }
        }
        Command::Activity { home } => write_json(&guard::dashboard(home.as_deref())?)?,
        Command::Session { agent, home, mode } => {
            match mode {
                ProtectionMode::Ask => guard::ask(agent, home.as_deref(), || Ok(()))?,
                ProtectionMode::Tokenize => guard::tokenize(agent, home.as_deref())?,
            }
            write_json(
                &serde_json::json!({"agent":agent,"protection":"configured","mode":mode,"scope":"user"}),
            )?;
        }
        Command::ProtectText { check, home } => {
            write_output(check.run(&home, &mut std::io::stdin().lock())?.as_bytes())?
        }
        Command::LegacyHook { config } => {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let mut input = std::io::stdin().lock();
            match legacy::answer(config.as_deref(), home.as_deref(), &mut input) {
                legacy::Outcome::Allow => {}
                legacy::Outcome::Notice(text) => {
                    write_json(&serde_json::json!({"systemMessage":text}))?
                }
                legacy::Outcome::Block(text) => return Err(text),
            }
        }
        Command::GuardEvent { agent, check, home } => {
            if let Some(response) = check.run(agent, &home, &mut std::io::stdin().lock()) {
                write_json(&response)?;
            }
        }
        Command::Hooks {
            action,
            selection,
            scope,
            mode,
            home,
        } => {
            let rows = hooks::run(action, selection, &scope, mode, home.as_deref())?;
            let account_home = home
                .clone()
                .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
            let rows: Vec<_> = rows
                .into_iter()
                .map(|status| HookRow {
                    upgrade: account_home
                        .as_deref()
                        .and_then(|path| hooks::upgrade(&status, path, home.is_some())),
                    status,
                })
                .collect();
            write_json(&rows)?;
        }
        Command::Pii {
            action,
            input,
            presidio,
        } => {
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
            let detector = || match (presidio, std::env::var_os("HOME")) {
                (None, Some(home)) => presidio::Client::for_text(Path::new(&home)),
                (explicit, _) => Ok(explicit),
            };
            match action {
                PiiAction::Tokenize(path) => write_output(tokenize::save(text, &path)?.as_bytes())?,
                PiiAction::Detokenize(path) => {
                    write_output(tokenize::load(text, &path)?.as_bytes())?
                }
                PiiAction::Detect => {
                    let findings = match detector()? {
                        Some(client) => client.detect(text)?,
                        None => pii::detect(text)?,
                    };
                    write_json(
                        &serde_json::json!({"detected":!findings.is_empty(),"findings":findings}),
                    )?;
                }
                PiiAction::Redact => {
                    let output = match detector()? {
                        Some(client) => client.redact(text)?,
                        None => pii::redact(text)?,
                    };
                    write_output(output.as_bytes())?;
                }
            }
        }
        Command::Hook {
            home,
            scope,
            mode,
            agy,
            agent,
        } => {
            let home = home.or_else(|| std::env::var_os("HOME").map(PathBuf::from));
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
            match hook::run_for_agent(
                &scope,
                home.as_deref(),
                mode,
                agent,
                &mut std::io::stdin().lock(),
            ) {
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
        }
        Command::Evaluate { rule, event, mode } => {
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
        }
        Command::Status { scope, mode } => {
            write_json(&serde_json::json!({
                "schema_version": 1,
                "scope": scope.name(),
                "mode": mode,
                "network": "disabled",
                "connected": false,
                "persistent_configuration": false,
                "enforcement": "explicit_eval_or_hook",
                "pii_redaction": "local_bounded",
            }))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn parse(arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let arguments: Vec<OsString> = arguments.take(26).collect();
    if arguments.len() > 24
        || arguments
            .iter()
            .any(|value| value.as_encoded_bytes().len() > 16384)
    {
        return Err("too many or oversized arguments".into());
    }
    let Some(command) = arguments.first().and_then(|value| value.to_str()) else {
        return if arguments.is_empty() {
            Ok(Command::Help)
        } else {
            Err("invalid command".into())
        };
    };
    if arguments.len() == 1 {
        match command {
            "--help" | "-h" | "help" => return Ok(Command::Help),
            "--version" => return Ok(Command::Version),
            _ => {}
        }
    }
    if matches!(command, "tokenize" | "detokenize") {
        if arguments.len() == 2 && matches!(arguments[1].to_str(), Some("--help" | "-h")) {
            return Ok(Command::Help);
        }
        if !(3..=4).contains(&arguments.len())
            || arguments[1] != "--map"
            || arguments[2].is_empty()
            || arguments[2].as_encoded_bytes().starts_with(b"-")
        {
            return Err("expected --map FILE followed by an optional input file or -".into());
        }
        let path = PathBuf::from(&arguments[2]);
        let input = match arguments.get(3) {
            None => None,
            Some(value) if value == "-" => None,
            Some(value) if value.as_encoded_bytes().starts_with(b"-") => {
                return Err("unexpected tokenization flag".into());
            }
            Some(value) => Some(PathBuf::from(value)),
        };
        return Ok(Command::Pii {
            action: if command == "tokenize" {
                PiiAction::Tokenize(path)
            } else {
                PiiAction::Detokenize(path)
            },
            input,
            presidio: None,
        });
    }
    if matches!(command, "pii" | "redact") {
        if arguments.len() == 2 && matches!(arguments[1].to_str(), Some("--help" | "-h")) {
            return Ok(Command::Help);
        }
        let mut input = None;
        let mut has_input = false;
        let mut presidio = None;
        let mut values = arguments.iter().skip(1);
        while let Some(value) = values.next() {
            if value == "--presidio-url"
                || value
                    .to_str()
                    .is_some_and(|value| value.starts_with("--presidio-url="))
            {
                if presidio.is_some() {
                    return Err("duplicate --presidio-url".into());
                }
                let url = if value == "--presidio-url" {
                    values.next().and_then(|value| value.to_str())
                } else {
                    value
                        .to_str()
                        .and_then(|value| value.strip_prefix("--presidio-url="))
                }
                .ok_or("--presidio-url requires a URL")?;
                presidio = Some(presidio::Client::new(url)?);
            } else if !has_input && (value == "-" || !value.as_encoded_bytes().starts_with(b"-")) {
                has_input = true;
                if value != "-" {
                    input = Some(PathBuf::from(value));
                }
            } else {
                return Err("PII commands accept one file or stdin and --presidio-url".into());
            }
        }
        return Ok(Command::Pii {
            action: if command == "pii" {
                PiiAction::Detect
            } else {
                PiiAction::Redact
            },
            input,
            presidio,
        });
    }
    if command == "hooks"
        && arguments
            .get(1)
            .is_some_and(|value| value == "--help" || value == "-h")
    {
        return Ok(Command::Help);
    }
    if command == "protect-text" {
        let [_, agent, mode, event, home] = arguments.as_slice() else {
            return Err("invalid extension arguments".into());
        };
        let check = activity::TextCheck::parse(
            agent.to_str().unwrap_or_default(),
            mode.to_str().unwrap_or_default(),
            event.to_str().unwrap_or_default(),
        )?;
        return Ok(Command::ProtectText {
            check,
            home: home.into(),
        });
    }
    if command == "guard" && arguments.get(1).is_some_and(|value| value == "hook") {
        let config = arguments
            .iter()
            .position(|value| value == "--config")
            .and_then(|index| arguments.get(index + 1))
            .map(PathBuf::from);
        return Ok(Command::LegacyHook { config });
    }
    if command == "guard" {
        let [_, event, home] = arguments.as_slice() else {
            return Err("invalid protection arguments".into());
        };
        let event = event.to_str().ok_or("invalid protection event")?;
        let (agent, event) = match event.split_once(':') {
            Some((agent, event)) => (Some(hooks::Agent::parse(agent)?), event),
            None => (None, event),
        };
        return Ok(Command::GuardEvent {
            agent,
            check: guard::Request::parse(event)?,
            home: home.into(),
        });
    }
    let hook_action = if command == "hooks" {
        Some(match arguments.get(1).and_then(|value| value.to_str()) {
            Some("install") => hooks::Action::Install,
            Some("remove" | "uninstall") => hooks::Action::Remove,
            Some("status") => hooks::Action::Status,
            _ => return Err("hooks requires install, remove, uninstall, or status".into()),
        })
    } else {
        None
    };
    if command == "update" {
        return match &arguments[1..] {
            [] => Ok(Command::Update { check_only: false }),
            [argument] if argument == "--check" => Ok(Command::Update { check_only: true }),
            [argument] if argument == "--help" || argument == "-h" => Ok(Command::Help),
            _ => Err("update accepts only --check or --help".into()),
        };
    }
    if command == "doctor" {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_doctor(&arguments[1..]);
    }
    if command == "history-import" {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_history_import(&arguments[1..]);
    }
    if command == "replay" {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_replay(&arguments[1..]);
    }
    if command == "feedback" {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_feedback(&arguments[1..]);
    }
    if command == "saas" {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_saas(&arguments[1..]);
    }
    if command == "rules" {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_rules(&arguments[1..]);
    }
    if command == "harnesses" {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_harnesses(&arguments[1..]);
    }
    if command == "setup" {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_setup(&arguments[1..]);
    }
    if !matches!(
        command,
        "activity"
            | "backup"
            | "restore"
            | "mcp"
            | "verify"
            | "hook"
            | "hooks"
            | "scan"
            | "eval"
            | "status"
            | "tui"
            | "connect"
            | "fix"
    ) {
        return Err(
            "expected hook, scan, eval, status, tui, connect, fix, update, --help, or --version"
                .into(),
        );
    }
    let mut archive = None;
    let mut repair = false;
    let mut replace = false;
    let mut history_target = None;
    let mut connect_options = connect::Options::default();
    let mut dry_run = false;
    let mut yes = false;
    let mut scope = None;
    let mut selection = None;
    let mut protection_mode = None;
    let mut protection = false;
    let mut agy = false;
    let mut agent = None;
    let mut recommendation = None;
    let mut recommendations = false;
    let mut mode = None;
    let mut theme = None;
    let mut format = None;
    let mut home = None;
    let mut end = None;
    let mut rule = None;
    let mut event = None;
    let mut arguments = arguments
        .iter()
        .skip(if command == "hooks" { 2 } else { 1 });
    while let Some(argument) = arguments.next() {
        if matches!(command, "backup" | "restore")
            && archive.is_none()
            && !argument.as_encoded_bytes().starts_with(b"-")
        {
            archive = Some(PathBuf::from(argument));
            continue;
        }
        if command == "verify" && argument == "--repair" && !repair {
            repair = true;
            continue;
        }
        if command == "restore" && argument == "--replace" && !replace {
            replace = true;
            continue;
        }
        let text = argument.to_str().ok_or("option names must be UTF-8")?;
        let (ignored, unprefixed) = strip_commented_flag(text);
        let text = unprefixed.as_str();
        if text == "--help" || text == "-h" {
            if ignored {
                continue;
            }
            return if command == "hook" {
                Err("use gentrail --help for hook usage".into())
            } else {
                Ok(Command::Help)
            };
        }
        let (name, inline) = text
            .split_once('=')
            .map_or((text, None), |(name, value)| (name, Some(value)));
        if command == "hook" && name == "--agy" && !agy && inline.is_none() {
            if !ignored {
                agy = true;
            }
            continue;
        }
        if command == "hooks" && matches!(name, "--ask" | "--tokenize") && inline.is_none() {
            if !ignored {
                if protection_mode.is_some() {
                    return Err("Choose only one of --ask or --tokenize".into());
                }
                protection_mode = Some(if name == "--ask" {
                    ProtectionMode::Ask
                } else {
                    ProtectionMode::Tokenize
                });
            }
            continue;
        }
        if command == "hooks" && name == "--protection" && !protection && inline.is_none() {
            if !ignored {
                protection = true;
            }
            continue;
        }
        if command == "scan" && name == "--recommendations" && !recommendations && inline.is_none()
        {
            if !ignored {
                recommendations = true;
            }
            continue;
        }
        if command == "scan" && matches!(name, "--text" | "--json") {
            if inline.is_some() || (!ignored && format.is_some()) {
                return Err("unknown, duplicate, or conflicting option".into());
            }
            if !ignored {
                format = Some(if name == "--text" {
                    ScanFormat::Text
                } else {
                    ScanFormat::Json
                });
            }
            continue;
        }
        if (command == "connect" && matches!(name, "--dry-run" | "--yes"))
            || (command == "fix" && name == "--dry-run")
        {
            let flag = if name == "--dry-run" {
                &mut dry_run
            } else {
                &mut yes
            };
            if inline.is_some() || *flag {
                return Err("unknown or duplicate option".into());
            }
            *flag = true;
            continue;
        }
        let inline = inline.map(OsString::from);
        let value = inline
            .as_ref()
            .or_else(|| arguments.next())
            .ok_or("option requires a value")?;
        match (command, name) {
            (
                "mcp" | "hook" | "hooks" | "scan" | "status" | "tui" | "connect" | "fix",
                "--scope",
            ) if scope.is_none() => {
                scope = Some(
                    value
                        .to_str()
                        .ok_or("--scope must be repo, dir, or user")?
                        .to_owned(),
                );
            }
            (command, "--mode")
                if !matches!(
                    command,
                    "activity" | "backup" | "restore" | "mcp" | "verify" | "fix"
                ) && mode.is_none() =>
            {
                mode = Some(match value.to_str() {
                    Some("observe") => Mode::Observe,
                    Some("enforce") => Mode::Enforce,
                    _ => return Err("--mode must be observe or enforce".into()),
                });
            }
            ("fix", "--recommendation") if recommendation.is_none() => {
                recommendation = Some(
                    value
                        .to_str()
                        .ok_or("expected a recommendation ID")?
                        .to_owned(),
                );
            }
            ("fix" | "hook", "--agent") if agent.is_none() => {
                agent = Some(fix::Agent::parse(
                    value.to_str().ok_or("--agent must be UTF-8")?,
                )?);
            }
            ("hooks" | "verify" | "scan", "--agent") if selection.is_none() => {
                selection = Some(match value.to_str() {
                    Some("all") => hooks::Selection::All,
                    Some(name) => hooks::Selection::One(hooks::Agent::parse(name)?),
                    None => return Err("--agent must be UTF-8".into()),
                });
            }
            ("tui", "--theme") if theme.is_none() => {
                theme = Some(match value.to_str() {
                    Some("auto") => tui::Theme::Auto,
                    Some("dark") => tui::Theme::Dark,
                    Some("light") => tui::Theme::Light,
                    _ => return Err("--theme must be auto, dark, or light".into()),
                });
            }
            (
                "activity" | "backup" | "restore" | "mcp" | "verify" | "hook" | "hooks" | "scan"
                | "tui" | "connect" | "fix",
                "--home",
            ) if home.is_none() => home = Some(PathBuf::from(value)),
            ("scan" | "tui" | "connect" | "fix", "--as-of") if end.is_none() => {
                end = Some(value.to_str().ok_or("--as-of must be RFC3339")?.to_owned())
            }
            ("connect", "--history-target") if history_target.is_none() => {
                history_target = Some(
                    value
                        .to_str()
                        .ok_or("history target must be UTF-8")?
                        .to_owned(),
                );
            }
            ("connect", "--endpoint") if connect_options.endpoint.is_none() => {
                connect_options.endpoint =
                    Some(value.to_str().ok_or("endpoint must be UTF-8")?.to_owned());
            }
            ("connect", "--output") if connect_options.output.is_none() => {
                connect_options.output = Some(PathBuf::from(value));
            }
            ("eval", "--condition") if rule.is_none() => {
                rule = Some(RuleInput::Condition(PathBuf::from(value)))
            }
            ("eval", "--expression") if rule.is_none() => {
                rule = Some(RuleInput::Expression(
                    value.to_str().ok_or("CEL must be UTF-8")?.to_owned(),
                ))
            }
            ("eval", "--event") if event.is_none() => event = Some(PathBuf::from(value)),
            _ => return Err("unknown, duplicate, or conflicting option".into()),
        }
    }
    if matches!(command, "backup" | "restore") {
        let path = archive.ok_or("specify a backup file")?;
        return Ok(if command == "backup" {
            Command::Backup { path, home }
        } else {
            Command::Restore {
                path,
                home,
                replace,
            }
        });
    }
    if command == "mcp" {
        return Ok(Command::Mcp {
            home,
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
        });
    }
    if command == "verify" {
        return Ok(Command::Verify {
            selection,
            home,
            repair,
        });
    }
    if command == "activity" {
        return Ok(Command::Activity { home });
    }
    if protection_mode.is_some() && (!protection || hook_action != Some(hooks::Action::Install)) {
        return Err("--ask and --tokenize require hooks install --protection".into());
    }
    if protection {
        let (Some(action), Some(hooks::Selection::One(agent)), None, None) =
            (hook_action, selection, mode, scope.as_ref())
        else {
            return Err(
                "--protection requires one --agent and uses user scope without --mode or --scope"
                    .into(),
            );
        };
        if let Some(mode) = protection_mode {
            if matches!(mode, ProtectionMode::Tokenize)
                && !matches!(agent, hooks::Agent::Pi | hooks::Agent::Omp)
            {
                return Err(
                    "--tokenize requires hooks install --protection --agent pi or omp".into(),
                );
            }
            return Ok(Command::Session { agent, home, mode });
        }
        return Ok(Command::Guard {
            agent,
            action,
            home,
        });
    }
    let mode = mode.unwrap_or(Mode::Observe);
    if matches!(command, "scan" | "connect") && mode == Mode::Enforce {
        return Err("scan is record-only. Enforcement requires eval --mode enforce".into());
    }
    if command == "fix" {
        Ok(Command::Fix {
            home,
            end,
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            agent,
            dry_run,
            recommendation,
        })
    } else if let Some(action) = hook_action {
        Ok(Command::Hooks {
            action,
            selection: selection.unwrap_or(hooks::Selection::All),
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            mode,
            home,
        })
    } else if command == "connect" {
        if history_target.is_some()
            && (connect_options.endpoint.is_some()
                || yes
                || scope.as_deref().is_some_and(|s| s != "user"))
        {
            return Err("--history-target is a local-only user-scope export. It cannot use --endpoint or --yes".into());
        }
        if yes && connect_options.endpoint.is_none() && !dry_run {
            return Err("--yes requires an explicit --endpoint".into());
        }
        connect_options.consent = if dry_run {
            connect::Consent::DryRun
        } else if yes {
            connect::Consent::Yes
        } else {
            connect::Consent::Prompt
        };
        Ok(Command::Connect {
            home,
            end,
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            options: connect_options,
            history_target,
        })
    } else if command == "hook" {
        Ok(Command::Hook {
            agy,
            agent,
            home,
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            mode,
        })
    } else if command == "status" {
        Ok(Command::Status {
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            mode,
        })
    } else if command == "tui" {
        Ok(Command::Tui {
            home,
            end,
            scope: match scope {
                Some(name) => Scope::resolve(&name)?,
                None => Scope::tui_default()?,
            },
            mode,
            theme: theme.unwrap_or(tui::Theme::Auto),
        })
    } else if command == "scan" {
        Ok(Command::Scan {
            home,
            end,
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            selection,
            format,
            recommendations,
        })
    } else {
        Ok(Command::Evaluate {
            rule: rule.ok_or("eval requires --condition or --expression")?,
            event: event.ok_or("eval requires --event")?,
            mode,
        })
    }
}

fn scan_inputs(
    home: Option<PathBuf>,
    end: Option<String>,
) -> Result<(PathBuf, Option<DateTime<Utc>>), String> {
    let home = home
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .ok_or("cannot resolve scan home")?;
    if !home.is_absolute() || home.as_os_str().as_encoded_bytes().len() > 4096 {
        return Err("scan home must be an absolute path within 4096 bytes".into());
    }
    let end = end
        .map(|value| {
            DateTime::parse_from_rfc3339(&value)
                .map(|date| date.with_timezone(&Utc))
                .map_err(|_| "--as-of must be RFC3339")
        })
        .transpose()?;
    scan::window_end(end)?;
    Ok((home, end))
}

fn read_json(path: &Path) -> Result<Value, String> {
    serde_json::from_slice(&read_file(path)?).map_err(|_| "invalid JSON input".into())
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY);
    }
    let file = options.open(path).map_err(|_| "cannot open input file")?;
    let metadata = file.metadata().map_err(|_| "cannot inspect input file")?;
    if !metadata.is_file() || metadata.len() > INPUT_BYTES_MAX {
        return Err("input must be a regular file within one MiB".into());
    }
    let mut data = Vec::new();
    file.take(INPUT_BYTES_MAX + 1)
        .read_to_end(&mut data)
        .map_err(|_| "cannot read input file")?;
    if data.len() as u64 > INPUT_BYTES_MAX {
        return Err("input exceeds one MiB".into());
    }
    Ok(data)
}

fn write_json(value: &impl Serialize) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|_| "cannot encode result")?;
    bytes.push(b'\n');
    write_output(&bytes)
}

fn write_output(bytes: &[u8]) -> Result<(), String> {
    std::io::stdout()
        .lock()
        .write_all(bytes)
        .map_err(|_| "cannot write result".into())
}

fn strip_commented_flag(text: &str) -> (bool, String) {
    if let Some(rest) = text.strip_prefix("--/") {
        (true, format!("--{rest}"))
    } else if let Some(rest) = text.strip_prefix("-/") {
        (true, format!("-{rest}"))
    } else {
        (false, text.to_owned())
    }
}

fn parse_doctor(raw_args: &[OsString]) -> Result<Command, String> {
    let mut scope = None;
    let mut home = None;
    let mut online = false;
    let mut json = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = raw_args[i].to_str().ok_or("non-UTF-8 argument")?;
        match arg {
            "--scope" => {
                i += 1;
                let value = raw_args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--scope requires user or project")?;
                scope = Some(Scope::resolve(value)?);
            }
            "--home" => {
                i += 1;
                home = Some(PathBuf::from(
                    raw_args.get(i).ok_or("--home requires a directory")?,
                ));
            }
            "--online" => online = true,
            "--json" => json = true,
            _ => return Err(format!("unknown doctor option: {arg}")),
        }
        i += 1;
    }
    Ok(Command::Doctor {
        scope: scope.unwrap_or(Scope::User),
        home,
        online,
        json,
    })
}

fn window_label(days: Option<u32>) -> String {
    days.map_or_else(|| "all history".to_owned(), |d| format!("last {d}d"))
}

fn import_text(report: &gentrail_local::saas::HistoryImportReport) -> String {
    let window = window_label(report.window_days);
    let sessions = report.session_summary();
    if report.dry_run {
        format!(
            "Dry run ({}, {window}): {sessions}, {} tool call(s), {} model usage record(s) ready to import.\n",
            report.agent, report.tool_calls_found, report.usage_records_found,
        )
    } else {
        format!(
            "History spans: {} ({} tool call(s), {} usage record(s) across {sessions}, {window}) for {} in {} batch(es).\n",
            report.span_summary(),
            report.tool_calls_found,
            report.usage_records_found,
            report.agent,
            report.batches_sent
        )
    }
}

fn sync_text(report: &gentrail_local::saas::HistoryImportReport) -> String {
    let totals = if report.dry_run {
        format!(
            "Dry run: {} tool calls, {} usage records",
            report.tool_calls_found, report.usage_records_found
        )
    } else {
        format!("OTLP spans: {}", report.span_summary())
    };
    let incomplete = match report.sessions_incomplete {
        0 => String::new(),
        n => format!(", {n} incomplete"),
    };
    format!(
        "{} · {totals} ({} sessions resumed{incomplete}).\n",
        report.agent, report.sessions_skipped_resumed
    )
}

fn write_coverage(report: &gentrail_local::saas::HistoryImportReport) -> Result<(), String> {
    if let Some(line) = report.coverage.summary(&report.agent, report.dry_run) {
        write_output(format!("{line}\n").as_bytes())?;
    }
    if let Some(requests) = &report.supporting_requests {
        let summary = requests.summary(&report.agent);
        write_output(summary.as_bytes())?;
        if !summary.is_empty() && report.coverage.already_imported > 0 {
            write_output(
                b"Files already imported were not compared. Use --dry-run to compare all files.\n",
            )?;
        }
    }
    Ok(())
}

fn write_import_hint(
    home: &Path,
    agent: fix::Agent,
    scope: &Scope,
    report: &gentrail_local::saas::HistoryImportReport,
) -> Result<(), String> {
    match gentrail_local::saas::empty_import_hint(home, agent, scope, report) {
        Some(hint) => write_output(format!("{hint}\n").as_bytes()),
        None => Ok(()),
    }
}

fn write_unconnected(multi: &gentrail_local::saas::MultiHistoryImportReport) -> Result<(), String> {
    match multi.unconnected() {
        Some(agents) => write_output(
            format!(
                "Skipped unconnected agents with local sessions: {agents}. Connect them with `gentrail saas login --agent <name>`.\n"
            )
            .as_bytes(),
        ),
        None => Ok(()),
    }
}

struct TerminalImportProgress {
    enabled: bool,
    drew: AtomicBool,
    last_draw: Mutex<Option<(Instant, bool)>>,
}

impl TerminalImportProgress {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            drew: AtomicBool::new(false),
            last_draw: Mutex::new(None),
        }
    }

    fn render(&self, label: Option<&str>, p: gentrail_local::saas::ImportProgress) {
        let now = Instant::now();
        let done = p.batches_total > 0 && p.batches_completed >= p.batches_total;
        {
            let mut guard = self.last_draw.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((prev, prev_throttled)) = *guard
                && !done
                && !(p.throttled && !prev_throttled)
                && now.duration_since(prev) < Duration::from_millis(120)
            {
                return;
            }
            *guard = Some((now, p.throttled));
        }
        let secs = (p.elapsed_ms as f64 / 1000.0).max(0.001);
        let rate = p.spans_submitted as f64 / secs;
        let resumed = if p.sessions_resumed > 0 {
            format!(", {} resumed", p.sessions_resumed)
        } else {
            String::new()
        };
        let throttle_note = if p.throttled {
            " [throttled]"
        } else if p.retries > 0 {
            " [retrying]"
        } else {
            ""
        };
        let prefix = match label {
            Some(name) => format!("Importing {name}:"),
            None => "Importing:".to_owned(),
        };
        let mut stderr = std::io::stderr().lock();
        let _ = write!(
            stderr,
            "\r\x1b[2K{prefix} {} ({rate:.0} spans/s{resumed}){throttle_note}",
            p.counts(),
        );
        let _ = stderr.flush();
        self.drew.store(true, Ordering::Release);
    }

    fn callback(
        &self,
        label: Option<&'static str>,
    ) -> Option<Box<dyn Fn(gentrail_local::saas::ImportProgress) + Sync + '_>> {
        if !self.enabled {
            return None;
        }
        Some(Box::new(move |p: gentrail_local::saas::ImportProgress| {
            self.render(label, p);
        }))
    }

    fn multi_callback(
        &self,
    ) -> Option<Box<dyn Fn(fix::Agent, gentrail_local::saas::ImportProgress) + Sync + '_>> {
        if !self.enabled {
            return None;
        }
        Some(Box::new(
            move |agent: fix::Agent, p: gentrail_local::saas::ImportProgress| {
                self.render(Some(agent.name()), p);
            },
        ))
    }

    fn finish(&self) {
        if self.drew.load(Ordering::Acquire) {
            let mut stderr = std::io::stderr().lock();
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        }
    }
}

fn parse_positive_usize(flag: &str, value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| format!("invalid {flag} value: {value}"))?;
    if parsed == 0 {
        return Err(format!("{flag} must be at least 1"));
    }
    Ok(parsed)
}

fn parse_history_import(raw_args: &[OsString]) -> Result<Command, String> {
    let mut agent = ImportAgent::One(fix::Agent::Claude);
    let mut options = gentrail_local::saas::ImportOptions::default();
    let mut json = false;
    let mut scope = None;
    let mut home = None;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = raw_args[i].to_str().ok_or("non-UTF-8 argument")?;
        match arg {
            "--agent" => {
                i += 1;
                let value = raw_args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--agent requires a harness name or all")?;
                agent = ImportAgent::parse(value)?;
            }
            "--scope" if scope.is_none() => {
                i += 1;
                scope = Some(Scope::resolve(
                    raw_args
                        .get(i)
                        .and_then(|s| s.to_str())
                        .ok_or("--scope requires repo, dir, or user")?,
                )?);
            }
            "--days" => {
                i += 1;
                let value = raw_args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--days requires a non-negative integer")?;
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --days value: {value}"))?;
                options.window_days = if parsed == 0 { None } else { Some(parsed) };
            }
            "--all" => options.window_days = None,
            "--dry-run" => options.dry_run = true,
            "--strip-args" => options.strip_args = true,
            "--concurrency" => {
                i += 1;
                let value = raw_args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--concurrency requires a positive integer")?;
                options.concurrency = parse_positive_usize("--concurrency", value)?;
            }
            "--batch-size" => {
                i += 1;
                let value = raw_args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--batch-size requires a positive integer")?;
                options.batch_spans = parse_positive_usize("--batch-size", value)?;
            }
            "--no-resume" => options.resume = false,
            "--reset-cursor" => options.reset_cursor = true,
            "--json" => json = true,
            "--home" => {
                i += 1;
                home = Some(PathBuf::from(
                    raw_args.get(i).ok_or("--home requires a directory")?,
                ));
            }
            _ => return Err(format!("unknown history-import option: {arg}")),
        }
        i += 1;
    }
    Ok(Command::HistoryImport {
        agent,
        scope: scope.unwrap_or(Scope::User),
        options,
        json,
        home,
    })
}

fn parse_replay(raw_args: &[OsString]) -> Result<Command, String> {
    let mut expression = None;
    let mut fault_suite = false;
    let mut home = None;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = raw_args[i].to_str().ok_or("non-UTF-8 argument")?;
        match arg {
            "--expression" => {
                i += 1;
                expression = Some(
                    raw_args
                        .get(i)
                        .and_then(|s| s.to_str())
                        .ok_or("--expression requires a CEL string")?
                        .to_owned(),
                );
            }
            "--fault-suite" => {
                fault_suite = true;
            }
            "--home" => {
                i += 1;
                home = Some(PathBuf::from(
                    raw_args.get(i).ok_or("--home requires a directory")?,
                ));
            }
            _ => return Err(format!("unknown replay option: {arg}")),
        }
        i += 1;
    }
    Ok(Command::Replay {
        expression: expression.ok_or("replay requires --expression CEL")?,
        fault_suite,
        home,
    })
}

fn parse_feedback(raw_args: &[OsString]) -> Result<Command, String> {
    let mut output = PathBuf::from("gentrail-feedback.json");
    let mut scope = None;
    let mut home = None;
    let mut note = None;
    let mut stdout = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = raw_args[i].to_str().ok_or("non-UTF-8 argument")?;
        match arg {
            "--output" => {
                i += 1;
                output = PathBuf::from(raw_args.get(i).ok_or("--output requires a path")?);
            }
            "--scope" => {
                i += 1;
                scope = Some(
                    raw_args
                        .get(i)
                        .and_then(|s| s.to_str())
                        .ok_or("--scope requires repo, dir, or user")?
                        .to_owned(),
                );
            }
            "--note" => {
                i += 1;
                note = Some(
                    raw_args
                        .get(i)
                        .and_then(|s| s.to_str())
                        .ok_or("--note requires text")?
                        .to_owned(),
                );
            }
            "--stdout" | "--json" => stdout = true,
            "--home" => {
                i += 1;
                home = Some(PathBuf::from(
                    raw_args.get(i).ok_or("--home requires a directory")?,
                ));
            }
            _ => return Err(format!("unknown feedback option: {arg}")),
        }
        i += 1;
    }
    Ok(Command::Feedback {
        output,
        scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
        home,
        note,
        stdout,
    })
}

enum SetupHistoryOutcome {
    Complete,
    NeedsImportAnswer,
    Partial,
}

fn discover_setup_agents(home: &Path) -> Vec<fix::Agent> {
    let installed: Vec<fix::Agent> = fix::detect(std::env::var_os("PATH").as_deref())
        .into_iter()
        .map(|entry| entry.agent)
        .collect();
    let with_sessions: Vec<fix::Agent> =
        gentrail_local::saas::discover_local_session_counts(home, None)
            .into_iter()
            .filter_map(|(agent, count)| (count > 0).then_some(agent))
            .collect();
    fix::Agent::ALL
        .into_iter()
        .filter(|agent| {
            installed.contains(agent)
                || with_sessions.contains(agent)
                || gentrail_local::saas::Connection::load(home, *agent)
                    .ok()
                    .flatten()
                    .is_some()
        })
        .collect()
}

fn setup_history(
    home: &Path,
    agent: fix::Agent,
    scope: &Scope,
    import: Option<bool>,
    strip_args: bool,
    emit_status_line: bool,
) -> Result<SetupHistoryOutcome, String> {
    if import == Some(false) {
        write_output(b"Skipped history import.\n")?;
        if emit_status_line {
            write_output(b"gentrail setup status: complete\n")?;
        }
        return Ok(SetupHistoryOutcome::Complete);
    }

    // Never upload when the caller hasn't explicitly opted in.
    let options = gentrail_local::saas::ImportOptions {
        dry_run: import.is_none(),
        strip_args,
        ..Default::default()
    };
    let progress = TerminalImportProgress::new(!options.dry_run && std::io::stderr().is_terminal());
    let progress_cb = progress.callback(None);
    let result = gentrail_local::saas::import_history_in_scope(
        home,
        agent,
        &options,
        progress_cb.as_deref(),
        std::time::SystemTime::now(),
        scope,
    );
    progress.finish();
    let report =
        result.map_err(|e| format!("SaaS hook configured, history processing failed: {e}"))?;
    if options.dry_run {
        if report.sessions_found > 0 {
            write_output(format!(
                "Last 30 days ({}) · Sessions found: {} · Tool calls: {}. No history uploaded.\nRun setup again with --import yes to send model usage and tool calls with masked arguments (add --strip-args for metadata-only), or --import no to skip.\n",
                agent.name(),
                report.sessions_found,
                report.tool_calls_found,
            ).as_bytes())?;
            if emit_status_line {
                write_output(b"gentrail setup status: needs-import-answer\n")?;
            }
            return Ok(SetupHistoryOutcome::NeedsImportAnswer);
        }
        write_output(b"No new sessions found in the last 30 days.\n")?;
    } else {
        write_output(
            format!(
                "History spans ({}): {}. Sessions resumed: {}.\n",
                agent.name(),
                report.span_summary(),
                report.sessions_skipped_resumed,
            )
            .as_bytes(),
        )?;
        if report.spans_rejected > 0 {
            write_output(
                b"The server rejected some history. Review the rejected spans before retrying.\n",
            )?;
            if emit_status_line {
                write_output(b"gentrail setup status: import-partial\n")?;
            }
            return Ok(SetupHistoryOutcome::Partial);
        }
        if report.spans_unverified > 0 {
            return Err(
                "The server did not confirm storage. Check the collector before retrying.".into(),
            );
        }
    }
    if emit_status_line {
        write_output(b"gentrail setup status: complete\n")?;
    }
    Ok(SetupHistoryOutcome::Complete)
}

fn parse_setup(raw_args: &[OsString]) -> Result<Command, String> {
    let mut agent = None;
    let mut server = None;
    let mut home = None;
    let mut mode = None;
    let mut scope = None;
    let mut import = None;
    let mut strip_args = false;
    let mut login_timeout = None;
    let mut args = raw_args.iter();
    while let Some(arg) = args.next() {
        let (ignored, flag) = strip_commented_flag(arg.to_str().ok_or("argument must be UTF-8")?);
        if flag == "--strip-args" {
            if !ignored {
                strip_args = true;
            }
            continue;
        }
        let value = args
            .next()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("{flag} requires a value"))?;
        if ignored {
            continue;
        }
        match flag.as_str() {
            "--agent" if agent.is_none() => agent = Some(ImportAgent::parse(value)?),
            "--server" | "--url" if server.is_none() => server = Some(value.to_owned()),
            "--home" if home.is_none() => home = Some(PathBuf::from(value)),
            "--scope" if scope.is_none() => scope = Some(Scope::resolve(value)?),
            "--mode" if mode.is_none() => {
                mode = Some(match value {
                    "observe" => Mode::Observe,
                    "enforce" => Mode::Enforce,
                    _ => return Err("--mode must be observe or enforce".into()),
                });
            }
            "--import" if import.is_none() => {
                import = Some(match value {
                    "yes" => true,
                    "no" => false,
                    _ => return Err("--import must be yes or no".into()),
                });
            }
            "--login-timeout" if login_timeout.is_none() => {
                let parsed: u64 = value
                    .parse()
                    .map_err(|_| "--login-timeout must be a non-negative integer")?;
                login_timeout = Some(parsed.min(600));
            }
            other => return Err(format!("unknown or repeated setup option: {other}")),
        }
    }
    Ok(Command::Setup {
        agent: agent.ok_or("setup requires --agent")?,
        server,
        home,
        mode,
        scope: scope.unwrap_or(Scope::User),
        import,
        strip_args,
        login_timeout,
    })
}

fn parse_saas(raw_args: &[OsString]) -> Result<Command, String> {
    let args: Vec<String> = raw_args
        .iter()
        .map(|a| {
            a.to_str()
                .map(str::to_owned)
                .ok_or_else(|| "invalid UTF-8 argument".to_owned())
        })
        .collect::<Result<_, _>>()?;
    let Some((sub, rest)) = args.split_first() else {
        return Err("saas requires connect, sync, status, or disconnect".into());
    };
    let mut agent: Option<ImportAgent> = None;
    let mut server: Option<String> = None;
    let mut api_key: Option<String> = None;
    let mut ingest: Option<String> = None;
    let mut when_unreachable = gentrail_local::saas::WhenUnreachable::Allow;
    let mut scope = Scope::User;
    let mut home: Option<PathBuf> = None;
    let mut end: Option<String> = None;
    let mut sync_options = gentrail_local::saas::ImportOptions::default();

    let mut i = 0;
    while i < rest.len() {
        let (ignored, unprefixed) = strip_commented_flag(&rest[i]);
        match unprefixed.as_str() {
            "--help" | "-h" => {
                if !ignored {
                    return Ok(Command::Help);
                }
            }
            "--agent" => {
                i += 1;
                let value = rest.get(i).ok_or("--agent requires a value")?;
                let parsed = ImportAgent::parse(value)?;
                if !ignored {
                    agent = Some(parsed);
                }
            }
            "--server" | "--url" => {
                i += 1;
                let value = rest.get(i).ok_or("--server requires a value")?.clone();
                if !ignored {
                    server = Some(value);
                }
            }
            "--api-key" => {
                i += 1;
                let value = rest.get(i).ok_or("--api-key requires a value")?.clone();
                if !ignored {
                    api_key = Some(value);
                }
            }
            "--ingest" => {
                i += 1;
                let value = rest.get(i).ok_or("--ingest requires a value")?.clone();
                if !ignored {
                    ingest = Some(value);
                }
            }
            "--when-unreachable" => {
                i += 1;
                let value = rest.get(i).ok_or("--when-unreachable requires a value")?;
                let parsed = gentrail_local::saas::WhenUnreachable::parse(value)?;
                if !ignored {
                    when_unreachable = parsed;
                }
            }
            "--scope" => {
                i += 1;
                let value = rest.get(i).ok_or("--scope requires a value")?;
                let parsed = Scope::resolve(value)?;
                if !ignored {
                    scope = parsed;
                }
            }
            "--home" => {
                i += 1;
                let value = PathBuf::from(rest.get(i).ok_or("--home requires a value")?);
                if !ignored {
                    home = Some(value);
                }
            }
            "--as-of" => {
                i += 1;
                let value = rest.get(i).ok_or("--as-of requires a value")?.clone();
                if !ignored {
                    end = Some(value);
                }
            }
            "--days" => {
                i += 1;
                let value = rest
                    .get(i)
                    .ok_or("--days requires a non-negative integer")?;
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --days value: {value}"))?;
                if !ignored {
                    sync_options.window_days = if parsed == 0 { None } else { Some(parsed) };
                }
            }
            "--all" => {
                if !ignored {
                    sync_options.window_days = None;
                }
            }
            "--strip-args" => {
                if !ignored {
                    sync_options.strip_args = true;
                }
            }
            "--concurrency" => {
                i += 1;
                let value = rest
                    .get(i)
                    .ok_or("--concurrency requires a positive integer")?;
                let parsed = parse_positive_usize("--concurrency", value)?;
                if !ignored {
                    sync_options.concurrency = parsed;
                }
            }
            "--batch-size" => {
                i += 1;
                let value = rest
                    .get(i)
                    .ok_or("--batch-size requires a positive integer")?;
                let parsed = parse_positive_usize("--batch-size", value)?;
                if !ignored {
                    sync_options.batch_spans = parsed;
                }
            }
            "--no-resume" => {
                if !ignored {
                    sync_options.resume = false;
                }
            }
            "--reset-cursor" => {
                if !ignored {
                    sync_options.reset_cursor = true;
                }
            }
            other => return Err(format!("unknown saas option: {other}")),
        }
        i += 1;
    }

    let single_agent = |cmd: &str| -> Result<fix::Agent, String> {
        match agent {
            Some(ImportAgent::One(a)) => Ok(a),
            Some(ImportAgent::All) => Err(format!(
                "saas {cmd} requires one specific --agent (not all)"
            )),
            None => Err(format!("saas {cmd} requires --agent")),
        }
    };

    match sub.as_str() {
        "login" => Ok(Command::Saas(SaasAction::Login {
            agent: single_agent("login")?,
            server: server.unwrap_or_else(|| "https://app.gentrail.ai".to_owned()),
            home,
        })),
        "connect" => Ok(Command::Saas(SaasAction::Connect {
            agent: single_agent("connect")?,
            server: server.ok_or("saas connect requires --server")?,
            api_key: api_key
                .or_else(|| std::env::var("GENTRAIL_API_KEY").ok())
                .ok_or("saas connect requires --api-key or GENTRAIL_API_KEY")?,
            ingest,
            when_unreachable,
            home,
        })),
        "sync" => Ok(Command::Saas(SaasAction::Sync {
            agent: agent.ok_or("saas sync requires --agent")?,
            scope,
            home,
            end,
            options: sync_options,
        })),
        "status" => Ok(Command::Saas(SaasAction::Status {
            // Without a specific agent, status lists every connection.
            agent: match agent {
                Some(ImportAgent::One(agent)) => Some(agent),
                Some(ImportAgent::All) | None => None,
            },
            home,
        })),
        "disconnect" => Ok(Command::Saas(SaasAction::Disconnect {
            agent: single_agent("disconnect")?,
            home,
        })),
        _ => Err("saas requires connect, sync, status, or disconnect".into()),
    }
}

enum RulesAction {
    InstallPack {
        pack: session_guard::RulePack,
        action: Option<session_guard::PackAction>,
        scope: Scope,
        json: bool,
        home: Option<PathBuf>,
    },
    RemovePack {
        pack: session_guard::RulePack,
        scope: Scope,
        json: bool,
        home: Option<PathBuf>,
    },
    List {
        scope: Scope,
        json: bool,
        home: Option<PathBuf>,
    },
}

fn parse_rules(raw_args: &[OsString]) -> Result<Command, String> {
    let args: Vec<String> = raw_args
        .iter()
        .map(|a| a.to_str().map(str::to_owned).ok_or("non-UTF-8 argument"))
        .collect::<Result<_, _>>()?;
    let Some((sub, rest)) = args.split_first() else {
        return Err("rules requires install-pack, remove-pack, or list".into());
    };
    let mut pack = session_guard::RulePack::Trust;
    let mut action: Option<session_guard::PackAction> = None;
    let mut scope = Scope::User;
    let mut json = false;
    let mut home: Option<PathBuf> = None;
    let mut i = 0;
    while i < rest.len() {
        let (ignored, unprefixed) = strip_commented_flag(&rest[i]);
        match unprefixed.as_str() {
            "--pack" => {
                i += 1;
                let value = rest.get(i).ok_or("--pack requires a value")?;
                let parsed = session_guard::RulePack::parse(value)?;
                if !ignored {
                    pack = parsed;
                }
            }
            "--action" => {
                i += 1;
                let value = rest.get(i).ok_or("--action requires block or warn")?;
                let parsed = session_guard::PackAction::parse(value)?;
                if !ignored {
                    action = Some(parsed);
                }
            }
            "--scope" => {
                i += 1;
                let value = rest.get(i).ok_or("--scope requires repo, dir, or user")?;
                let parsed = Scope::resolve(value)?;
                if !ignored {
                    scope = parsed;
                }
            }
            "--home" => {
                i += 1;
                let value = PathBuf::from(rest.get(i).ok_or("--home requires a directory")?);
                if !ignored {
                    home = Some(value);
                }
            }
            "--json" => {
                if !ignored {
                    json = true;
                }
            }
            other => return Err(format!("unknown rules option: {other}")),
        }
        i += 1;
    }
    match sub.as_str() {
        "install-pack" => Ok(Command::Rules(RulesAction::InstallPack {
            pack,
            action,
            scope,
            json,
            home,
        })),
        "remove-pack" => {
            if action.is_some() {
                return Err("rules remove-pack does not accept --action".into());
            }
            Ok(Command::Rules(RulesAction::RemovePack {
                pack,
                scope,
                json,
                home,
            }))
        }
        "list" => {
            if action.is_some() {
                return Err("rules list does not accept --action".into());
            }
            Ok(Command::Rules(RulesAction::List { scope, json, home }))
        }
        _ => Err("rules requires install-pack, remove-pack, or list".into()),
    }
}

enum HarnessesAction {
    List {
        json: bool,
        home: Option<PathBuf>,
    },
    Schema,
    InstallHook {
        id: String,
        mode: Mode,
        home: Option<PathBuf>,
    },
}

fn parse_harnesses(raw_args: &[OsString]) -> Result<Command, String> {
    let args: Vec<String> = raw_args
        .iter()
        .map(|a| a.to_str().map(str::to_owned).ok_or("non-UTF-8 argument"))
        .collect::<Result<_, _>>()?;
    let Some((sub, rest)) = args.split_first() else {
        return Err("harnesses requires list, schema, or install-hook".into());
    };
    let mut json = false;
    let mut home: Option<PathBuf> = None;
    let mut id: Option<String> = None;
    let mut mode = Mode::Observe;
    let mut i = 0;
    while i < rest.len() {
        let (ignored, unprefixed) = strip_commented_flag(&rest[i]);
        match unprefixed.as_str() {
            "--json" => {
                if !ignored {
                    json = true;
                }
            }
            "--home" => {
                i += 1;
                let value = PathBuf::from(rest.get(i).ok_or("--home requires a directory")?);
                if !ignored {
                    home = Some(value);
                }
            }
            "--id" => {
                i += 1;
                let value = rest.get(i).ok_or("--id requires a harness ID")?.clone();
                if !ignored {
                    id = Some(value);
                }
            }
            "--mode" => {
                i += 1;
                let value = rest.get(i).ok_or("--mode requires observe or enforce")?;
                let parsed = match value.as_str() {
                    "observe" => Mode::Observe,
                    "enforce" => Mode::Enforce,
                    _ => return Err("--mode must be observe or enforce".into()),
                };
                if !ignored {
                    mode = parsed;
                }
            }
            other => return Err(format!("unknown harnesses option: {other}")),
        }
        i += 1;
    }
    match sub.as_str() {
        "list" => {
            if id.is_some() {
                return Err("harnesses list does not accept --id".into());
            }
            Ok(Command::Harnesses(HarnessesAction::List { json, home }))
        }
        "schema" => {
            if !rest.is_empty() {
                return Err("harnesses schema does not accept options".into());
            }
            Ok(Command::Harnesses(HarnessesAction::Schema))
        }
        "install-hook" => {
            let id = id.ok_or("harnesses install-hook requires --id ID")?;
            Ok(Command::Harnesses(HarnessesAction::InstallHook {
                id,
                mode,
                home,
            }))
        }
        _ => Err("harnesses requires list, schema, or install-hook".into()),
    }
}
