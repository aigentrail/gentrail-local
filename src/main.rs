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
    session_guard, status_line, tui, update,
};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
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
  gentrail doctor [--online] [--scope repo|dir|user] [--json] [--home DIRECTORY]
  gentrail saas login|connect|sync|status|disconnect --agent claude|codex|pi|omp|agy|all [--url HTTPS_URL] [--api-key KEY] [--scope repo|dir|user] [--days N|--all] [--strip-args] [--format json|protobuf] [--concurrency N] [--batch-size N] [--no-resume] [--reset-cursor] [--home DIRECTORY]
  gentrail history-import --agent claude|codex|pi|omp|agy|all|CUSTOM_ID [--connection claude|codex|pi|omp|agy] [--scope repo|dir|user] [--days N|--all] [--dry-run] [--json] [--strip-args] [--format json|protobuf] [--concurrency N] [--batch-size N] [--no-resume] [--reset-cursor] [--home DIRECTORY]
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
  gentrail status-line install|remove|uninstall|status [--scope repo|dir|user] [--dry-run] [--home DIRECTORY]
  gentrail plan-limits on|off|status [--home DIRECTORY]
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
  gentrail recommendations --workspace [--json] [--home DIRECTORY]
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
recommendations --workspace lists what your workspace sent to this computer and the state of each. It approves nothing.
fix --recommendation ID reviews one open suggestion. --dry-run prints the exact prompt without launching an agent.
PII counters cover normalized email, SSNs, cards, IBANs, phones and typed placeholders.
--as-of fixes the exclusive window end for deterministic comparisons.
The TUI defaults to the nearest Git worktree or current directory. Other commands default to user.
Local rules default to observe. Hosted setup installs hooks. It keeps an installed hook's mode, otherwise it enforces.
setup --mode observe reports tool outcomes without enforcing policies.
setup --import yes uploads the last 30 days of activity for this agent and scope.
Use --import no to skip history entirely. Omitting the flag previews locally.
saas login and saas connect save credentials and leave existing hooks unchanged. Live reporting also needs setup.
doctor checks the installation and says for each connected agent whether live reporting and enforcement are on.
doctor --online also asks the server to accept the saved credentials. Run it after setup and after an update.
eval binds a JSON event object to e. Evaluation errors are non-matches.
Explicit eval --mode enforce exits 1 for a match, 0 for a non-match.
hook reads one tool event from stdin. Errors fail open.
status-line install lets Gentrail keep the plan limits that Claude Code gives its status line. Your own status line command keeps running.
plan-limits off stops sending plan limits of connected agents to your own Gentrail Home. scan still shows them.
Observe hooks never enforce rules. Enforce: BLOCK exits 2, WARN adds agent context with exit 0.
status reports invocation settings and capabilities without reading transcripts. Use doctor for hooks and the account.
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
        agent: HistoryImportTarget,
        connection: Option<fix::Agent>,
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
    Recommendations {
        home: Option<PathBuf>,
        json: bool,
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
    StatusLine {
        action: hooks::Action,
        scope: Scope,
        home: Option<PathBuf>,
        preview: bool,
    },
    RunStatusLine {
        home: PathBuf,
        earlier: Option<String>,
    },
    PlanLimits {
        action: PlanLimitsAction,
        home: Option<PathBuf>,
    },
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

enum PlanLimitsAction {
    Switch(bool),
    Status,
    /// Started by a hook or a status line, with the limits on stdin.
    Send(fix::Agent),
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

/// Writes a formatted message to stdout through `write_output`.
macro_rules! write_text {
    ($($format:tt)*) => {
        write_output(format!($($format)*).as_bytes())
    };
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
            write_output(format!("gentrail {}\n", gentrail_local::VERSION).as_bytes())?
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
            connection,
            scope,
            options,
            json,
            home,
        } => {
            let (home, _) = scan_inputs(home, None)?;
            // A terminal upload error still has a useful partial receipt. Keep
            // numeric acknowledgements separate from the diagnostic on stderr.
            let progress = ImportProgressView::new(!json && !options.dry_run);
            let rejected = match agent {
                HistoryImportTarget::Builtin(ImportAgent::One(agent)) => {
                    let progress_cb = progress.callback(agent.name());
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
                HistoryImportTarget::Custom(harness_id) => {
                    let conn_agent = match connection {
                        Some(agent) => agent,
                        None if options.dry_run => fix::Agent::Claude,
                        None => {
                            let connected: Vec<fix::Agent> = fix::Agent::ALL
                                .into_iter()
                                .filter(|a| {
                                    gentrail_local::saas::Connection::load(&home, *a)
                                        .ok()
                                        .flatten()
                                        .is_some()
                                })
                                .collect();
                            match connected.as_slice() {
                                [only] => *only,
                                [] => {
                                    return Err(format!(
                                        "no SaaS connection configured to upload custom harness '{harness_id}'. Pass --connection <agent> after `gentrail saas login`."
                                    ));
                                }
                                _ => {
                                    return Err(format!(
                                        "multiple SaaS connections configured. Pass --connection claude|codex|pi|omp|agy for custom harness '{harness_id}'."
                                    ));
                                }
                            }
                        }
                    };
                    let progress_cb = progress.callback(&harness_id);
                    let result = gentrail_local::saas::import_custom_history_in_scope(
                        &home,
                        &harness_id,
                        conn_agent,
                        &options,
                        progress_cb.as_deref(),
                        std::time::SystemTime::now(),
                        &scope,
                    );
                    progress.finish();
                    let report = result?;
                    if json {
                        write_json(&report)?;
                    } else {
                        write_output(import_text(&report).as_bytes())?;
                        write_coverage(&report)?;
                    }
                    report.spans_rejected
                }
                HistoryImportTarget::Builtin(ImportAgent::All) => {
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
                            write_text!(
                                "Total (all, {}): {} session(s), {} tool call(s), {} model usage record(s) across {} harness(es).\n",
                                window_label(multi.window_days),
                                multi.sessions_found(),
                                multi.tool_calls_found(),
                                multi.usage_records_found(),
                                multi
                                    .reports
                                    .iter()
                                    .filter(|r| r.sessions_found > 0)
                                    .count(),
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
                            "\nOptional: connect to Gentrail SaaS for org dashboards and shared policies with `gentrail setup --agent NAME`.\n",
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
                        obj.insert("usage".to_owned(), result.report.usage_json());
                        obj.insert(
                            "diagnostics".to_owned(),
                            serde_json::to_value(
                                gentrail_local::diagnostics::ConfigDiagnostics::collect(&home),
                            )
                            .unwrap_or_else(|_| serde_json::json!({})),
                        );
                    }
                    result.report.add_local_counts(&mut val);
                    result.add_about_json(&mut val);
                    write_json(&val)?
                }
                ScanFormat::Json => {
                    let report = scan::scan_cached_sources(&home, end, &scope, sources)?;
                    write_json(&report.with_usage())?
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
            let upgrades = hooks::user_home()
                .map(|home| hooks::upgrades(&home, &Scope::User, false))
                .unwrap_or_default();
            let result = update::run(check_only)?;
            write_text!("{result}\n")?;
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
            let mut any_configured = false;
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
                write_text!(
                    "SaaS hook configured for {} ({} mode, {} scope).{kept} {}\n",
                    target_agent.name(),
                    mode.name(),
                    scope.name(),
                    hooks::reload_step(hook_agent)
                )?;
                gentrail_local::saas::refresh_policy(&home, target_agent, &conn);
                any_configured = true;
                write_output(status_line_hint(target_agent, hook_home).as_bytes())?;
                if !multi {
                    write_output(check_step(&scope, hook_home).as_bytes())?;
                }
                match setup_history(&home, target_agent, &scope, import, strip_args, !multi)? {
                    SetupHistoryOutcome::Complete => {}
                    SetupHistoryOutcome::NeedsImportAnswer => any_needs_import_answer = true,
                    SetupHistoryOutcome::Partial => any_partial = true,
                }
            }
            if multi {
                if any_configured {
                    let hook_home = explicit_home.then_some(home.as_path());
                    write_output(check_step(&scope, hook_home).as_bytes())?;
                }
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
                write_text!(
                    "Installed {} ({}) hook for '{}' at {}.\n",
                    spec.label,
                    mode.name(),
                    spec.id,
                    target.display()
                )?;
            }
        },
        Command::Saas(action) => match action {
            SaasAction::Login {
                agent,
                server,
                home,
            } => {
                let explicit_home = home.clone();
                let home = home.or_else(hooks::user_home).ok_or("HOME is not set")?;
                let conn = gentrail_local::saas::desktop_login(&home, agent, &server, |url| {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "Open this link in your browser to approve:\n  {url}"
                    );
                })?;
                let out = format!(
                    "Saved credentials for {} at {}. Hook settings unchanged.\n{}",
                    agent.name(),
                    conn.endpoint,
                    check_step(&Scope::User, explicit_home.as_deref()),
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
                let explicit_home = home.clone();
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
                write_text!(
                    "Saved credentials for {} at {} ({}). Hook settings unchanged.\n{}",
                    agent.name(),
                    conn.endpoint,
                    path.display(),
                    check_step(&Scope::User, explicit_home.as_deref())
                )?;
                write_output(status_line_hint(agent, explicit_home.as_deref()).as_bytes())?;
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
                let progress = ImportProgressView::new(!options.dry_run);
                let rejected = match agent {
                    ImportAgent::One(agent) => {
                        let progress_cb = progress.callback(agent.name());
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
                        write_text!(
                            "{}  {}  (agent: {}, ingest: {}, when_unreachable: {}, SaaS user hook: {})\n",
                            conn.client,
                            conn.endpoint,
                            conn.agent_id,
                            conn.trace_url(),
                            conn.when_unreachable.as_str(),
                            hooks::saas_status(hook_agent, hook_home)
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
                    write_text!("Disconnected {}.\n", agent.name())?;
                } else {
                    write_text!("No SaaS connection found for {}.\n", agent.name())?;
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
            let home = hooks::user_home();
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
            let detector = || match (presidio, hooks::user_home()) {
                (None, Some(home)) => presidio::Client::for_text(&home),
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
            let home = home.or_else(hooks::user_home);
            // Only this agent's session file has plan limits.
            if let (Some(fix::Agent::Codex), Some(home), false) = (agent, &home, agy) {
                let mut event = Vec::new();
                std::io::stdin()
                    .take(INPUT_BYTES_MAX + 1)
                    .read_to_end(&mut event)
                    .map_err(|_| "cannot read hook input")?;
                let outcome =
                    hook::run_for_agent(&scope, Some(home), mode, agent, &mut event.as_slice());
                let answered = answer_hook(outcome);
                gentrail_local::saas::plan_limits::after_hook(home, event);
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
            return answer_hook(hook::run_for_agent(
                &scope,
                home.as_deref(),
                mode,
                agent,
                &mut std::io::stdin().lock(),
            ));
        }
        Command::StatusLine {
            action,
            scope,
            home,
            preview,
        } => {
            let report = status_line::change(action, &scope, home.as_deref(), preview)?;
            let (home, _) = scan_inputs(home, None)?;
            write_output(status_line_text(action, preview, &report, &home).as_bytes())?;
        }
        Command::RunStatusLine { home, earlier } => {
            let mut input = Vec::new();
            // Whatever was read still goes to the person's own command.
            let _ = std::io::stdin().lock().read_to_end(&mut input);
            return status_line::run(&home, earlier.as_deref(), &input);
        }
        Command::Recommendations { home, json } => {
            let (home, _) = scan_inputs(home, None)?;
            workspace_recommendations(&home, json)?;
        }
        Command::PlanLimits { action, home } => {
            let (home, _) = scan_inputs(home, None)?;
            match action {
                PlanLimitsAction::Send(agent) => {
                    gentrail_local::saas::plan_limits::send(&home, agent, std::io::stdin().lock());
                }
                PlanLimitsAction::Switch(enabled) => {
                    gentrail_local::saas::plan_limits::set_enabled(&home, enabled)?;
                    write_output(plan_limits_text(&home).as_bytes())?;
                }
                PlanLimitsAction::Status => write_output(plan_limits_text(&home).as_bytes())?,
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
    type OptionsParser = fn(&[OsString]) -> Result<Command, String>;
    let parse_options: Option<OptionsParser> = match command {
        "doctor" => Some(parse_doctor),
        "history-import" => Some(parse_history_import),
        "replay" => Some(parse_replay),
        "feedback" => Some(parse_feedback),
        "saas" => Some(parse_saas),
        "rules" => Some(parse_rules),
        "harnesses" => Some(parse_harnesses),
        "setup" => Some(parse_setup),
        "status-line" => Some(parse_status_line),
        "plan-limits" => Some(parse_plan_limits),
        "recommendations" => Some(parse_recommendations),
        _ => None,
    };
    if let Some(parse_options) = parse_options {
        if arguments.iter().any(|a| a == "--help" || a == "-h") {
            return Ok(Command::Help);
        }
        return parse_options(&arguments[1..]);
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
        return Err("unknown command. Run gentrail --help for the list".into());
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
        match (command, name) {
            ("hook", "--agy") if !agy && inline.is_none() => {
                keep(ignored, &mut agy, true);
                continue;
            }
            ("hooks", "--protection") if !protection && inline.is_none() => {
                keep(ignored, &mut protection, true);
                continue;
            }
            ("scan", "--recommendations") if !recommendations && inline.is_none() => {
                keep(ignored, &mut recommendations, true);
                continue;
            }
            ("hooks", "--ask" | "--tokenize") if inline.is_none() => {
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
            ("scan", "--text" | "--json") => {
                if inline.is_some() || (!ignored && format.is_some()) {
                    return Err("unknown, duplicate, or conflicting option".into());
                }
                let chosen = if name == "--text" {
                    ScanFormat::Text
                } else {
                    ScanFormat::Json
                };
                keep(ignored, &mut format, Some(chosen));
                continue;
            }
            ("connect", "--dry-run" | "--yes") | ("fix", "--dry-run") => {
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
            _ => {}
        }
        let inline = inline.map(OsString::from);
        let value = inline
            .as_ref()
            .or_else(|| arguments.next())
            .ok_or("option requires a value")?;
        let text = |err: &str| value.to_str().ok_or_else(|| err.to_owned());
        match (command, name) {
            (
                "mcp" | "hook" | "hooks" | "scan" | "status" | "tui" | "connect" | "fix",
                "--scope",
            ) if scope.is_none() => {
                scope = Some(text("--scope must be repo, dir, or user")?.to_owned());
            }
            (command, "--mode")
                if !matches!(
                    command,
                    "activity" | "backup" | "restore" | "mcp" | "verify" | "fix"
                ) && mode.is_none() =>
            {
                mode = Some(parse_mode(value.to_str().unwrap_or_default())?);
            }
            ("fix", "--recommendation") if recommendation.is_none() => {
                recommendation = Some(text("expected a recommendation ID")?.to_owned());
            }
            ("fix" | "hook", "--agent") if agent.is_none() => {
                agent = Some(fix::Agent::parse(text("--agent must be UTF-8")?)?);
            }
            ("hooks" | "verify" | "scan", "--agent") if selection.is_none() => {
                selection = Some(match text("--agent must be UTF-8")? {
                    "all" => hooks::Selection::All,
                    name => hooks::Selection::One(hooks::Agent::parse(name)?),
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
                end = Some(text("--as-of must be RFC3339")?.to_owned());
            }
            ("connect", "--history-target") if history_target.is_none() => {
                history_target = Some(text("history target must be UTF-8")?.to_owned());
            }
            ("connect", "--endpoint") if connect_options.endpoint.is_none() => {
                connect_options.endpoint = Some(text("endpoint must be UTF-8")?.to_owned());
            }
            ("connect", "--output") if connect_options.output.is_none() => {
                connect_options.output = Some(PathBuf::from(value));
            }
            ("eval", "--condition") if rule.is_none() => {
                rule = Some(RuleInput::Condition(PathBuf::from(value)));
            }
            ("eval", "--expression") if rule.is_none() => {
                rule = Some(RuleInput::Expression(text("CEL must be UTF-8")?.to_owned()));
            }
            ("eval", "--event") if event.is_none() => event = Some(PathBuf::from(value)),
            _ => return Err("unknown, duplicate, or conflicting option".into()),
        }
    }
    let resolve_scope = || Scope::resolve(scope.as_deref().unwrap_or("user"));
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
            scope: resolve_scope()?,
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
    match command {
        "fix" => Ok(Command::Fix {
            home,
            end,
            scope: resolve_scope()?,
            agent,
            dry_run,
            recommendation,
        }),
        "hooks" => Ok(Command::Hooks {
            action: hook_action.ok_or("hooks requires install, remove, uninstall, or status")?,
            selection: selection.unwrap_or(hooks::Selection::All),
            scope: resolve_scope()?,
            mode,
            home,
        }),
        "connect" => {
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
                scope: resolve_scope()?,
                options: connect_options,
                history_target,
            })
        }
        "hook" => Ok(Command::Hook {
            agy,
            agent,
            home,
            scope: resolve_scope()?,
            mode,
        }),
        "status" => Ok(Command::Status {
            scope: resolve_scope()?,
            mode,
        }),
        "tui" => Ok(Command::Tui {
            home,
            end,
            scope: match scope {
                Some(name) => Scope::resolve(&name)?,
                None => Scope::tui_default()?,
            },
            mode,
            theme: theme.unwrap_or(tui::Theme::Auto),
        }),
        "scan" => Ok(Command::Scan {
            home,
            end,
            scope: resolve_scope()?,
            selection,
            format,
            recommendations,
        }),
        _ => Ok(Command::Evaluate {
            rule: rule.ok_or("eval requires --condition or --expression")?,
            event: event.ok_or("eval requires --event")?,
            mode,
        }),
    }
}

fn scan_inputs(
    home: Option<PathBuf>,
    end: Option<String>,
) -> Result<(PathBuf, Option<DateTime<Utc>>), String> {
    let home = home
        .or_else(hooks::user_home)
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

const NON_UTF8: &str = "non-UTF-8 argument";
const HOME_MISSING: &str = "--home requires a directory";

/// Walks a subcommand's options. A `--/flag` or `-/flag` prefix comments a
/// flag out. Parsers that honor it still consume the flag's value but do not
/// apply it.
struct ArgCursor<'a> {
    rest: &'a [OsString],
}

impl<'a> ArgCursor<'a> {
    fn new(rest: &'a [OsString]) -> Self {
        Self { rest }
    }

    /// Rejects every non-UTF-8 argument before any option is interpreted.
    fn utf8(rest: &'a [OsString], error: &str) -> Result<Self, String> {
        if rest.iter().any(|argument| argument.to_str().is_none()) {
            return Err(error.into());
        }
        Ok(Self { rest })
    }

    fn next_os(&mut self) -> Option<&'a OsString> {
        let (first, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(first)
    }

    fn flag(&mut self, non_utf8: &str) -> Result<Option<&'a str>, String> {
        self.next_os()
            .map(|argument| argument.to_str().ok_or_else(|| non_utf8.to_owned()))
            .transpose()
    }

    /// The next flag without its comment prefix, and whether it was commented out.
    fn commented_flag(&mut self, non_utf8: &str) -> Result<Option<(bool, String)>, String> {
        Ok(self.flag(non_utf8)?.map(strip_commented_flag))
    }

    fn value(&mut self, missing: &str) -> Result<&'a str, String> {
        self.next_os()
            .and_then(|value| value.to_str())
            .ok_or_else(|| missing.to_owned())
    }

    fn path(&mut self, missing: &str) -> Result<PathBuf, String> {
        self.next_os()
            .map(PathBuf::from)
            .ok_or_else(|| missing.to_owned())
    }

    /// `--days N`, where 0 means all history.
    fn days(&mut self) -> Result<Option<u32>, String> {
        let value = self.value("--days requires a non-negative integer")?;
        let days = value
            .parse::<u32>()
            .map_err(|_| format!("invalid --days value: {value}"))?;
        Ok((days != 0).then_some(days))
    }

    fn positive_usize(&mut self, flag: &str) -> Result<usize, String> {
        let value = self.value(&format!("{flag} requires a positive integer"))?;
        match value.parse::<usize>() {
            Ok(0) => Err(format!("{flag} must be at least 1")),
            Ok(parsed) => Ok(parsed),
            Err(_) => Err(format!("invalid {flag} value: {value}")),
        }
    }

    /// Parses an import/sync option shared by `history-import` and `saas`.
    fn import_option(
        &mut self,
        flag: &str,
        ignored: bool,
        options: &mut gentrail_local::saas::ImportOptions,
    ) -> Result<bool, String> {
        match flag {
            "--days" => keep(ignored, &mut options.window_days, self.days()?),
            "--all" => keep(ignored, &mut options.window_days, None),
            "--strip-args" => keep(ignored, &mut options.strip_args, true),
            "--concurrency" => {
                let parsed = self.positive_usize("--concurrency")?;
                keep(ignored, &mut options.concurrency, parsed);
            }
            "--batch-size" => {
                let parsed = self.positive_usize("--batch-size")?;
                keep(ignored, &mut options.batch_spans, parsed);
            }
            "--format" => {
                let parsed = gentrail_local::saas::OtlpWireFormat::parse(
                    self.value("--format requires json or protobuf")?,
                )?;
                keep(ignored, &mut options.wire_format, parsed);
            }
            "--no-resume" => keep(ignored, &mut options.resume, false),
            "--reset-cursor" => keep(ignored, &mut options.reset_cursor, true),
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// Applies a parsed option unless its flag was commented out.
fn keep<T>(ignored: bool, slot: &mut T, value: T) {
    if !ignored {
        *slot = value;
    }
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

fn parse_mode(value: &str) -> Result<Mode, String> {
    match value {
        "observe" => Ok(Mode::Observe),
        "enforce" => Ok(Mode::Enforce),
        _ => Err("--mode must be observe or enforce".into()),
    }
}

fn parse_doctor(raw_args: &[OsString]) -> Result<Command, String> {
    let mut scope = Scope::User;
    let mut home = None;
    let mut online = false;
    let mut json = false;
    let mut args = ArgCursor::new(raw_args);
    while let Some(flag) = args.flag(NON_UTF8)? {
        match flag {
            "--scope" => {
                scope = Scope::resolve(args.value("--scope requires repo, dir, or user")?)?
            }
            "--home" => home = Some(args.path(HOME_MISSING)?),
            "--online" => online = true,
            "--json" => json = true,
            _ => return Err(format!("unknown doctor option: {flag}")),
        }
    }
    Ok(Command::Doctor {
        scope,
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

/// Accounts for every history file, and after a resume for every span.
fn write_file_totals(report: &gentrail_local::saas::HistoryImportReport) -> Result<(), String> {
    if let Some(line) = report.coverage.summary(&report.agent, report.dry_run) {
        write_output(format!("{line}\n").as_bytes())?;
    }
    if report.coverage.already_imported > 0 {
        write_text!(
            "All spans ({}): {}. This run submitted {}, and earlier runs uploaded {} from the files already imported.\n",
            report.agent,
            report.spans_submitted + report.spans_already_imported,
            report.spans_submitted,
            report.spans_already_imported,
        )?;
    }
    Ok(())
}

fn write_coverage(report: &gentrail_local::saas::HistoryImportReport) -> Result<(), String> {
    write_file_totals(report)?;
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
        Some(hint) => write_text!("{hint}\n"),
        None => Ok(()),
    }
}

fn write_unconnected(multi: &gentrail_local::saas::MultiHistoryImportReport) -> Result<(), String> {
    match multi.unconnected() {
        Some(agents) => write_text!(
            "Skipped unconnected agents with local sessions: {agents}. Connect them with `gentrail saas login --agent <name>`.\n"
        ),
        None => Ok(()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProgressStyle {
    Off,
    /// Redraws a few lines in place.
    Terminal,
    /// Adds a line now and then, so that a long import in a log looks alive.
    Log,
}

/// Import progress on stderr. Standard output only gets the final report.
struct ImportProgressView {
    style: ProgressStyle,
    /// Time of the last update and the lines it left on the terminal.
    last: Mutex<(Instant, usize)>,
}

impl ImportProgressView {
    const REDRAW_EVERY: Duration = Duration::from_millis(120);
    const LOG_EVERY: Duration = Duration::from_secs(30);

    fn new(show: bool) -> Self {
        let style = if !show {
            ProgressStyle::Off
        } else if std::io::stderr().is_terminal()
            && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
        {
            ProgressStyle::Terminal
        } else {
            ProgressStyle::Log
        };
        Self {
            style,
            last: Mutex::new((Instant::now(), 0)),
        }
    }

    fn update(&self, label: &str, p: gentrail_local::saas::ImportProgress) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let (at, drawn) = *last;
        let mut stderr = std::io::stderr().lock();
        if self.style == ProgressStyle::Log {
            if at.elapsed() >= Self::LOG_EVERY {
                let _ = writeln!(stderr, "{}.", p.lines(label).join(". "));
                *last = (Instant::now(), 0);
            }
        } else if drawn == 0 || at.elapsed() >= Self::REDRAW_EVERY {
            // A full last column would wrap on some terminals.
            let width = match crossterm::terminal::size() {
                Ok((columns, _)) if columns > 0 => columns.max(20),
                _ => 80,
            };
            let block = p.block(label, usize::from(width) - 1);
            let _ = write!(stderr, "{}{}", erase(drawn), block.join("\n"));
            let _ = stderr.flush();
            *last = (Instant::now(), block.len());
        }
    }

    fn callback<'a>(
        &'a self,
        label: &'a str,
    ) -> Option<Box<dyn Fn(gentrail_local::saas::ImportProgress) + Sync + 'a>> {
        (self.style != ProgressStyle::Off)
            .then(|| Box::new(move |p| self.update(label, p)) as Box<dyn Fn(_) + Sync>)
    }

    fn multi_callback(
        &self,
    ) -> Option<Box<dyn Fn(fix::Agent, gentrail_local::saas::ImportProgress) + Sync + '_>> {
        (self.style != ProgressStyle::Off).then(|| {
            Box::new(|agent: fix::Agent, p| self.update(agent.name(), p))
                as Box<dyn Fn(_, _) + Sync>
        })
    }

    /// Clears the terminal lines, so that only the report stays.
    fn finish(&self) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let _ = write!(std::io::stderr().lock(), "{}", erase(last.1));
        last.1 = 0;
    }
}

/// Returns to the start of the last `lines` lines and clears them.
fn erase(lines: usize) -> String {
    match lines {
        0 => String::new(),
        1 => "\r\x1b[J".to_owned(),
        _ => format!("\r\x1b[{}A\x1b[J", lines - 1),
    }
}

enum HistoryImportTarget {
    Builtin(ImportAgent),
    Custom(String),
}

fn parse_history_import(raw_args: &[OsString]) -> Result<Command, String> {
    let mut agent = HistoryImportTarget::Builtin(ImportAgent::One(fix::Agent::Claude));
    let mut connection = None;
    let mut options = gentrail_local::saas::ImportOptions::default();
    let mut json = false;
    let mut scope = None;
    let mut home = None;
    let mut args = ArgCursor::new(raw_args);
    while let Some(flag) = args.flag(NON_UTF8)? {
        if args.import_option(flag, false, &mut options)? {
            continue;
        }
        match flag {
            "--agent" => {
                let raw = args.value("--agent requires a harness name or all")?;
                agent = match ImportAgent::parse(raw) {
                    Ok(builtin) => HistoryImportTarget::Builtin(builtin),
                    Err(_) if !raw.is_empty() && !raw.starts_with('-') => {
                        HistoryImportTarget::Custom(raw.to_owned())
                    }
                    Err(err) => return Err(err),
                };
            }
            "--connection" => {
                connection = Some(fix::Agent::parse(
                    args.value("--connection requires claude, codex, pi, omp, or agy")?,
                )?);
            }
            "--scope" if scope.is_none() => {
                scope = Some(Scope::resolve(
                    args.value("--scope requires repo, dir, or user")?,
                )?)
            }
            "--dry-run" => options.dry_run = true,
            "--json" => json = true,
            "--home" => home = Some(args.path(HOME_MISSING)?),
            _ => return Err(format!("unknown history-import option: {flag}")),
        }
    }
    Ok(Command::HistoryImport {
        agent,
        connection,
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
    let mut args = ArgCursor::new(raw_args);
    while let Some(flag) = args.flag(NON_UTF8)? {
        match flag {
            "--expression" => {
                expression = Some(args.value("--expression requires a CEL string")?.to_owned())
            }
            "--fault-suite" => fault_suite = true,
            "--home" => home = Some(args.path(HOME_MISSING)?),
            _ => return Err(format!("unknown replay option: {flag}")),
        }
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
    let mut args = ArgCursor::new(raw_args);
    while let Some(flag) = args.flag(NON_UTF8)? {
        match flag {
            "--output" => output = args.path("--output requires a path")?,
            "--scope" => scope = Some(args.value("--scope requires repo, dir, or user")?),
            "--note" => note = Some(args.value("--note requires text")?.to_owned()),
            "--stdout" | "--json" => stdout = true,
            "--home" => home = Some(args.path(HOME_MISSING)?),
            _ => return Err(format!("unknown feedback option: {flag}")),
        }
    }
    Ok(Command::Feedback {
        output,
        scope: Scope::resolve(scope.unwrap_or("user"))?,
        home,
        note,
        stdout,
    })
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
fn status_line_hint(agent: fix::Agent, home: Option<&Path>) -> &'static str {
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
    use gentrail_local::saas::plan_limits::{self, Delivery};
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

fn plan_limits_text(home: &Path) -> String {
    use gentrail_local::saas::plan_limits::{self, Delivery};
    let mut text = if plan_limits::enabled(home) {
        "Plan limits of connected agents are sent to your own Gentrail Home. To stop that, run `gentrail plan-limits off`.\n"
    } else {
        "Plan limits are not sent. To send them again, run `gentrail plan-limits on`.\n"
    }
    .to_owned();
    for agent in plan_limits::AGENTS {
        let state = match plan_limits::delivery(home, agent) {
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
    }
    text
}

fn check_step(scope: &Scope, home: Option<&Path>) -> String {
    format!(
        "Check live reporting and enforcement with: {}\n",
        gentrail_local::doctor::command(scope, home)
    )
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
    let progress = ImportProgressView::new(!options.dry_run);
    let progress_cb = progress.callback(agent.name());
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
            write_text!(
                "Last 30 days ({}) · Sessions found: {} · Tool calls: {}. No history uploaded.\nRun setup again with --import yes to send model usage and tool calls with masked arguments (add --strip-args for metadata-only), or --import no to skip.\n",
                agent.name(),
                report.sessions_found,
                report.tool_calls_found,
            )?;
            if emit_status_line {
                write_output(b"gentrail setup status: needs-import-answer\n")?;
            }
            return Ok(SetupHistoryOutcome::NeedsImportAnswer);
        }
        write_output(b"No new sessions found in the last 30 days.\n")?;
    } else {
        write_text!(
            "History spans ({}): {}. Sessions resumed: {}.\n",
            agent.name(),
            report.span_summary(),
            report.sessions_skipped_resumed,
        )?;
        write_file_totals(&report)?;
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
    let mut args = ArgCursor::new(raw_args);
    while let Some((ignored, flag)) = args.commented_flag("argument must be UTF-8")? {
        if flag == "--strip-args" {
            keep(ignored, &mut strip_args, true);
            continue;
        }
        let value = args.value(&format!("{flag} requires a value"))?;
        if ignored {
            continue;
        }
        match flag.as_str() {
            "--agent" if agent.is_none() => agent = Some(ImportAgent::parse(value)?),
            "--server" | "--url" if server.is_none() => server = Some(value.to_owned()),
            "--home" if home.is_none() => home = Some(PathBuf::from(value)),
            "--scope" if scope.is_none() => scope = Some(Scope::resolve(value)?),
            "--mode" if mode.is_none() => mode = Some(parse_mode(value)?),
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
    const INVALID: &str = "invalid UTF-8 argument";
    let mut args = ArgCursor::utf8(raw_args, INVALID)?;
    let Some(sub) = args.flag(INVALID)? else {
        return Err("saas requires login, connect, sync, status, or disconnect".into());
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
    while let Some((ignored, flag)) = args.commented_flag(INVALID)? {
        if args.import_option(flag.as_str(), ignored, &mut sync_options)? {
            continue;
        }
        match flag.as_str() {
            "--help" | "-h" => {
                if !ignored {
                    return Ok(Command::Help);
                }
            }
            "--agent" => {
                let parsed = ImportAgent::parse(args.value("--agent requires a value")?)?;
                keep(ignored, &mut agent, Some(parsed));
            }
            "--server" | "--url" => keep(
                ignored,
                &mut server,
                Some(args.value("--server requires a value")?.to_owned()),
            ),
            "--api-key" => keep(
                ignored,
                &mut api_key,
                Some(args.value("--api-key requires a value")?.to_owned()),
            ),
            "--ingest" => keep(
                ignored,
                &mut ingest,
                Some(args.value("--ingest requires a value")?.to_owned()),
            ),
            "--when-unreachable" => {
                let value = args.value("--when-unreachable requires a value")?;
                let parsed = gentrail_local::saas::WhenUnreachable::parse(value)?;
                keep(ignored, &mut when_unreachable, parsed);
            }
            "--scope" => {
                let parsed = Scope::resolve(args.value("--scope requires a value")?)?;
                keep(ignored, &mut scope, parsed);
            }
            "--home" => keep(
                ignored,
                &mut home,
                Some(args.path("--home requires a value")?),
            ),
            "--as-of" => keep(
                ignored,
                &mut end,
                Some(args.value("--as-of requires a value")?.to_owned()),
            ),
            other => return Err(format!("unknown saas option: {other}")),
        }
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

    match sub {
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
        _ => Err("saas requires login, connect, sync, status, or disconnect".into()),
    }
}

fn parse_status_line(raw_args: &[OsString]) -> Result<Command, String> {
    const ACTIONS: &str = "status-line requires install, remove, uninstall, or status";
    let mut args = ArgCursor::new(raw_args);
    let action = args.flag(NON_UTF8)?.ok_or(ACTIONS)?;
    let (mut scope, mut home, mut preview, mut earlier) = (Scope::User, None, false, None);
    while let Some(flag) = args.flag(NON_UTF8)? {
        match (action, flag) {
            (_, "--home") => home = Some(args.path(HOME_MISSING)?),
            ("run", "--earlier") => {
                earlier = Some(args.value("--earlier requires a command")?.to_owned());
            }
            ("install" | "remove" | "uninstall" | "status", "--scope") => {
                scope = Scope::resolve(args.value("--scope must be repo, dir, or user")?)?;
            }
            ("install" | "remove" | "uninstall", "--dry-run") => preview = true,
            _ => return Err(format!("unknown status-line option: {flag}")),
        }
    }
    let action = match action {
        // What the installed command calls.
        "run" => {
            let home = home.or_else(hooks::user_home).ok_or(HOME_MISSING)?;
            return Ok(Command::RunStatusLine { home, earlier });
        }
        "install" => hooks::Action::Install,
        "remove" | "uninstall" => hooks::Action::Remove,
        "status" => hooks::Action::Status,
        _ => return Err(ACTIONS.into()),
    };
    Ok(Command::StatusLine {
        action,
        scope,
        home,
        preview,
    })
}

fn parse_recommendations(raw_args: &[OsString]) -> Result<Command, String> {
    let mut args = ArgCursor::new(raw_args);
    let (mut home, mut json, mut workspace) = (None, false, false);
    while let Some(flag) = args.flag(NON_UTF8)? {
        match flag {
            "--home" => home = Some(args.path(HOME_MISSING)?),
            "--json" => json = true,
            "--workspace" => workspace = true,
            _ => return Err(format!("unknown recommendations option: {flag}")),
        }
    }
    if !workspace {
        return Err("recommendations requires --workspace. Use scan for local suggestions".into());
    }
    Ok(Command::Recommendations { home, json })
}

/// Shows the list and the state. It has no way to approve: an agent could
/// approve text for itself.
fn workspace_recommendations(home: &Path, json: bool) -> Result<(), String> {
    let view = gentrail_local::saas::suggestions::open(home)?;
    if json {
        return write_json(&serde_json::json!({
            "schema_version": 1,
            "signed_in": view.signed_in,
            "problem": view.problem.map(|problem| problem.text()),
            "suggestions": view.entries.iter().map(|entry| {
                let item = entry.recommendation();
                let [(_, here), (_, theirs)] = entry.counts();
                serde_json::json!({
                    // An unknown suggestion shows nothing that the workspace wrote.
                    "id": item.as_ref().map(|item| &item.id),
                    "agent": item.as_ref().map(|item| &item.agent),
                    "title": item.as_ref().map(|item| item.suggestion()),
                    "status": entry.status(),
                    "state": entry.state_text(),
                    "sent": entry.sent,
                    "this_computer": here,
                    "workspace": theirs,
                    "result": entry.outcome_text(),
                })
            }).collect::<Vec<_>>(),
        }));
    }
    let mut text = String::new();
    if !view.signed_in {
        text.push_str(gentrail_local::saas::suggestions::Problem::SignIn.text());
        text.push('\n');
    } else {
        if let Some(problem) = view.problem {
            text.push_str(problem.text());
            text.push('\n');
        }
        if view.unsent() {
            text.push_str("Some changes are not sent yet. They are sent the next time.\n");
        }
        if view.entries.is_empty() && view.problem.is_none() {
            text.push_str("Nothing was sent to this computer.\n");
        }
        for entry in &view.entries {
            match entry.recommendation() {
                Some(item) => {
                    text.push_str(&format!(
                        "{}  {} · {}\n  {}\n",
                        item.id,
                        item.agent,
                        item.suggestion(),
                        entry.state_text()
                    ));
                    for (label, count) in entry.counts() {
                        text.push_str(&format!("  {label}: {count}\n"));
                    }
                    if let Some(result) = entry.outcome_text() {
                        text.push_str(&format!("  Result: {result}\n"));
                    }
                }
                None => {
                    text.push_str(entry.state_text());
                    text.push('\n');
                }
            }
        }
        if !view.entries.is_empty() {
            text.push_str("To review one, run gentrail, open Suggestions and press w.\n");
        }
    }
    write_output(text.as_bytes())
}

fn parse_plan_limits(raw_args: &[OsString]) -> Result<Command, String> {
    const ACTIONS: &str = "plan-limits requires on, off, or status";
    let mut args = ArgCursor::new(raw_args);
    let action = args.flag(NON_UTF8)?.ok_or(ACTIONS)?;
    let (mut home, mut agent) = (None, None);
    while let Some(flag) = args.flag(NON_UTF8)? {
        match (action, flag) {
            (_, "--home") => home = Some(args.path(HOME_MISSING)?),
            ("send", "--agent") => {
                agent = Some(fix::Agent::parse(args.value("--agent requires a value")?)?);
            }
            _ => return Err(format!("unknown plan-limits option: {flag}")),
        }
    }
    let action = match action {
        "on" => PlanLimitsAction::Switch(true),
        "off" => PlanLimitsAction::Switch(false),
        "status" => PlanLimitsAction::Status,
        "send" => PlanLimitsAction::Send(agent.ok_or("--agent requires a value")?),
        _ => return Err(ACTIONS.into()),
    };
    Ok(Command::PlanLimits { action, home })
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
    let mut args = ArgCursor::utf8(raw_args, NON_UTF8)?;
    let Some(sub) = args.flag(NON_UTF8)? else {
        return Err("rules requires install-pack, remove-pack, or list".into());
    };
    let mut pack = session_guard::RulePack::Trust;
    let mut action: Option<session_guard::PackAction> = None;
    let mut scope = Scope::User;
    let mut json = false;
    let mut home: Option<PathBuf> = None;
    while let Some((ignored, flag)) = args.commented_flag(NON_UTF8)? {
        match flag.as_str() {
            "--pack" => {
                let parsed =
                    session_guard::RulePack::parse(args.value("--pack requires a value")?)?;
                keep(ignored, &mut pack, parsed);
            }
            "--action" => {
                let value = args.value("--action requires block or warn")?;
                keep(
                    ignored,
                    &mut action,
                    Some(session_guard::PackAction::parse(value)?),
                );
            }
            "--scope" => {
                let parsed = Scope::resolve(args.value("--scope requires repo, dir, or user")?)?;
                keep(ignored, &mut scope, parsed);
            }
            "--home" => keep(ignored, &mut home, Some(args.path(HOME_MISSING)?)),
            "--json" => keep(ignored, &mut json, true),
            other => return Err(format!("unknown rules option: {other}")),
        }
    }
    match sub {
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
    let mut args = ArgCursor::utf8(raw_args, NON_UTF8)?;
    let Some(sub) = args.flag(NON_UTF8)? else {
        return Err("harnesses requires list, schema, or install-hook".into());
    };
    let mut json = false;
    let mut home: Option<PathBuf> = None;
    let mut id: Option<String> = None;
    let mut mode = Mode::Observe;
    while let Some((ignored, flag)) = args.commented_flag(NON_UTF8)? {
        match flag.as_str() {
            "--json" => keep(ignored, &mut json, true),
            "--home" => keep(ignored, &mut home, Some(args.path(HOME_MISSING)?)),
            "--id" => keep(
                ignored,
                &mut id,
                Some(args.value("--id requires a harness ID")?.to_owned()),
            ),
            "--mode" => {
                let parsed = parse_mode(args.value("--mode requires observe or enforce")?)?;
                keep(ignored, &mut mode, parsed);
            }
            other => return Err(format!("unknown harnesses option: {other}")),
        }
    }
    match sub {
        "list" => {
            if id.is_some() {
                return Err("harnesses list does not accept --id".into());
            }
            Ok(Command::Harnesses(HarnessesAction::List { json, home }))
        }
        "schema" => {
            if raw_args.len() > 1 {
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
