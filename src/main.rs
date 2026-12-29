mod cli;
mod tokenize;

use cli::{Command, ProtectionMode, scan_inputs, write_json, write_output, write_text};
use gentrail_local::{
    guard, hooks, legacy,
    scope::{Mode, Scope},
    status_line, tui, update,
};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::process::ExitCode;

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
  gentrail scan [--agent claude|claude-code|codex|pi|omp|agy|all] [--reviewer claude|codex|pi|omp|agy|none] [--scope repo|dir|user] [--mode observe] [--home DIRECTORY] [--as-of RFC3339] [--text|--json] [--recommendations] [--progress]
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
--recommendations includes ranked suggestions, diagnostics, and reviewer status in JSON.
--reviewer NAME starts that agent to replace the local suggestions with its own. It can read your session logs and uses your plan or API credit.
Without --reviewer, scan starts no agent, also if you chose one in the TUI. If the review fails, scan shows the local suggestions and exits 2.
--progress writes ongoing scan status to stderr even when stderr is redirected. Scans over 2s report progress automatically.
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
        cli::parse::parse(arguments)?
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
        } => cli::scan::run_doctor(scope, home, online, json)?,
        Command::HistoryImport {
            agent,
            connection,
            scope,
            options,
            json,
            home,
        } => return cli::saas::run_history_import(agent, connection, scope, options, json, home),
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
        } => cli::scan::run_feedback(output, scope, home, note, stdout)?,
        Command::Scan {
            home,
            end,
            scope,
            selection,
            format,
            recommendations,
            reviewer,
            progress,
        } => cli::scan::run_scan(
            home,
            end,
            scope,
            selection,
            format,
            recommendations,
            reviewer,
            progress,
        )?,
        Command::Fix {
            home,
            end,
            scope,
            agent,
            dry_run,
            recommendation,
        } => cli::scan::run_fix(home, end, scope, agent, dry_run, recommendation)?,
        Command::Connect {
            home,
            end,
            scope,
            options,
            history_target,
        } => cli::scan::run_connect(home, end, scope, options, history_target)?,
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
            return cli::saas::run_setup(
                agent,
                mode,
                scope,
                import,
                strip_args,
                login_timeout,
                server,
                home,
            );
        }
        Command::Rules(action) => cli::hooks::run_rules(action)?,
        Command::Harnesses(action) => cli::hooks::run_harnesses(action)?,
        Command::Saas(action) => return cli::saas::run_saas(action),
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
        } => cli::hooks::run_hooks(action, selection, scope, mode, home)?,
        Command::Pii {
            action,
            input,
            presidio,
        } => cli::hooks::run_pii(action, input, presidio)?,
        Command::Hook {
            home,
            scope,
            mode,
            agy,
            agent,
        } => return cli::hooks::run_hook(home, scope, mode, agy, agent),
        Command::StatusLine {
            action,
            scope,
            home,
            preview,
        } => cli::hooks::run_status_line(action, scope, home, preview)?,
        Command::RunStatusLine { home, earlier } => {
            let mut input = Vec::new();
            // Whatever was read still goes to the person's own command.
            let _ = std::io::stdin().lock().read_to_end(&mut input);
            return status_line::run(&home, earlier.as_deref(), &input);
        }
        Command::Recommendations { home, json } => cli::scan::run_recommendations(home, json)?,
        Command::PlanLimits { action, home } => cli::hooks::run_plan_limits(action, home)?,
        Command::Evaluate { rule, event, mode } => return cli::hooks::run_eval(rule, event, mode),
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
