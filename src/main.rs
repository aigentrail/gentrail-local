use chrono::{DateTime, Utc};
use gentrail_local::{
    cel::Condition,
    cel::Matcher,
    connect, hook, hooks, pii, scan,
    scope::{Mode, Scope},
    tui, update,
};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let is_hook = std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == "hook");
    match run(std::env::args_os().skip(1)) {
        Ok(status) => status,
        Err(_) if is_hook => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(std::io::stderr().lock(), "gentrail: {message}");
            ExitCode::from(2)
        }
    }
}

const HELP: &str = "Gentrail local edition. Offline by default. No account or service required.

Usage:
  gentrail hooks install|remove|status [--agent claude|codex|pi|all] [--scope repo|dir|user] [--mode observe|enforce] [--home DIRECTORY]
  gentrail hook [--scope repo|dir|user] [--mode observe|enforce] [--home DIRECTORY]
  gentrail pii [FILE|-]
  gentrail redact [FILE|-]
  gentrail scan [--scope repo|dir|user] [--mode observe] [--home DIRECTORY] [--as-of RFC3339] [--text|--json]
  gentrail eval --condition FILE --event FILE [--mode observe|enforce]
  gentrail eval --expression CEL --event FILE [--mode observe|enforce]
  gentrail status [--scope repo|dir|user] [--mode observe|enforce]
  gentrail tui [--scope repo|dir|user] [--mode observe|enforce] [--home DIRECTORY] [--as-of RFC3339] [--theme auto|dark|light]
  gentrail connect [--scope repo|dir|user] [--home DIRECTORY] [--as-of RFC3339] [--output FILE] [--endpoint HTTPS_URL] [--dry-run|--yes]
  gentrail update [--check]
  gentrail --help
  gentrail --version

scan reads the last 30 days of local Claude Code, Codex, pi, omp and Antigravity sessions.
Only aggregate counters are printed. Nothing is uploaded or modified.
scan prints a plain-text table to terminals and JSON to pipes. --text or --json overrides output.
PII counters cover email, dashed SSNs, payment cards and typed placeholders only.
--as-of fixes the exclusive window end for deterministic comparisons.
Scope defaults to user. repo selects the nearest Git worktree, dir the current subtree.
Mode defaults to observe: record-only, never block, warn, redact, or modify an agent.
eval binds a JSON event object to e. Evaluation errors are non-matches.
Explicit eval --mode enforce exits 1 for a match, 0 for a non-match.
hook reads one PreToolUse JSON event from stdin. Errors fail open.
Observe hooks only record locally. Enforce: BLOCK exits 2, WARN adds agent context with exit 0.
status reports invocation settings and capabilities without reading transcripts.
With no arguments, interactive stdin/stdout launch the TUI. Otherwise help is printed.
TUI: Home 1-4 actions, Enter activate, Tab views, arrows select, r scan, q quit. Esc returns from actions, Ctrl-C quits anywhere.
TUI theme defaults to auto: COLORFGBG hint, otherwise dark. Canvas inherits terminal background.
hooks install defaults to observe. Restart agents and review their native hook/project trust prompts.
pii prints types and byte offsets, never matched values. redact writes masked text, never edits files.
Both accept UTF-8 stdin or one regular file within one MiB. Supported: ASCII email, dashed SSN, Luhn cards, typed placeholders.
connect saves and prints an aggregate-only JSON summary. Without --endpoint, it stays local.
Upload requires an explicit HTTPS endpoint and confirmation (or --yes). --dry-run never connects.
update explicitly checks aigentrail/gentrail-local releases and installs only a newer binary verified against SHA256SUMS.
update --check and the TUI update action check version metadata only. No automatic update checks.
";

const INPUT_BYTES_MAX: u64 = 1 << 20;

enum Command {
    Help,
    Version,
    Scan {
        home: Option<PathBuf>,
        end: Option<String>,
        scope: Scope,
        format: Option<ScanFormat>,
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
    },
    Connect {
        home: Option<PathBuf>,
        end: Option<String>,
        scope: Scope,
        options: connect::Options,
    },
    Update {
        check_only: bool,
    },
    Hook {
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
}

enum PiiAction {
    Detect,
    Redact,
}

enum ScanFormat {
    Text,
    Json,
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
            scope: Scope::User,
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
        Command::Scan {
            home,
            end,
            scope,
            format,
        } => {
            let (home, end) = scan_inputs(home, end)?;
            let report = scan::scan_scoped(&home, scan::window_end(end)?, &scope)?;
            let format = format.unwrap_or_else(|| {
                if std::io::stdout().is_terminal() {
                    ScanFormat::Text
                } else {
                    ScanFormat::Json
                }
            });
            match format {
                ScanFormat::Text => write_output(report.plain_text(&scope).as_bytes())?,
                ScanFormat::Json => write_json(&report)?,
            }
        }
        Command::Connect {
            home,
            end,
            scope,
            options,
        } => {
            let (home, end) = scan_inputs(home, end)?;
            let report = scan::scan_scoped(&home, scan::window_end(end)?, &scope)?;
            connect::run(
                &report,
                options,
                &mut connect::Console {
                    input: &mut std::io::stdin().lock(),
                    preview: &mut std::io::stdout().lock(),
                    notice: &mut std::io::stderr().lock(),
                },
            )?;
        }
        Command::Update { check_only } => {
            let result = update::run(check_only)?;
            write_output(format!("{result}\n").as_bytes())?;
        }
        Command::Tui {
            home,
            end,
            scope,
            mode,
            theme,
        } => {
            let (home, end) = scan_inputs(home, end)?;
            tui::run(tui::Configuration {
                home,
                end,
                scope,
                mode,
                theme,
            })?;
        }
        Command::Hooks {
            action,
            selection,
            scope,
            mode,
            home,
        } => {
            write_json(&hooks::run(
                action,
                selection,
                &scope,
                mode,
                home.as_deref(),
            )?)?;
        }
        Command::Pii { action, input } => {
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
            match action {
                PiiAction::Detect => {
                    let findings = pii::detect(text)?;
                    write_json(
                        &serde_json::json!({"detected":!findings.is_empty(),"findings":findings}),
                    )?;
                }
                PiiAction::Redact => write_output(pii::redact(text)?.as_bytes())?,
            }
        }
        Command::Hook { home, scope, mode } => {
            let home = home.or_else(|| std::env::var_os("HOME").map(PathBuf::from));
            match hook::run(&scope, home.as_deref(), mode, &mut std::io::stdin().lock()) {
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
    let arguments: Vec<OsString> = arguments.take(18).collect();
    if arguments.len() > 16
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
    if matches!(command, "pii" | "redact") {
        if arguments.len() == 2 && matches!(arguments[1].to_str(), Some("--help" | "-h")) {
            return Ok(Command::Help);
        }
        if arguments.len() > 2 {
            return Err("PII commands accept one file or stdin".into());
        }
        let input = arguments
            .get(1)
            .filter(|value| *value != "-")
            .map(PathBuf::from);
        if input
            .as_ref()
            .is_some_and(|path| path.as_os_str().as_encoded_bytes().starts_with(b"-"))
        {
            return Err("use a file path or - for stdin".into());
        }
        return Ok(Command::Pii {
            action: if command == "pii" {
                PiiAction::Detect
            } else {
                PiiAction::Redact
            },
            input,
        });
    }
    if command == "hooks"
        && arguments
            .get(1)
            .is_some_and(|value| value == "--help" || value == "-h")
    {
        return Ok(Command::Help);
    }
    let hook_action = if command == "hooks" {
        Some(match arguments.get(1).and_then(|value| value.to_str()) {
            Some("install") => hooks::Action::Install,
            Some("remove") => hooks::Action::Remove,
            Some("status") => hooks::Action::Status,
            _ => return Err("hooks requires install, remove, or status".into()),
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
    if !matches!(
        command,
        "hook" | "hooks" | "scan" | "eval" | "status" | "tui" | "connect"
    ) {
        return Err(
            "expected hook, scan, eval, status, tui, connect, update, --help, or --version".into(),
        );
    }
    let mut connect_options = connect::Options::default();
    let mut dry_run = false;
    let mut yes = false;
    let mut scope = None;
    let mut selection = None;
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
        let text = argument.to_str().ok_or("option names must be UTF-8")?;
        if text == "--help" || text == "-h" {
            return if command == "hook" {
                Err("use gentrail --help for hook usage".into())
            } else {
                Ok(Command::Help)
            };
        }
        let (name, inline) = text
            .split_once('=')
            .map_or((text, None), |(name, value)| (name, Some(value)));
        if command == "scan" && matches!(name, "--text" | "--json") {
            if inline.is_some() || format.is_some() {
                return Err("unknown, duplicate, or conflicting option".into());
            }
            format = Some(if name == "--text" {
                ScanFormat::Text
            } else {
                ScanFormat::Json
            });
            continue;
        }
        if command == "connect" && matches!(name, "--dry-run" | "--yes") {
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
            ("hook" | "hooks" | "scan" | "status" | "tui" | "connect", "--scope")
                if scope.is_none() =>
            {
                scope = Some(
                    value
                        .to_str()
                        .ok_or("--scope must be repo, dir, or user")?
                        .to_owned(),
                );
            }
            (_, "--mode") if mode.is_none() => {
                mode = Some(match value.to_str() {
                    Some("observe") => Mode::Observe,
                    Some("enforce") => Mode::Enforce,
                    _ => return Err("--mode must be observe or enforce".into()),
                });
            }
            ("hooks", "--agent") if selection.is_none() => {
                selection = Some(match value.to_str() {
                    Some("all") => hooks::Selection::All,
                    Some("claude") => hooks::Selection::One(hooks::Agent::Claude),
                    Some("codex") => hooks::Selection::One(hooks::Agent::Codex),
                    Some("pi") => hooks::Selection::One(hooks::Agent::Pi),
                    _ => return Err("--agent must be claude, codex, pi, or all".into()),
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
            ("hook" | "hooks" | "scan" | "tui" | "connect", "--home") if home.is_none() => {
                home = Some(PathBuf::from(value))
            }
            ("scan" | "tui" | "connect", "--as-of") if end.is_none() => {
                end = Some(value.to_str().ok_or("--as-of must be RFC3339")?.to_owned())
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
    let mode = mode.unwrap_or(Mode::Observe);
    if matches!(command, "scan" | "connect") && mode == Mode::Enforce {
        return Err("scan is record-only. Enforcement requires eval --mode enforce".into());
    }
    if let Some(action) = hook_action {
        Ok(Command::Hooks {
            action,
            selection: selection.unwrap_or(hooks::Selection::All),
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            mode,
            home,
        })
    } else if command == "connect" {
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
        })
    } else if command == "hook" {
        Ok(Command::Hook {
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
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            mode,
            theme: theme.unwrap_or(tui::Theme::Auto),
        })
    } else if command == "scan" {
        Ok(Command::Scan {
            home,
            end,
            scope: Scope::resolve(scope.as_deref().unwrap_or("user"))?,
            format,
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
