use super::{
    ArgCursor, Command, HOME_MISSING, HarnessesAction, HistoryImportTarget, NON_UTF8, PiiAction,
    PlanLimitsAction, ProtectionMode, RuleInput, RulesAction, SaasAction, ScanFormat, keep,
    parse_mode, strip_commented_flag,
};
use gentrail_local::{
    activity, connect, fix, guard, hooks, presidio,
    saas::ImportAgent,
    scope::{Mode, Scope},
    session_guard, tui,
};
use std::ffi::OsString;
use std::path::PathBuf;

pub(crate) fn parse(arguments: impl Iterator<Item = OsString>) -> Result<Command, String> {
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
    match command {
        "tokenize" | "detokenize" => return parse_tokenize(command, &arguments),
        "pii" | "redact" => return parse_pii(command, &arguments),
        "protect-text" => return parse_protect_text(&arguments),
        "guard" => return parse_guard(&arguments),
        "update" => return parse_update(&arguments[1..]),
        _ => {}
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
    parse_core_command(command, &arguments)
}

fn parse_tokenize(command: &str, arguments: &[OsString]) -> Result<Command, String> {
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
    Ok(Command::Pii {
        action: if command == "tokenize" {
            PiiAction::Tokenize(path)
        } else {
            PiiAction::Detokenize(path)
        },
        input,
        presidio: None,
    })
}

fn parse_pii(command: &str, arguments: &[OsString]) -> Result<Command, String> {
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
    Ok(Command::Pii {
        action: if command == "pii" {
            PiiAction::Detect
        } else {
            PiiAction::Redact
        },
        input,
        presidio,
    })
}

fn parse_protect_text(arguments: &[OsString]) -> Result<Command, String> {
    let [_, agent, mode, event, home] = arguments else {
        return Err("invalid extension arguments".into());
    };
    let check = activity::TextCheck::parse(
        agent.to_str().unwrap_or_default(),
        mode.to_str().unwrap_or_default(),
        event.to_str().unwrap_or_default(),
    )?;
    Ok(Command::ProtectText {
        check,
        home: home.into(),
    })
}

fn parse_guard(arguments: &[OsString]) -> Result<Command, String> {
    if arguments.get(1).is_some_and(|value| value == "hook") {
        let config = arguments
            .iter()
            .position(|value| value == "--config")
            .and_then(|index| arguments.get(index + 1))
            .map(PathBuf::from);
        return Ok(Command::LegacyHook { config });
    }
    let [_, event, home] = arguments else {
        return Err("invalid protection arguments".into());
    };
    let event = event.to_str().ok_or("invalid protection event")?;
    let (agent, event) = match event.split_once(':') {
        Some((agent, event)) => (Some(hooks::Agent::parse(agent)?), event),
        None => (None, event),
    };
    Ok(Command::GuardEvent {
        agent,
        check: guard::Request::parse(event)?,
        home: home.into(),
    })
}

fn parse_update(arguments: &[OsString]) -> Result<Command, String> {
    match arguments {
        [] => Ok(Command::Update { check_only: false }),
        [argument] if argument == "--check" => Ok(Command::Update { check_only: true }),
        [argument] if argument == "--help" || argument == "-h" => Ok(Command::Help),
        _ => Err("update accepts only --check or --help".into()),
    }
}

#[derive(Default)]
struct CoreOptions {
    archive: Option<PathBuf>,
    repair: bool,
    replace: bool,
    history_target: Option<String>,
    connect_options: connect::Options,
    dry_run: bool,
    yes: bool,
    scope: Option<String>,
    selection: Option<hooks::Selection>,
    protection_mode: Option<ProtectionMode>,
    protection: bool,
    agy: bool,
    agent: Option<fix::Agent>,
    recommendation: Option<String>,
    recommendations: bool,
    /// `Some(None)` is an explicit `--reviewer none`.
    reviewer: Option<Option<fix::Agent>>,
    progress: bool,
    mode: Option<Mode>,
    theme: Option<tui::Theme>,
    format: Option<ScanFormat>,
    home: Option<PathBuf>,
    end: Option<String>,
    rule: Option<RuleInput>,
    event: Option<PathBuf>,
}

fn parse_core_command(command: &str, arguments: &[OsString]) -> Result<Command, String> {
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
            Some("remove" | "uninstall") => hooks::Action::Remove,
            Some("status") => hooks::Action::Status,
            _ => return Err("hooks requires install, remove, uninstall, or status".into()),
        })
    } else {
        None
    };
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
    let mut opts = CoreOptions::default();
    let mut iter = arguments
        .iter()
        .skip(if command == "hooks" { 2 } else { 1 });
    while let Some(argument) = iter.next() {
        if matches!(command, "backup" | "restore")
            && opts.archive.is_none()
            && !argument.as_encoded_bytes().starts_with(b"-")
        {
            opts.archive = Some(PathBuf::from(argument));
            continue;
        }
        if command == "verify" && argument == "--repair" && !opts.repair {
            opts.repair = true;
            continue;
        }
        if command == "restore" && argument == "--replace" && !opts.replace {
            opts.replace = true;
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
        if apply_core_flag(command, name, inline, ignored, &mut opts)? {
            continue;
        }
        let inline = inline.map(OsString::from);
        let value = inline
            .as_ref()
            .or_else(|| iter.next())
            .ok_or("option requires a value")?;
        apply_core_value(command, name, value, &mut opts)?;
    }
    build_core_command(command, hook_action, opts)
}

fn apply_core_flag(
    command: &str,
    name: &str,
    inline: Option<&str>,
    ignored: bool,
    opts: &mut CoreOptions,
) -> Result<bool, String> {
    match (command, name) {
        ("hook", "--agy") if !opts.agy && inline.is_none() => {
            keep(ignored, &mut opts.agy, true);
        }
        ("hooks", "--protection") if !opts.protection && inline.is_none() => {
            keep(ignored, &mut opts.protection, true);
        }
        ("scan", "--recommendations") if !opts.recommendations && inline.is_none() => {
            keep(ignored, &mut opts.recommendations, true);
        }
        ("scan", "--progress") if !opts.progress && inline.is_none() => {
            keep(ignored, &mut opts.progress, true);
        }
        ("hooks", "--ask" | "--tokenize") if inline.is_none() => {
            if !ignored {
                if opts.protection_mode.is_some() {
                    return Err("Choose only one of --ask or --tokenize".into());
                }
                opts.protection_mode = Some(if name == "--ask" {
                    ProtectionMode::Ask
                } else {
                    ProtectionMode::Tokenize
                });
            }
        }
        ("scan", "--text" | "--json") => {
            if inline.is_some() || (!ignored && opts.format.is_some()) {
                return Err("unknown, duplicate, or conflicting option".into());
            }
            let chosen = if name == "--text" {
                ScanFormat::Text
            } else {
                ScanFormat::Json
            };
            keep(ignored, &mut opts.format, Some(chosen));
        }
        ("connect", "--dry-run" | "--yes") | ("fix", "--dry-run") => {
            let flag = if name == "--dry-run" {
                &mut opts.dry_run
            } else {
                &mut opts.yes
            };
            if inline.is_some() || *flag {
                return Err("unknown or duplicate option".into());
            }
            *flag = true;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn apply_core_value(
    command: &str,
    name: &str,
    value: &OsString,
    opts: &mut CoreOptions,
) -> Result<(), String> {
    let text = |err: &str| value.to_str().ok_or_else(|| err.to_owned());
    match (command, name) {
        ("mcp" | "hook" | "hooks" | "scan" | "status" | "tui" | "connect" | "fix", "--scope")
            if opts.scope.is_none() =>
        {
            opts.scope = Some(text("--scope must be repo, dir, or user")?.to_owned());
        }
        (command, "--mode")
            if !matches!(
                command,
                "activity" | "backup" | "restore" | "mcp" | "verify" | "fix"
            ) && opts.mode.is_none() =>
        {
            opts.mode = Some(parse_mode(value.to_str().unwrap_or_default())?);
        }
        ("fix", "--recommendation") if opts.recommendation.is_none() => {
            opts.recommendation = Some(text("expected a recommendation ID")?.to_owned());
        }
        ("fix" | "hook", "--agent") if opts.agent.is_none() => {
            opts.agent = Some(fix::Agent::parse(text("--agent must be UTF-8")?)?);
        }
        ("hooks" | "verify" | "scan", "--agent") if opts.selection.is_none() => {
            opts.selection = Some(match text("--agent must be UTF-8")? {
                "all" => hooks::Selection::All,
                name => hooks::Selection::One(hooks::Agent::parse(name)?),
            });
        }
        ("scan", "--reviewer") if opts.reviewer.is_none() => {
            opts.reviewer = Some(match text("--reviewer must be UTF-8")? {
                "none" | "off" => None,
                name => Some(
                    fix::Agent::parse(name)
                        .map_err(|_| "--reviewer must be claude, codex, pi, omp, agy, or none")?,
                ),
            });
        }
        ("tui", "--theme") if opts.theme.is_none() => {
            opts.theme = Some(match value.to_str() {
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
        ) if opts.home.is_none() => opts.home = Some(PathBuf::from(value)),
        ("scan" | "tui" | "connect" | "fix", "--as-of") if opts.end.is_none() => {
            opts.end = Some(text("--as-of must be RFC3339")?.to_owned());
        }
        ("connect", "--history-target") if opts.history_target.is_none() => {
            opts.history_target = Some(text("history target must be UTF-8")?.to_owned());
        }
        ("connect", "--endpoint") if opts.connect_options.endpoint.is_none() => {
            opts.connect_options.endpoint = Some(text("endpoint must be UTF-8")?.to_owned());
        }
        ("connect", "--output") if opts.connect_options.output.is_none() => {
            opts.connect_options.output = Some(PathBuf::from(value));
        }
        ("eval", "--condition") if opts.rule.is_none() => {
            opts.rule = Some(RuleInput::Condition(PathBuf::from(value)));
        }
        ("eval", "--expression") if opts.rule.is_none() => {
            opts.rule = Some(RuleInput::Expression(text("CEL must be UTF-8")?.to_owned()));
        }
        ("eval", "--event") if opts.event.is_none() => opts.event = Some(PathBuf::from(value)),
        _ => return Err("unknown, duplicate, or conflicting option".into()),
    }
    Ok(())
}

fn build_core_command(
    command: &str,
    hook_action: Option<hooks::Action>,
    mut opts: CoreOptions,
) -> Result<Command, String> {
    let resolve_scope = || Scope::resolve(opts.scope.as_deref().unwrap_or("user"));
    if matches!(command, "backup" | "restore") {
        let path = opts.archive.ok_or("specify a backup file")?;
        return Ok(if command == "backup" {
            Command::Backup {
                path,
                home: opts.home,
            }
        } else {
            Command::Restore {
                path,
                home: opts.home,
                replace: opts.replace,
            }
        });
    }
    if command == "mcp" {
        return Ok(Command::Mcp {
            home: opts.home,
            scope: resolve_scope()?,
        });
    }
    if command == "verify" {
        return Ok(Command::Verify {
            selection: opts.selection,
            home: opts.home,
            repair: opts.repair,
        });
    }
    if command == "activity" {
        return Ok(Command::Activity { home: opts.home });
    }
    if opts.protection_mode.is_some()
        && (!opts.protection || hook_action != Some(hooks::Action::Install))
    {
        return Err("--ask and --tokenize require hooks install --protection".into());
    }
    if opts.protection {
        let (Some(action), Some(hooks::Selection::One(agent)), None, None) =
            (hook_action, opts.selection, opts.mode, opts.scope.as_ref())
        else {
            return Err(
                "--protection requires one --agent and uses user scope without --mode or --scope"
                    .into(),
            );
        };
        if let Some(mode) = opts.protection_mode {
            if matches!(mode, ProtectionMode::Tokenize)
                && !matches!(agent, hooks::Agent::Pi | hooks::Agent::Omp)
            {
                return Err(
                    "--tokenize requires hooks install --protection --agent pi or omp".into(),
                );
            }
            return Ok(Command::Session {
                agent,
                home: opts.home,
                mode,
            });
        }
        return Ok(Command::Guard {
            agent,
            action,
            home: opts.home,
        });
    }
    let mode = opts.mode.unwrap_or(Mode::Observe);
    if matches!(command, "scan" | "connect") && mode == Mode::Enforce {
        return Err("scan is record-only. Enforcement requires eval --mode enforce".into());
    }
    match command {
        "fix" => Ok(Command::Fix {
            home: opts.home,
            end: opts.end,
            scope: resolve_scope()?,
            agent: opts.agent,
            dry_run: opts.dry_run,
            recommendation: opts.recommendation,
        }),
        "hooks" => Ok(Command::Hooks {
            action: hook_action.ok_or("hooks requires install, remove, uninstall, or status")?,
            selection: opts.selection.unwrap_or(hooks::Selection::All),
            scope: resolve_scope()?,
            mode,
            home: opts.home,
        }),
        "connect" => {
            if opts.history_target.is_some()
                && (opts.connect_options.endpoint.is_some()
                    || opts.yes
                    || opts.scope.as_deref().is_some_and(|s| s != "user"))
            {
                return Err("--history-target is a local-only user-scope export. It cannot use --endpoint or --yes".into());
            }
            if opts.yes && opts.connect_options.endpoint.is_none() && !opts.dry_run {
                return Err("--yes requires an explicit --endpoint".into());
            }
            opts.connect_options.consent = if opts.dry_run {
                connect::Consent::DryRun
            } else if opts.yes {
                connect::Consent::Yes
            } else {
                connect::Consent::Prompt
            };
            Ok(Command::Connect {
                home: opts.home,
                end: opts.end,
                scope: resolve_scope()?,
                options: opts.connect_options,
                history_target: opts.history_target,
            })
        }
        "hook" => Ok(Command::Hook {
            agy: opts.agy,
            agent: opts.agent,
            home: opts.home,
            scope: resolve_scope()?,
            mode,
        }),
        "status" => Ok(Command::Status {
            scope: resolve_scope()?,
            mode,
        }),
        "tui" => Ok(Command::Tui {
            home: opts.home,
            end: opts.end,
            scope: match opts.scope {
                Some(name) => Scope::resolve(&name)?,
                None => Scope::tui_default()?,
            },
            mode,
            theme: opts.theme.unwrap_or(tui::Theme::Auto),
        }),
        "scan" => Ok(Command::Scan {
            home: opts.home,
            end: opts.end,
            scope: resolve_scope()?,
            selection: opts.selection,
            format: opts.format,
            recommendations: opts.recommendations || opts.reviewer.flatten().is_some(),
            reviewer: opts.reviewer.flatten(),
            progress: opts.progress,
        }),
        _ => Ok(Command::Evaluate {
            rule: opts
                .rule
                .ok_or("eval requires --condition or --expression")?,
            event: opts.event.ok_or("eval requires --event")?,
            mode,
        }),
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
