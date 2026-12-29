pub(crate) mod hooks;
pub(crate) mod parse;
pub(crate) mod saas;
pub(crate) mod scan;

use chrono::{DateTime, Utc};
use gentrail_local::{
    activity, connect, fix, guard, hooks as guard_hooks, presidio,
    saas::ImportAgent,
    scan as core_scan,
    scope::{Mode, Scope},
    session_guard, tui,
};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(crate) const INPUT_BYTES_MAX: u64 = 1 << 20;
pub(crate) const NON_UTF8: &str = "non-UTF-8 argument";
pub(crate) const HOME_MISSING: &str = "--home requires a directory";

/// Writes a formatted message to stdout through `write_output`.
macro_rules! write_text {
    ($($format:tt)*) => {
        crate::cli::write_output(format!($($format)*).as_bytes())
    };
}
pub(crate) use write_text;

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ProtectionMode {
    Ask,
    Tokenize,
}

pub(crate) enum Command {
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
        selection: Option<guard_hooks::Selection>,
        format: Option<ScanFormat>,
        recommendations: bool,
        reviewer: gentrail_local::fix::ReviewerChoice,
        progress: bool,
    },
    Guard {
        agent: guard_hooks::Agent,
        action: guard_hooks::Action,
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
        selection: Option<guard_hooks::Selection>,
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
        agent: guard_hooks::Agent,
        home: Option<PathBuf>,
    },
    LegacyHook {
        config: Option<PathBuf>,
    },
    GuardEvent {
        agent: Option<guard_hooks::Agent>,
        check: guard::Request,
        home: PathBuf,
    },
    Hooks {
        action: guard_hooks::Action,
        selection: guard_hooks::Selection,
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
        action: guard_hooks::Action,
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

pub(crate) enum SaasAction {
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

pub(crate) enum PlanLimitsAction {
    Switch(bool),
    Status,
    /// Started by a hook or a status line, with the limits on stdin.
    Send(fix::Agent),
}

pub(crate) enum PiiAction {
    Tokenize(PathBuf),
    Detokenize(PathBuf),
    Detect,
    Redact,
}

pub(crate) enum ScanFormat {
    Text,
    Json,
}

pub(crate) enum RuleInput {
    Condition(PathBuf),
    Expression(String),
}

pub(crate) enum HistoryImportTarget {
    Builtin(ImportAgent),
    Custom(String),
}

pub(crate) enum RulesAction {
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

pub(crate) enum HarnessesAction {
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

pub(crate) fn scan_inputs(
    home: Option<PathBuf>,
    end: Option<String>,
) -> Result<(PathBuf, Option<DateTime<Utc>>), String> {
    let home = home
        .or_else(guard_hooks::user_home)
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
    core_scan::window_end(end)?;
    Ok((home, end))
}

pub(crate) fn read_json(path: &Path) -> Result<Value, String> {
    serde_json::from_slice(&read_file(path)?).map_err(|_| "invalid JSON input".into())
}

pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, String> {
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

pub(crate) fn write_json(value: &impl Serialize) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|_| "cannot encode result")?;
    bytes.push(b'\n');
    write_output(&bytes)
}

pub(crate) fn write_output(bytes: &[u8]) -> Result<(), String> {
    std::io::stdout()
        .lock()
        .write_all(bytes)
        .map_err(|_| "cannot write result".into())
}

pub(crate) fn check_step(scope: &Scope, home: Option<&Path>) -> String {
    format!(
        "Check live reporting and enforcement with: {}\n",
        gentrail_local::doctor::command(scope, home)
    )
}

/// Walks a subcommand's options. A `--/flag` or `-/flag` prefix comments a
/// flag out. Parsers that honor it still consume the flag's value but do not
/// apply it.
pub(crate) struct ArgCursor<'a> {
    rest: &'a [OsString],
}

impl<'a> ArgCursor<'a> {
    pub(crate) fn new(rest: &'a [OsString]) -> Self {
        Self { rest }
    }

    /// Rejects every non-UTF-8 argument before any option is interpreted.
    pub(crate) fn utf8(rest: &'a [OsString], error: &str) -> Result<Self, String> {
        if rest.iter().any(|argument| argument.to_str().is_none()) {
            return Err(error.into());
        }
        Ok(Self { rest })
    }

    pub(crate) fn next_os(&mut self) -> Option<&'a OsString> {
        let (first, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(first)
    }

    pub(crate) fn flag(&mut self, non_utf8: &str) -> Result<Option<&'a str>, String> {
        self.next_os()
            .map(|argument| argument.to_str().ok_or_else(|| non_utf8.to_owned()))
            .transpose()
    }

    /// The next flag without its comment prefix, and whether it was commented out.
    pub(crate) fn commented_flag(
        &mut self,
        non_utf8: &str,
    ) -> Result<Option<(bool, String)>, String> {
        Ok(self.flag(non_utf8)?.map(strip_commented_flag))
    }

    pub(crate) fn value(&mut self, missing: &str) -> Result<&'a str, String> {
        self.next_os()
            .and_then(|value| value.to_str())
            .ok_or_else(|| missing.to_owned())
    }

    pub(crate) fn path(&mut self, missing: &str) -> Result<PathBuf, String> {
        self.next_os()
            .map(PathBuf::from)
            .ok_or_else(|| missing.to_owned())
    }

    /// `--days N`, where 0 means all history.
    pub(crate) fn days(&mut self) -> Result<Option<u32>, String> {
        let value = self.value("--days requires a non-negative integer")?;
        let days = value
            .parse::<u32>()
            .map_err(|_| format!("invalid --days value: {value}"))?;
        Ok((days != 0).then_some(days))
    }

    pub(crate) fn positive_usize(&mut self, flag: &str) -> Result<usize, String> {
        let value = self.value(&format!("{flag} requires a positive integer"))?;
        match value.parse::<usize>() {
            Ok(0) => Err(format!("{flag} must be at least 1")),
            Ok(parsed) => Ok(parsed),
            Err(_) => Err(format!("invalid {flag} value: {value}")),
        }
    }

    /// Parses an import/sync option shared by `history-import` and `saas`.
    pub(crate) fn import_option(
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
pub(crate) fn keep<T>(ignored: bool, slot: &mut T, value: T) {
    if !ignored {
        *slot = value;
    }
}

pub(crate) fn strip_commented_flag(text: &str) -> (bool, String) {
    if let Some(rest) = text.strip_prefix("--/") {
        (true, format!("--{rest}"))
    } else if let Some(rest) = text.strip_prefix("-/") {
        (true, format!("-{rest}"))
    } else {
        (false, text.to_owned())
    }
}

pub(crate) fn parse_mode(value: &str) -> Result<Mode, String> {
    match value {
        "observe" => Ok(Mode::Observe),
        "enforce" => Ok(Mode::Enforce),
        _ => Err("--mode must be observe or enforce".into()),
    }
}
