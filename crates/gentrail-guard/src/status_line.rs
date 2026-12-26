//! A status line for Claude Code that keeps the plan limits it is given.
//!
//! Claude Code reports how much of a plan is used only to its status line
//! command, and it has a single one. So this is never installed as a side effect
//! of something else, and it runs the command that was there before.
use crate::hooks::{self, Action, Agent, State, quote, quote_text, unquote, validate_path};
use gentrail_core::hook_files::{Target, commit};
use gentrail_core::plan_limits::claude_windows;
use gentrail_core::report::LimitWindow;
use gentrail_core::scope::Scope;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const MARKER: &str = "gentrail-status-line-v1";
const KEY: &str = "statusLine";
const INPUT_MAX: usize = 1 << 20;
/// Gentrail refuses arguments of 16 KiB, and the earlier command is one.
const EARLIER_MAX: usize = 8 * 1024;

/// A status line command that this module wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Installed {
    executable: PathBuf,
    home: PathBuf,
    /// The command that was there before. It stays in the settings, so removing
    /// ours needs nothing else.
    earlier: Option<String>,
}

impl Installed {
    /// Claude Code hands this to a POSIX shell. If Gentrail is gone, the shell
    /// runs the earlier command itself.
    fn command(&self) -> Result<String, String> {
        let executable = quote(&self.executable)?;
        let run = format!(
            "[ -x {executable} ] && exec {executable} status-line run --home {}",
            quote(&self.home)?
        );
        Ok(match &self.earlier {
            None => format!("{run} # {MARKER}"),
            Some(earlier) => format!(
                "gentrail_earlier={}; {run} --earlier \"$gentrail_earlier\"; eval \"$gentrail_earlier\" # {MARKER}",
                quote_text(earlier)
            ),
        })
    }

    /// `None` also for one of ours that somebody edited.
    fn parse(command: &str) -> Option<Self> {
        let (earlier, rest) = match command.strip_prefix("gentrail_earlier=") {
            Some(quoted) => {
                let (earlier, rest) = unquote(quoted)?;
                (Some(earlier), rest.strip_prefix("; ")?)
            }
            None => (None, command),
        };
        let (executable, rest) = unquote(rest.strip_prefix("[ -x ")?)?;
        let (_, rest) = unquote(rest.strip_prefix(" ] && exec ")?)?;
        let (home, _) = unquote(rest.strip_prefix(" status-line run --home ")?)?;
        let installed = Self {
            executable: executable.into(),
            home: home.into(),
            earlier,
        };
        (installed.command().ok()? == command).then_some(installed)
    }
}

enum Line {
    None,
    Ours(Installed),
    /// Ours, but edited since.
    Edited,
    /// Another command.
    Other(String),
    Unknown,
}

impl Line {
    fn of(settings: &Map<String, Value>) -> Self {
        let Some(line) = settings.get(KEY) else {
            return Self::None;
        };
        match (line["type"].as_str(), line["command"].as_str()) {
            (Some("command"), Some(command)) => match Installed::parse(command) {
                Some(installed) => Self::Ours(installed),
                None if command.contains(MARKER) => Self::Edited,
                None => Self::Other(command.to_owned()),
            },
            _ => Self::Unknown,
        }
    }

    fn state(&self) -> State {
        match self {
            Self::Ours(_) => State::Configured,
            Self::Edited => State::Modified,
            Self::None | Self::Other(_) | Self::Unknown => State::Absent,
        }
    }
}

/// What a command found and did, or would do.
pub struct Report {
    pub path: PathBuf,
    pub scope: &'static str,
    /// The state before the command.
    pub state: State,
    /// Whether the settings hold a status line that isn't ours.
    pub other: bool,
    /// The command that ours runs, from before it was installed.
    pub earlier: Option<String>,
    pub before: Option<Value>,
    pub after: Option<Value>,
}

/// Installs, removes or looks at the status line. A preview changes nothing.
pub fn change(
    action: Action,
    scope: &Scope,
    home_override: Option<&Path>,
    preview: bool,
) -> Result<Report, String> {
    let home = home_override
        .map(Path::to_owned)
        .or_else(hooks::user_home)
        .ok_or("cannot resolve the home directory")?;
    validate_path(&home)?;
    let root = match scope {
        Scope::User => &home,
        Scope::Repo(root) | Scope::Dir(root) => root,
    };
    validate_path(root)?;
    let path = hooks::target(Agent::Claude, scope, root, home_override.is_none())?;
    let write = action != Action::Status && !preview;
    let target = Target::open(&path, write && action == Action::Install, write)?;
    let before = read(target.as_ref())?;
    let mut settings = parse(before.as_deref())?;
    let line = Line::of(&settings);
    let mut report = Report {
        path: path.clone(),
        scope: scope.name(),
        state: line.state(),
        other: matches!(line, Line::Other(_) | Line::Unknown),
        earlier: None,
        before: settings.get(KEY).cloned(),
        after: None,
    };
    let edited = format!(
        "Gentrail's status line in {} was edited. Review it and change it there by hand",
        path.display()
    );
    match (action, line) {
        (Action::Status, line) => {
            if let Line::Ours(installed) = line {
                report.earlier = installed.earlier;
            }
        }
        (_, Line::Edited) => return Err(edited),
        (Action::Install, line) => {
            if let Some(reason) = blocked(&settings, managed_folder()) {
                return Err(reason);
            }
            let earlier = match line {
                Line::Ours(installed) => installed.earlier,
                Line::Other(command) => Some(command),
                Line::Unknown => {
                    return Err(format!(
                        "The status line in {} is not a command, so Gentrail can't keep it running. Nothing was changed",
                        path.display()
                    ));
                }
                _ => None,
            };
            if earlier.is_some() && cfg!(windows) {
                return Err("Gentrail can't run an existing status line command on Windows yet. Nothing was changed".into());
            }
            if earlier
                .as_ref()
                .is_some_and(|text| text.len() > EARLIER_MAX || text.contains('\0'))
            {
                return Err("The existing status line command is too long, or is not valid shell text. Put it in a script first. Nothing was changed".into());
            }
            if report.before.is_none() && *scope != Scope::User {
                refuse_to_hide(root, &home, home_override.is_none())?;
            }
            let command = Installed {
                executable: hooks::executable_path()?,
                home: home.clone(),
                earlier: earlier.clone(),
            }
            .command()?;
            settings
                .entry(KEY)
                .or_insert_with(|| json!({"type":"command"}))["command"] = command.into();
            report.earlier = earlier;
        }
        (Action::Remove, Line::Ours(installed)) => {
            match &installed.earlier {
                Some(earlier) => settings[KEY]["command"] = earlier.as_str().into(),
                None => drop(settings.remove(KEY)),
            }
            report.earlier = installed.earlier;
        }
        // Not ours, so it isn't ours to remove.
        (Action::Remove, _) => {}
    }
    report.after = settings.get(KEY).cloned();
    if let Some(target) = target.filter(|_| write) {
        save(target, before, settings, action, &home, &path)?;
    }
    Ok(report)
}

fn read(target: Option<&Target>) -> Result<Option<Vec<u8>>, String> {
    Ok(target.map(Target::read).transpose()?.flatten())
}

fn parse(bytes: Option<&[u8]>) -> Result<Map<String, Value>, String> {
    match bytes {
        None => Ok(Map::new()),
        Some(bytes) => {
            serde_json::from_slice(bytes).map_err(|_| "invalid agent settings JSON".into())
        }
    }
}

/// Rewriting the settings sorts their keys. So the file from before the install
/// is kept, and comes back as it was if nothing else changed in the meantime.
fn save(
    target: Target,
    before: Option<Vec<u8>>,
    settings: Map<String, Value>,
    action: Action,
    home: &Path,
    path: &Path,
) -> Result<(), String> {
    if parse(before.as_deref())? == settings {
        return Ok(());
    }
    let name = format!("{:x}", Sha256::digest(path.as_os_str().as_encoded_bytes()));
    let backup = home
        .join(".gentrail")
        .join("status-line")
        .join(format!("{}.json", &name[..16]));
    let install = action == Action::Install;
    let backup = Target::open(&backup, install && before.is_some(), false)?;
    let kept = read(backup.as_ref())?;
    let original = kept
        .clone()
        .filter(|bytes| !install && parse(Some(bytes)).is_ok_and(|kept| kept == settings));
    let created = !install && kept.is_none() && settings.is_empty();
    let after = match original {
        Some(bytes) => Some(bytes),
        // Nobody had settings before, so an empty file isn't theirs either.
        None if created => None,
        None => {
            let mut bytes =
                serde_json::to_vec_pretty(&settings).map_err(|_| "cannot encode agent settings")?;
            bytes.push(b'\n');
            Some(bytes)
        }
    };
    let mut plans = Vec::new();
    if let Some(backup) = backup {
        let ours = matches!(
            Line::of(&parse(before.as_deref())?),
            Line::Ours(_) | Line::Edited
        );
        let next = match (install, ours) {
            // An update of our own command has nothing new to keep.
            (true, true) => kept.clone(),
            (true, false) => before.clone(),
            (false, _) => None,
        };
        plans.push((backup, kept, next));
    }
    plans.push((target, before, after));
    commit(&plans, || Ok(()))
}

/// Settings of a project win over those of the person, so a new line there would
/// take the place of one that Gentrail can't see from the file it changes.
fn refuse_to_hide(root: &Path, home: &Path, custom_home: bool) -> Result<(), String> {
    let person = hooks::target(Agent::Claude, &Scope::User, home, custom_home)?;
    for path in [root.join(".claude").join("settings.json"), person] {
        let target = Target::open(&path, false, false)?;
        if parse(read(target.as_ref())?.as_deref())?.contains_key(KEY) {
            return Err(format!(
                "{} already sets a status line, which this one would hide. Use --scope user",
                path.display()
            ));
        }
    }
    Ok(())
}

fn blocked(settings: &Map<String, Value>, managed: &Path) -> Option<String> {
    if settings.get("disableAllHooks") == Some(&json!(true)) {
        return Some("disableAllHooks is on in the Claude Code settings, and that also turns off the status line. Turn it off before installing".into());
    }
    let mut files = vec![managed.join("managed-settings.json")];
    if let Ok(entries) = std::fs::read_dir(managed.join("managed-settings.d")) {
        files.extend(entries.flatten().map(|entry| entry.path()));
    }
    files
        .iter()
        .filter_map(|path| serde_json::from_slice::<Value>(&std::fs::read(path).ok()?).ok())
        .any(|settings| {
            settings.get(KEY).is_some()
                || settings["disableAllHooks"] == true
                || settings["allowManagedHooksOnly"] == true
        })
        .then(|| "Your organization manages the Claude Code status line on this machine, so Gentrail can't add one".into())
}

/// Where an organization puts Claude Code settings that nobody can override.
fn managed_folder() -> &'static Path {
    Path::new(if cfg!(target_os = "macos") {
        "/Library/Application Support/ClaudeCode"
    } else if cfg!(windows) {
        r"C:\Program Files\ClaudeCode"
    } else {
        "/etc/claude-code"
    })
}

/// Runs as the status line. The earlier command gets the same input and decides
/// what is shown. Nothing that goes wrong on our side may reach the person.
pub fn run(home: &Path, earlier: Option<&str>, input: &[u8]) -> Result<ExitCode, String> {
    let status = (input.len() <= INPUT_MAX)
        .then(|| serde_json::from_slice::<Value>(input).ok())
        .flatten()
        .unwrap_or_default();
    let line = line(&claude_windows(&status));
    gentrail_saas::saas::plan_limits::after_status(home, status);
    let Some(earlier) = earlier else {
        use std::io::Write;
        writeln!(std::io::stdout().lock(), "{line}").map_err(|_| "cannot write the status line")?;
        return Ok(ExitCode::SUCCESS);
    };
    run_earlier(earlier, input)
}

/// One short line, such as `5h 42% · week 12%`. Rounds down, so that 100%
/// always means that a limit is reached.
fn line(windows: &[LimitWindow]) -> String {
    let parts: Vec<String> = windows
        .iter()
        .map(|window| {
            let name = if window.window_minutes == Some(300) {
                "5h"
            } else {
                "week"
            };
            format!("{name} {}%", window.used_basis_points / 100)
        })
        .collect();
    parts.join(" · ")
}

/// Claude Code runs a command with `sh -c` too.
fn run_earlier(command: &str, input: &[u8]) -> Result<ExitCode, String> {
    let mut shell = Command::new(if cfg!(unix) { "/bin/sh" } else { "sh" });
    shell.arg("-c").arg(command);
    // The shell takes the place of this process. So output, exit code, signals
    // and a command that hangs are the same as without Gentrail.
    #[cfg(unix)]
    if let Some(input) = replay(input) {
        use std::os::unix::process::CommandExt;
        let error = shell.stdin(input).exec();
        return Err(format!("run the earlier status line: {error}"));
    }
    let mut child = shell
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|error| format!("run the earlier status line: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        // A command may ignore its input.
        let _ = stdin.write_all(input);
    }
    let status = child
        .wait()
        .map_err(|error| format!("run the earlier status line: {error}"))?;
    Ok(ExitCode::from(
        status.code().map_or(1, |code| (code & 0xff) as u8),
    ))
}

/// The input again, in a file without a name.
#[cfg(unix)]
fn replay(input: &[u8]) -> Option<std::fs::File> {
    use std::io::{Seek, Write};
    let mut file = tempfile::tempfile().ok()?;
    file.write_all(input).ok()?;
    file.rewind().ok()?;
    Some(file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[hegel::test]
    fn every_command_comes_back_out_of_the_installed_one(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let installed = Installed {
            executable: format!("/opt/{}/gentrail", tc.draw(gs::text().max_size(12))).into(),
            home: format!("/home/{}", tc.draw(gs::text().max_size(12))).into(),
            earlier: tc.draw(gs::booleans()).then(|| {
                let quoted = if tc.draw(gs::booleans()) { "'; '" } else { "" };
                format!("{}{quoted}", tc.draw(gs::text().max_size(40)))
            }),
        };
        let command = installed.command().unwrap();
        assert_eq!(Installed::parse(&command), Some(installed));
        assert_eq!(Installed::parse(&format!("{command} ")), None);
        assert_eq!(Installed::parse(&format!("echo; {command}")), None);
    }

    // Exhaustive: Every kind of managed setting that turns a status line off.
    #[test]
    fn an_organization_that_manages_the_status_line_is_respected() {
        let none = Map::new();
        let folder = tempfile::tempdir().unwrap();
        assert_eq!(blocked(&none, folder.path()), None);
        let parts = folder.path().join("managed-settings.d");
        std::fs::create_dir(&parts).unwrap();
        for path in [
            folder.path().join("managed-settings.json"),
            parts.join("10-hooks.json"),
        ] {
            for (settings, refused) in [
                (r#"{"model":"x"}"#, false),
                ("not JSON", false),
                (r#"{"statusLine":{"type":"command","command":"x"}}"#, true),
                (r#"{"allowManagedHooksOnly":true}"#, true),
                (r#"{"disableAllHooks":true}"#, true),
            ] {
                std::fs::write(&path, settings).unwrap();
                assert_eq!(blocked(&none, folder.path()).is_some(), refused);
            }
            std::fs::remove_file(path).unwrap();
        }
    }
}
