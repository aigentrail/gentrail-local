//! What the matches of a suggestion were about: a tool, a command, a file or a
//! project.
//!
//! A name comes from a session file, so it is data and can hold anything, such
//! as an instruction for an agent. It is kept apart from
//! [`Recommendation`](crate::analysis::Recommendation), which is what reaches an
//! instruction file, a skill or a prompt. Names stay on this computer.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "about_tests.rs"]
mod tests;

use crate::agent::ToolClass;
use crate::analysis::{Operation, Pattern, Recommendation};
use crate::findings::plain_name;
use crate::report::format_count;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Names that are stored for one suggestion and agent.
const NAMES_KEPT: usize = 5;
const NAMES_SHOWN: usize = 3;
/// Different names counted during a scan. Later ones count as other.
const NAMES_COUNTED: usize = 256;
const PROGRAM_BYTES_MAX: usize = 32;

/// One match and what it was about. An empty name is unknown.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Subject {
    pub pattern: Option<Pattern>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
    /// A program with its subcommand, never an argument.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    /// The last part of a path, never the path.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub name: String,
    pub count: u64,
}

/// Matches by name. The three parts add up to the matches of the suggestion.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub names: Vec<Named>,
    pub other: u64,
    pub unknown: u64,
}

/// What one suggestion for one agent is about. A part that the suggestion does
/// not name is `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    pub matches: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Tally>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commands: Option<Tally>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Tally>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projects: Option<Tally>,
}

/// The names of one suggestion while a scan runs.
#[derive(Default)]
pub(crate) struct Counter {
    tools: Names,
    commands: Names,
    files: Names,
    projects: Names,
}

#[derive(Default)]
struct Names {
    counts: BTreeMap<String, u64>,
    other: u64,
}

impl Names {
    fn add(&mut self, name: &str) {
        let name = plain_name(name).replace('`', "'");
        if name.is_empty() {
            return;
        }
        if self.counts.len() == NAMES_COUNTED && !self.counts.contains_key(&name) {
            self.other += 1;
        } else {
            *self.counts.entry(name).or_default() += 1;
        }
    }

    fn tally(&self, matches: u64) -> Tally {
        let known = self.counts.values().sum::<u64>() + self.other;
        let names = self.counts.iter().map(|(name, &count)| Named {
            name: name.clone(),
            count,
        });
        let mut tally = Tally {
            names: names.collect(),
            other: self.other,
            unknown: matches.saturating_sub(known),
        };
        tally.keep(NAMES_KEPT);
        tally
    }
}

impl Tally {
    /// Keeps the names with the most matches. The rest count as other.
    fn keep(&mut self, limit: usize) {
        self.names
            .sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
        self.other += self.names.iter().skip(limit).map(|n| n.count).sum::<u64>();
        self.names.truncate(limit);
    }

    fn total(&self) -> u64 {
        self.names.iter().map(|n| n.count).sum::<u64>() + self.other + self.unknown
    }

    /// Such as "`bash` 9 times, other tools 2 times".
    fn text(&self, kind: &str) -> String {
        let mut shown = self.clone();
        shown.keep(NAMES_SHOWN);
        let times = |count: u64| {
            let s = if count == 1 { "" } else { "s" };
            format!("{} time{s}", format_count(count))
        };
        let mut parts: Vec<_> = shown
            .names
            .iter()
            .map(|n| format!("`{}` {}", n.name, times(n.count)))
            .collect();
        if shown.other > 0 {
            parts.push(format!("other {kind}s {}", times(shown.other)));
        }
        if shown.unknown > 0 {
            parts.push(format!("unknown {kind} {}", times(shown.unknown)));
        }
        parts.join(", ")
    }
}

impl Counter {
    pub(crate) fn add(&mut self, subject: &Subject) {
        self.tools.add(&subject.tool);
        self.commands.add(&subject.command);
        self.files.add(&subject.file);
        self.projects.add(&subject.project);
    }

    pub(crate) fn about(&self, pattern: Pattern, matches: u64) -> About {
        let (tools, commands, files) = match pattern {
            Pattern::UnchangedRetries | Pattern::RepeatedSearch | Pattern::RetryRecovery => {
                (true, false, false)
            }
            Pattern::RepeatedRead => (true, false, true),
            Pattern::MissingCommand
            | Pattern::TestRecovery
            | Pattern::BuildRecovery
            | Pattern::NixTestRecovery => (false, true, false),
            _ => (false, false, false),
        };
        About {
            matches,
            tools: tools.then(|| self.tools.tally(matches)),
            commands: commands.then(|| self.commands.tally(matches)),
            files: files.then(|| self.files.tally(matches)),
            projects: Some(self.projects.tally(matches)),
        }
    }
}

/// The next thing to do. It is built in, so it holds no name from a session.
fn step(pattern: Pattern) -> Option<&'static str> {
    Some(match pattern {
        Pattern::UnchangedRetries => "read the first error and change one input before a retry",
        Pattern::RepeatedRead => "read only the lines you need",
        Pattern::RepeatedSearch => "search in one folder first",
        Pattern::MissingCommand => "open the project's dev shell first",
        Pattern::NixTestRecovery => "start tests with `nix develop -c`",
        Pattern::TestRecovery | Pattern::BuildRecovery => {
            "write the working command into the project's instructions"
        }
        Pattern::RetryRecovery => "write down what changed",
        Pattern::EditTest | Pattern::GenerateTest | Pattern::FormatTest => "save it as a skill",
        _ => return None,
    })
}

/// The line under a suggestion for the agents in `members`. `None` when the
/// scan that made them did not keep names.
pub(crate) fn line(all: &BTreeMap<String, About>, members: &[&Recommendation]) -> Option<String> {
    let pattern = members.first()?.pattern()?;
    // A saved item can be older than the names. Its matches are then unknown.
    let found: Vec<_> = members
        .iter()
        .map(|item| {
            let about = all.get(&item.id).filter(|a| a.matches == item.count);
            (item.count, about)
        })
        .collect();
    if found.iter().all(|(_, about)| about.is_none()) {
        return None;
    }
    let merged = |part: fn(&About) -> Option<&Tally>| {
        let mut sum = Tally::default();
        let mut present = false;
        for &(count, about) in &found {
            let Some(tally) = about.and_then(part) else {
                sum.unknown += count;
                continue;
            };
            present = true;
            debug_assert_eq!(tally.total(), count);
            sum.other += tally.other;
            sum.unknown += tally.unknown;
            for named in &tally.names {
                match sum.names.iter_mut().find(|n| n.name == named.name) {
                    Some(known) => known.count += named.count,
                    None => sum.names.push(named.clone()),
                }
            }
        }
        present.then(|| {
            sum.keep(sum.names.len());
            sum
        })
    };
    let mut sentences = Vec::new();
    let tools = merged(|a| a.tools.as_ref());
    if let Some(tools) = &tools {
        sentences.push(format!("{}.", tools.text("tool")));
    }
    if let Some(commands) = merged(|a| a.commands.as_ref()) {
        sentences.push(format!("{}.", commands.text("command")));
    }
    if let Some(files) = merged(|a| a.files.as_ref()) {
        sentences.push(format!("Files: {}.", files.text("file")));
    }
    let matches: u64 = members.iter().map(|item| item.count).sum();
    if let Some(projects) = merged(|a| a.projects.as_ref()) {
        match projects.names.first() {
            Some(top) if top.count == matches => sentences.push(format!("In `{}`.", top.name)),
            Some(top) if top.count > matches / 2 => {
                sentences.push(format!("Mostly in `{}`.", top.name));
            }
            Some(_) => sentences.push(format!("Projects: {}.", projects.text("project"))),
            // Without another name, the project is all there is to say.
            None if sentences.is_empty() => sentences.push("Project unknown.".into()),
            None => {}
        }
    }
    if let Some(step) = step(pattern) {
        sentences.push(format!("Step: {step}."));
    }
    Some(sentences.join(" "))
}

fn input_text<'a>(input: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| input[*key].as_str())
}

/// The command name and the file name of a call, where they are known.
pub(crate) fn detail(
    tool: ToolClass,
    operation: Operation,
    input: Option<&Value>,
) -> (String, String) {
    let decoded = input
        .and_then(Value::as_str)
        .and_then(|text| serde_json::from_str::<Value>(text).ok());
    let Some(input) = decoded.as_ref().or(input) else {
        return Default::default();
    };
    let command = input
        .as_str()
        .or_else(|| input_text(input, &["command", "cmd"]));
    match operation {
        Operation::Test | Operation::TestRun(..) | Operation::Build => {
            let name = command.and_then(|command| command_name(command, 0));
            (name.unwrap_or_default().into(), String::new())
        }
        Operation::Read => {
            let name = read_path(tool, input).and_then(base_name);
            (String::new(), name.unwrap_or_default())
        }
        _ => Default::default(),
    }
}

/// The one file that a read names.
pub(crate) fn read_path(tool: ToolClass, input: &Value) -> Option<&str> {
    const KEYS: [&str; 7] = [
        "file_path",
        "path",
        "TargetFile",
        "AbsolutePath",
        "filename",
        "file",
        "notebook_path",
    ];
    if tool == ToolClass::Shell {
        let command = input.as_str();
        command
            .or_else(|| input_text(input, &["command", "cmd"]))
            .and_then(cat_file)
    } else {
        input_text(input, &KEYS)
    }
}

/// The test or build that a command runs, from a fixed list of names.
fn command_name(command: &str, depth: u8) -> Option<&'static str> {
    let words: Vec<&str> = command.split_ascii_whitespace().collect();
    (0..words.len()).find_map(|at| match words[at..] {
        ["cargo", "test", ..] => Some("cargo test"),
        ["cargo", "nextest", ..] => Some("cargo nextest"),
        ["cargo", "build", ..] => Some("cargo build"),
        ["go", "test", ..] => Some("go test"),
        ["go", "build", ..] => Some("go build"),
        ["npm", "test", ..] | ["npm", "run", "test", ..] => Some("npm test"),
        ["pnpm", "test", ..] | ["pnpm", "run", "test", ..] => Some("pnpm test"),
        ["yarn", "test", ..] => Some("yarn test"),
        ["bun", "test", ..] | ["bun", "run", "test", ..] => Some("bun test"),
        ["npm", "build", ..] => Some("npm build"),
        ["pnpm", "build", ..] => Some("pnpm build"),
        ["pytest", ..] | ["python" | "python3", "-m", "pytest", ..] => Some("pytest"),
        ["jest", ..] => Some("jest"),
        ["vitest", ..] => Some("vitest"),
        // A script in quotes, as in `bash -c 'cargo test'`.
        [quoted, ..] if depth < 2 && quoted.starts_with(['\'', '"']) => {
            let start = quoted.as_ptr() as usize - command.as_ptr() as usize;
            command_name(&command[start + 1..], depth + 1)
        }
        _ => None,
    })
}

fn cat_file(command: &str) -> Option<&str> {
    match command.split_ascii_whitespace().collect::<Vec<_>>()[..] {
        ["cat", file] => Some(file.trim_matches(['\'', '"'])),
        _ => None,
    }
}

/// omp can add a line range or `raw` to a path.
pub(crate) fn without_range(mut path: &str) -> &str {
    while let Some((head, range)) = path.rsplit_once(':')
        && (range == "raw"
            || range
                .bytes()
                .all(|b| b.is_ascii_digit() || b"-+,".contains(&b)))
    {
        path = head;
    }
    path
}

/// The last part of a path without a line range. A URL can hold a secret, so it is
/// unknown.
fn last_part(path: &str) -> Option<&str> {
    if path.contains("://") || path.contains(['?', '\n']) {
        return None;
    }
    let path = path.trim_end_matches(['/', '\\']);
    let name = without_range(path.rsplit(['/', '\\']).next()?);
    (!matches!(name, "" | "." | "..")).then_some(name)
}

/// The name of a file. A long random one can hold a secret, so it is unknown.
fn base_name(path: &str) -> Option<String> {
    last_part(path)
        .filter(|name| !crate::records::is_opaque_token(name))
        .map(plain_name)
}

/// The same, but a long name made of ordinary words is known.
pub(crate) fn file_name(path: &str) -> Option<String> {
    let random = |word: &str| {
        let bytes = word.as_bytes();
        let digit = |byte: &u8| byte.is_ascii_digit();
        let switches = bytes
            .windows(2)
            .filter(|two| digit(&two[0]) != digit(&two[1]));
        bytes.len() >= 32
            || (bytes.len() >= 8
                && bytes.iter().any(digit)
                && !bytes.iter().all(digit)
                && (bytes.len() >= 16
                    || bytes.iter().all(u8::is_ascii_hexdigit)
                    || switches.count() >= 3))
    };
    last_part(path)
        .filter(|name| !name.split(|c: char| !c.is_alphanumeric()).any(random))
        .map(plain_name)
}

/// The program that a "command not found" line names.
pub(crate) fn missing_program(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let line = line.trim_end();
        let name = match line.split_once(": command not found: ") {
            Some((_, name)) => name,
            None => {
                let head = line.strip_suffix(": command not found")?;
                head.rsplit(": ").next()?
            }
        };
        let name = name.rsplit('/').next()?;
        (name.len() <= PROGRAM_BYTES_MAX
            && !name.is_empty()
            && !crate::records::is_opaque_token(name)
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)))
        .then(|| name.to_owned())
    })
}
