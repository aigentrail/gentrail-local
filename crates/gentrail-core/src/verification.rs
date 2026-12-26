//! Whether the work of a session was tested after its last edit.
//!
//! A session is verified when a test passed after its last edit. A build, lint
//! or type check alone is not enough, and neither is a result that another
//! command hid. Whatever can't be read is unknown. Only counts leave this
//! module, and they stay on this computer.

use crate::report::Source;
use crate::shell::{
    Unwrapped, basename, is_edit_tool, segment_is_shipping, segment_is_verify, shell_command,
    shell_tokens, unwrap_wrappers,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const DEPTH_MAX: u8 = 4;
const SEGMENTS_MAX: usize = 64;

/// The time of a call, then its place in the file.
pub(crate) type At = (i64, u32);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Check {
    /// Another command sets the status of the call.
    hidden: bool,
    /// A failed call can only mean that this check failed.
    blamed: bool,
}

/// What one tool call does that matters here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Act {
    #[default]
    Nothing,
    Edit {
        docs: bool,
    },
    Shell {
        test: Option<Check>,
        /// A build, lint or type check.
        weaker: Option<Check>,
        /// A commit, push or new pull request without a check before it.
        ships: bool,
        /// A command that rewrites files. We don't see which.
        rewrites: bool,
        /// It ends later, so the result of the call says nothing about it.
        background: bool,
    },
    Subagent,
}

impl Act {
    pub(crate) fn of(source: Option<Source>, name: &str, input: Option<&Value>) -> Self {
        let decoded = input
            .and_then(Value::as_str)
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
            .filter(Value::is_object);
        let Some(input) = decoded.as_ref().or(input) else {
            return Self::Nothing;
        };
        let name = if name == "local_shell_call" {
            "shell"
        } else {
            name
        };
        if is_edit_tool(name, input) {
            return Self::Edit {
                docs: edits_only_docs(input),
            };
        }
        // Claude Code and Codex keep a file for each subagent, so its edits are read.
        if matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "task" | "invoke_subagent" | "subagent" | "agent" | "spawn_agent" | "swarm"
        ) && !matches!(source, Some(Source::Claude | Source::Codex))
        {
            return Self::Subagent;
        }
        // Codex gives some commands as a list of words.
        let words: Vec<&str> = ["command", "cmd"]
            .iter()
            .find_map(|key| input[*key].as_array())
            .map(|words| words.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let joined = match words.as_slice() {
            [] => None,
            ["apply_patch", patch, ..] => {
                return Self::Edit {
                    docs: edits_only_docs(&Value::from(*patch)),
                };
            }
            ["bash" | "sh" | "zsh", "-c" | "-lc", script] => Some(json!({"command": script})),
            words => Some(json!({"command": words.join(" ")})),
        };
        let Some(command) = shell_command(name, joined.as_ref().unwrap_or(input)) else {
            return Self::Nothing;
        };
        let mut act = shell_act(command);
        if let Self::Shell { background, .. } = &mut act {
            *background = input["run_in_background"] == true || input["async"] == true;
        }
        act
    }
}

fn is_docs(path: &str) -> bool {
    let path = path.trim().to_ascii_lowercase();
    [".md", ".markdown", ".rst", ".adoc"]
        .iter()
        .any(|end| path.ends_with(end))
}

fn edits_only_docs(input: &Value) -> bool {
    let path = [
        "file_path",
        "path",
        "TargetFile",
        "Path",
        "file",
        "filename",
        "notebook_path",
    ]
    .iter()
    .find_map(|key| input[*key].as_str());
    if let Some(path) = path {
        return is_docs(path);
    }
    let patch = input
        .as_str()
        .or_else(|| input["input"].as_str())
        .or_else(|| input["patch"].as_str())
        .unwrap_or_default();
    let mut files = patch.lines().filter_map(|line| {
        ["*** Update File: ", "*** Add File: ", "*** Delete File: "]
            .iter()
            .find_map(|head| line.strip_prefix(head))
    });
    files
        .next()
        .is_some_and(|first| is_docs(first) && files.all(is_docs))
}

/// One command and the operator that follows it.
struct Segment {
    words: Vec<String>,
    then: &'static str,
}

fn segments(command: &str, depth: u8, out: &mut Vec<Segment>) {
    if depth >= DEPTH_MAX {
        return;
    }
    let mut words = Vec::new();
    let mut tokens = shell_tokens(command, true).into_iter();
    loop {
        let token = tokens.next();
        let then = match &token {
            Some(token) if !token.operator => {
                words.push(token.text.clone());
                continue;
            }
            Some(token) => match token.text.as_str() {
                "&&" => "&&",
                "||" => "||",
                "|" => "|",
                "&" => "&",
                _ => ";",
            },
            None => "",
        };
        if out.len() >= SEGMENTS_MAX {
            return;
        }
        match unwrap_wrappers(&words) {
            Unwrapped::Script(script) => segments(script, depth + 1, out),
            Unwrapped::Words([]) => {}
            Unwrapped::Words(words) => out.push(Segment {
                words: words.to_vec(),
                then: "",
            }),
        }
        // A line break after an operator doesn't replace it.
        if let Some(last) = out.last_mut()
            && (last.then.is_empty() || (words.is_empty() && then != ";"))
        {
            last.then = then;
        }
        words.clear();
        if token.is_none() {
            return;
        }
    }
}

/// `Some(true)` for a test, `Some(false)` for a build, lint or type check.
fn check_of(words: &[String]) -> Option<bool> {
    if !segment_is_verify(words)
        || words
            .iter()
            .any(|word| matches!(word.as_str(), "--collect-only" | "--co"))
    {
        return None;
    }
    let (first, rest) = words.split_first()?;
    let sub = rest.first().map(String::as_str).unwrap_or_default();
    let next = rest.get(1).map(String::as_str).unwrap_or_default();
    Some(match basename(first) {
        "pytest" | "jest" | "vitest" | "rspec" | "ctest" | "tox" | "nox" | "playwright"
        | "cypress" => true,
        "cargo" if sub == "nextest" => return (next == "run").then_some(true),
        "cargo" | "go" | "make" | "just" | "dotnet" | "mix" | "ast-grep" | "sg" => sub == "test",
        "npm" | "pnpm" | "yarn" | "bun" => sub == "test" || (sub == "run" && next == "test"),
        "python" | "python3" => matches!(next, "pytest" | "unittest"),
        "mvn" | "mvnw" => matches!(sub, "test" | "verify"),
        "gradle" | "gradlew" => matches!(sub, "test" | "check"),
        "zig" => true,
        "bundle" => next == "rspec",
        _ => false,
    })
}

fn ships(words: &[String]) -> bool {
    let program = words.first().map(|word| basename(word));
    segment_is_shipping(words)
        && (program == Some("git")
            || (program == Some("gh") && words.iter().any(|word| word == "create")))
}

fn rewrites(words: &[String]) -> bool {
    let code = |path: &str| {
        !path.starts_with("/tmp/")
            && path.rsplit_once('.').is_some_and(|(_, end)| {
                matches!(
                    end,
                    "rs" | "go"
                        | "py"
                        | "js"
                        | "ts"
                        | "tsx"
                        | "jsx"
                        | "java"
                        | "kt"
                        | "c"
                        | "h"
                        | "cc"
                        | "cpp"
                        | "rb"
                        | "php"
                        | "swift"
                        | "sh"
                        | "nix"
                        | "toml"
                        | "sql"
                        | "html"
                        | "css"
                )
            })
    };
    let Some((first, rest)) = words.split_first() else {
        return false;
    };
    let in_place = |flag: &String| flag.starts_with("-i") || flag.starts_with("--in-place");
    match basename(first) {
        "sed" if rest.iter().any(in_place) => return true,
        "perl" if rest.iter().any(|flag| flag == "-i" || flag == "-pi") => return true,
        "apply_patch" | "patch" => return true,
        "git" if rest.first().is_some_and(|sub| sub == "apply") => return true,
        _ => {}
    }
    words.iter().enumerate().any(|(index, word)| {
        word.strip_prefix('>').is_some_and(|target| {
            let target = target.trim_start_matches(['>', '|']);
            if target.is_empty() {
                words.get(index + 1).is_some_and(|next| code(next))
            } else {
                code(target)
            }
        })
    })
}

fn shell_act(command: &str) -> Act {
    let mut all = Vec::new();
    segments(command, 0, &mut all);
    // A line break or `;` at the end changes nothing.
    if let Some(last) = all.last_mut()
        && last.then == ";"
    {
        last.then = "";
    }
    let harmless = |words: &[String]| {
        check_of(words).is_some()
            || words.first().is_some_and(|word| {
                matches!(
                    basename(word),
                    "cd" | "export" | "echo" | "printf" | "true" | "pwd" | "set" | "source" | "."
                )
            })
    };
    let (mut test, mut weaker, mut shipped, mut rewritten) = (None, None, false, false);
    let mut checked = false;
    for (index, segment) in all.iter().enumerate() {
        rewritten |= rewrites(&segment.words);
        if ships(&segment.words) && !checked {
            shipped = true;
        }
        let Some(is_test) = check_of(&segment.words) else {
            continue;
        };
        checked = true;
        // The commands joined to this one with `&&`.
        let start = all[..index]
            .iter()
            .rposition(|other| other.then != "&&")
            .map_or(0, |at| at + 1);
        let check = Check {
            hidden: all[index..]
                .iter()
                .any(|other| !matches!(other.then, "&&" | ""))
                || (start > 0 && all[start - 1].then == "||"),
            blamed: all[start..].iter().all(|other| harmless(&other.words)),
        };
        *(if is_test { &mut test } else { &mut weaker }) = Some(check);
    }
    if test.is_none() && weaker.is_none() && !shipped && !rewritten {
        return Act::Nothing;
    }
    Act::Shell {
        test,
        weaker,
        ships: shipped,
        rewrites: rewritten,
        background: false,
    }
}

const PASSED: usize = 0;
const FAILED: usize = 1;
const HIDDEN: usize = 2;
const NO_RESULT: usize = 3;

/// What one session file recorded, as the latest time of each kind of event.
/// The files of a session and of its subagents add up in any order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeline {
    id: Option<[u8; 16]>,
    /// The session that started this one as a subagent.
    parent: Option<[u8; 16]>,
    /// The file has records of its own, not only of a subagent.
    main: bool,
    /// The agent marks the whole file as one of a subagent.
    subagent: bool,
    edit: Option<At>,
    code: bool,
    /// Latest passed, failed, hidden and unrecorded test.
    test: [Option<At>; 4],
    weaker: [Option<At>; 4],
    unchecked_ship: Option<At>,
    /// Something that can change files and that we can't read.
    unseen: Option<At>,
}

fn id_key(id: &str) -> [u8; 16] {
    let mut key = [0; 16];
    key.copy_from_slice(&Sha256::digest(id.as_bytes())[..16]);
    key
}

impl Timeline {
    /// Notes a record of the session `id`. `parent` is set on a record of a
    /// subagent, and empty when the agent doesn't name the session above it.
    pub(crate) fn identify(&mut self, id: Option<&str>, parent: Option<&str>) {
        if let Some(id) = id {
            self.id = Some(id_key(id));
        }
        match parent {
            Some(parent) => self.parent = Some(id_key(parent)),
            None => self.main = true,
        }
    }

    pub(crate) fn mark_subagent(&mut self, parent: &str) {
        self.subagent = true;
        self.parent = Some(id_key(parent));
    }

    fn is_subagent(&self) -> bool {
        self.subagent || (self.parent.is_some() && !self.main)
    }

    pub(crate) fn unseen(&mut self, at: At) {
        self.unseen = self.unseen.max(Some(at));
    }

    /// Adds a call with its result. `failed` is `None` without a result.
    pub(crate) fn add(&mut self, act: &Act, at: At, failed: Option<bool>, output: &str) {
        // A command that was turned down or not found didn't run its check.
        let never_ran = failed == Some(true)
            && matches!(act, Act::Shell { .. })
            && (output.starts_with("The user doesn't want to proceed")
                || output.starts_with("[Request interrupted")
                || output.contains("command not found"));
        let failed = failed.filter(|_| !never_ran);
        match *act {
            Act::Nothing => {}
            Act::Subagent => self.unseen(at),
            // A failed edit changed nothing.
            Act::Edit { docs } if failed != Some(true) => {
                self.edit = self.edit.max(Some(at));
                self.code |= !docs;
            }
            Act::Edit { .. } => {}
            Act::Shell {
                test,
                weaker,
                ships,
                rewrites,
                background,
            } => {
                if rewrites {
                    self.unseen(at);
                }
                let failed = failed.filter(|_| !background);
                let outcome = |check: Check| match failed {
                    None => NO_RESULT,
                    Some(_) if check.hidden => HIDDEN,
                    Some(false) => PASSED,
                    Some(true) if check.blamed => FAILED,
                    Some(true) => HIDDEN,
                };
                if let Some(check) = test {
                    let slot = &mut self.test[outcome(check)];
                    *slot = (*slot).max(Some(at));
                }
                if let Some(check) = weaker {
                    let slot = &mut self.weaker[outcome(check)];
                    *slot = (*slot).max(Some(at));
                }
                let edit = self.edit;
                let checked_before = self
                    .test
                    .iter()
                    .chain(&self.weaker)
                    .any(|check| *check > edit && *check < Some(at));
                if ships && failed == Some(false) && !checked_before {
                    self.unchecked_ship = self.unchecked_ship.max(Some(at));
                }
            }
        }
    }

    fn merge(&mut self, other: &Self) {
        self.edit = self.edit.max(other.edit);
        self.code |= other.code;
        for (mine, theirs) in self.test.iter_mut().zip(other.test) {
            *mine = (*mine).max(theirs);
        }
        for (mine, theirs) in self.weaker.iter_mut().zip(other.weaker) {
            *mine = (*mine).max(theirs);
        }
        self.unchecked_ship = self.unchecked_ship.max(other.unchecked_ship);
        self.unseen = self.unseen.max(other.unseen);
    }

    /// `None` for a session without an edit.
    fn state(&self) -> Option<State> {
        let edit = self.edit?;
        if !self.code {
            return Some(State::Unknown(Reason::OnlyDocsEdited));
        }
        let after = |at: Option<At>| at.filter(|at| *at > edit);
        let test = self.test.map(after);
        let weaker = self.weaker.map(after);
        let last_test = test.into_iter().max().flatten();
        let last_weaker = weaker.into_iter().max().flatten();
        let shipped = after(self.unchecked_ship).is_some();
        // A failed build or lint counts until another check comes after it.
        let weaker_failed = weaker[FAILED].is_some()
            && [weaker[PASSED], weaker[HIDDEN], weaker[NO_RESULT], last_test]
                .into_iter()
                .all(|other| other < weaker[FAILED]);
        let failed = (test[FAILED].is_some() && test[FAILED] == last_test) || weaker_failed;
        let state = if failed || (shipped && last_test.is_none() && last_weaker.is_none()) {
            State::NotVerified
        } else if let Some(last) = last_test {
            if test[HIDDEN] == Some(last) {
                State::Unknown(Reason::ResultHidden)
            } else if test[NO_RESULT] == Some(last) {
                State::Unknown(Reason::NoResultRecorded)
            } else if shipped {
                // Committed before any check, tested afterwards: the two rules disagree.
                State::Unknown(Reason::NoCheckSeen)
            } else {
                State::Verified
            }
        } else {
            State::Unknown(match last_weaker {
                _ if weaker[PASSED].is_some() => Reason::WeakerCheckOnly,
                None => Reason::NoCheckSeen,
                last if weaker[HIDDEN] == last => Reason::ResultHidden,
                _ => Reason::NoResultRecorded,
            })
        };
        let judged = last_test.max(last_weaker).unwrap_or(edit);
        Some(match state {
            State::Verified | State::NotVerified if self.unseen > Some(judged) => {
                State::Unknown(Reason::IncompleteData)
            }
            state => state,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Verified,
    NotVerified,
    Unknown(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    NoCheckSeen,
    ResultHidden,
    WeakerCheckOnly,
    NoResultRecorded,
    OnlyDocsEdited,
    IncompleteData,
}

impl Reason {
    fn text(self) -> &'static str {
        match self {
            Self::NoCheckSeen => "no check seen",
            Self::ResultHidden => "result hidden",
            Self::WeakerCheckOnly => "only a build or lint",
            Self::NoResultRecorded => "no result recorded",
            Self::OnlyDocsEdited => "only docs edited",
            Self::IncompleteData => "incomplete data",
        }
    }
}

/// The sessions with edits, by whether a test passed after the last one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub verified: u64,
    pub not_verified: u64,
    pub unknown: BTreeMap<Reason, u64>,
}

pub(crate) fn summarize<'a>(
    timelines: impl Iterator<Item = (Source, &'a Timeline)> + Clone,
) -> Summary {
    let mut sessions = Vec::<Timeline>::new();
    let mut ids = BTreeMap::new();
    for (source, timeline) in timelines.clone() {
        if !timeline.is_subagent() {
            if let Some(id) = timeline.id {
                ids.insert((source, id), sessions.len());
            }
            sessions.push(timeline.clone());
        }
    }
    let mut summary = Summary::default();
    for (source, timeline) in timelines.filter(|(_, timeline)| timeline.is_subagent()) {
        match timeline.parent.and_then(|id| ids.get(&(source, id))) {
            Some(&index) => sessions[index].merge(timeline),
            None if timeline.edit.is_some() => {
                *summary.unknown.entry(Reason::IncompleteData).or_default() += 1;
            }
            None => {}
        }
    }
    for state in sessions.iter().filter_map(Timeline::state) {
        match state {
            State::Verified => summary.verified += 1,
            State::NotVerified => summary.not_verified += 1,
            State::Unknown(reason) => *summary.unknown.entry(reason).or_default() += 1,
        }
    }
    summary
}

impl Summary {
    pub fn unknown_total(&self) -> u64 {
        self.unknown.values().sum()
    }

    pub fn sessions(&self) -> u64 {
        self.verified + self.not_verified + self.unknown_total()
    }

    /// The share of verified sessions among those with a known state. `None` when
    /// more than half are unknown.
    pub fn verified_percent(&self) -> Option<u64> {
        let known = self.verified + self.not_verified;
        (known > 0 && self.unknown_total() <= known)
            .then(|| (self.verified * 100 + known / 2) / known)
    }

    /// One line with the three counts, and one with the reasons for unknown.
    pub fn lines(&self) -> Vec<String> {
        if self.sessions() == 0 {
            return vec!["Tested after the last edit: no sessions with edits.".to_owned()];
        }
        let percent = self
            .verified_percent()
            .map_or_else(String::new, |percent| format!(" ({percent}% of known)"));
        let count = crate::report::format_count;
        let mut lines = vec![format!(
            "Tested after the last edit: {} verified, {} not verified, {} unknown{percent}",
            count(self.verified),
            count(self.not_verified),
            count(self.unknown_total()),
        )];
        if !self.unknown.is_empty() {
            let reasons: Vec<_> = self
                .unknown
                .iter()
                .map(|(reason, sessions)| format!("{} {}", reason.text(), count(*sessions)))
                .collect();
            lines.push(format!("Unknown: {}", reasons.join(" · ")));
        }
        lines
    }

    pub(crate) fn json(&self) -> Value {
        if self.sessions() == 0 {
            return json!({ "sessions_with_edits": 0 });
        }
        json!({
            "sessions_with_edits": self.sessions(),
            "verified": self.verified,
            "not_verified": self.not_verified,
            "unknown": self.unknown_total(),
            "unknown_reasons": self.unknown,
            "verified_percent": self.verified_percent(),
        })
    }
}
