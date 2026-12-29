//! Work that a session did again: the same task for a subagent, the same large
//! read or search, and an edit that was taken back.
//!
//! While a session file is read, hashes of inputs and outputs are compared. What
//! stays is how often it happened, with the agent type or the name of the file.
//! No task, output or path is kept. Everything here stays on this computer.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "repeats_tests.rs"]
mod tests;

use crate::about::{file_name, read_path, without_range};
use crate::report::Facts;
use crate::shell::is_edit_tool;
use crate::source::{Source, plain_name};
pub(crate) use crate::taxonomy::Log;
use crate::taxonomy::{Again, Earlier, Operation, ToolClass};
pub use crate::taxonomy::{AgentRepeats, What};
use crate::verification::{Act, Root, edited_files, is_scratch, sessions_of, unwrap_header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::Hasher;

/// One time can be an accident, and one session can be a special case.
const TIMES_MIN: u64 = 3;
const SESSIONS_MIN: usize = 2;
/// A second look at a small text costs little and is often careful work. This is
/// also the limit of the suggestions about the same read twice in a row.
const TEXT_BYTES_MIN: usize = 16 * 1024;
/// More texts of that size than a context of a million tokens can hold.
const READS_KEPT: usize = 256;
const EDITS_KEPT: usize = 512;
const RUNS_KEPT: usize = 256;
const TRAIL_KEPT: usize = 64;
const SWAPS_KEPT: usize = 64;
/// How often the same edit can count as taken back once more.
const EARLIER_KEPT: usize = 16;

fn hash(parts: &[&str]) -> u64 {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    let digest = digest.finalize();
    u64::from_le_bytes(std::array::from_fn(|index| digest[index]))
}

/// A fast hash for long texts. It is only compared with others of one session
/// file, so another version of the standard library can only miss a repeat.
fn text_hash(text: &str) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    hasher.write(text.as_bytes());
    hasher.finish()
}

fn push<T>(list: &mut VecDeque<T>, item: T, kept: usize) {
    if list.len() == kept {
        list.pop_front();
    }
    list.push_back(item);
}

/// The last part of a path. An edit can name a file by another path than the
/// read did, so any edit of a file with this name counts.
fn last_part(path: &str) -> u64 {
    let path = without_range(unwrap_header(path));
    hash(&[path.rsplit(['/', '\\']).next().unwrap_or_default()])
}

fn whole_path(path: &str) -> u64 {
    hash(&[Root::plain(without_range(unwrap_header(path)))])
}

/// What a call asks for, kept until its result.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Ask {
    Read {
        what: What,
        request: u64,
        file: u64,
        last_part: u64,
        name: String,
        /// The results that the agent had when it asked.
        after: u32,
    },
    Edit {
        /// Empty when the call doesn't name its files.
        last_parts: Vec<u64>,
        swaps: Vec<Swap>,
    },
    /// An edit of files that aren't part of the project, by their paths.
    Scratch { files: Vec<u64> },
    Tasks {
        tasks: Vec<Task>,
        /// The jobs or calls whose end is reported later.
        waits: Vec<u64>,
        asked: i64,
        after: u32,
    },
}

/// One text that an edit replaced with another.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Swap {
    file: u64,
    name: String,
    old: u64,
    new: u64,
    /// The calls that took this edit back before it was made again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earlier: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Task {
    key: u64,
    name: String,
    failed: bool,
    cost: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct SeenText {
    what: What,
    request: u64,
    output: u64,
    #[serde(default)]
    file: u64,
    last_part: u64,
    result: u32,
}

#[derive(Clone, Serialize, Deserialize)]
struct Run {
    key: u64,
    start: i64,
    /// The time, and how many results the agent had then.
    end: Option<(i64, u32)>,
    waits: Vec<u64>,
    inside: bool,
}

/// What the rules compare while one session file is read.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Tracker {
    results: u32,
    reads: VecDeque<SeenText>,
    edits: VecDeque<Swap>,
    /// Edits that were taken back, each with the call that did it.
    taken_back: VecDeque<(Swap, u64)>,
    runs: VecDeque<Run>,
    /// The records since the last answer of the model.
    trail: VecDeque<u64>,
    /// Set for a record of a subagent in the file of its session.
    aside: bool,
    aside_at: Option<i64>,
}

impl Tracker {
    /// Older Claude Code versions wrote a subagent into the file of its session.
    pub(crate) fn step_aside(&mut self, aside: bool, at: i64) {
        self.aside = aside;
        if aside {
            self.aside_at = Some(at);
        }
    }

    /// The model lost the texts it had read: the agent wrote a summary, or the
    /// person went back in the conversation.
    pub(crate) fn forget_texts(&mut self) {
        self.reads.clear();
    }

    /// The person asked for something. They can have changed files, or want the
    /// same work again.
    pub(crate) fn new_request(&mut self) {
        self.runs.clear();
    }

    /// Follows the record before each record. A new request that doesn't follow the
    /// last answer starts from an earlier point of the conversation.
    pub(crate) fn follow(
        &mut self,
        id: Option<&str>,
        parent: Option<&str>,
        answer: bool,
        request: bool,
    ) {
        if self.aside {
            return;
        }
        if request
            && let Some(parent) = parent
            && !self.trail.is_empty()
            && !self.trail.contains(&hash(&[parent]))
        {
            self.forget_texts();
        }
        if answer {
            self.trail.clear();
        }
        if let Some(id) = id {
            push(&mut self.trail, hash(&[id]), TRAIL_KEPT);
        }
    }

    pub(crate) fn ask(
        &self,
        source: Option<Source>,
        name: &str,
        (tool, operation, act): (ToolClass, Operation, &Act),
        input: Option<&Value>,
        (asked, project): (i64, Option<&Root>),
    ) -> Option<Ask> {
        // The history of Antigravity is read without the text of its results.
        let reads = matches!(operation, Operation::Read | Operation::Search)
            && !self.aside
            && source != Some(Source::Agy);
        let edits = matches!(act, Act::Edit { .. });
        let delegates = match source {
            Some(Source::Claude) => matches!(name, "Task" | "Agent"),
            Some(Source::Omp) => name == "task",
            _ => false,
        };
        let decoded = input
            .and_then(Value::as_str)
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
            .filter(Value::is_object);
        let input = decoded.as_ref().or(input)?;
        if !edits && is_edit_tool(name, input) {
            let files = edited_files(input).into_iter().map(whole_path);
            return Some(Ask::Scratch {
                files: files.collect(),
            });
        }
        if !reads && !edits && !delegates {
            return None;
        }
        if delegates {
            let tasks = tasks(source, input);
            let background = source == Some(Source::Claude) && input["run_in_background"] == true;
            return (!tasks.is_empty()).then(|| Ask::Tasks {
                tasks,
                // The call itself, which `answer` fills in.
                waits: if background { vec![0] } else { Vec::new() },
                asked,
                after: self.results,
            });
        }
        if edits {
            return Some(Ask::Edit {
                last_parts: edited_files(input).into_iter().map(last_part).collect(),
                swaps: swaps(input, project),
            });
        }
        let (what, path) = match operation {
            Operation::Read => (What::Read, Some(read_path(tool, input)?)),
            _ => (What::Search, None),
        };
        Some(Ask::Read {
            what,
            request: request(name, input),
            file: path.map_or(0, whole_path),
            last_part: path.map_or(0, last_part),
            name: match path {
                Some(path) => file_name(path)?,
                None => String::new(),
            },
            after: self.results,
        })
    }

    /// Reads what the record says beside the text of a result. Claude Code and omp
    /// name there how a subagent ended, or that it still runs.
    pub(crate) fn delegated(ask: &mut Ask, details: &Value) {
        let Ask::Tasks { tasks, waits, .. } = ask else {
            return;
        };
        match details["status"].as_str() {
            Some("completed") => waits.clear(),
            Some(_) => *waits = vec![0],
            None => {}
        }
        let background = &details["async"];
        if background["state"] == "running" {
            let mut jobs: Vec<_> = background["jobIds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if jobs.is_empty() {
                jobs.extend(background["jobId"].as_str());
            }
            *waits = jobs.iter().map(|job| hash(&["job", job])).collect();
        }
        let results = details["results"].as_array().into_iter().flatten();
        for (place, result) in results.enumerate() {
            let place = result["index"].as_u64().map_or(place, |it| it as usize);
            if let Some(task) = tasks.get_mut(place) {
                task.failed = result["exitCode"].as_i64().unwrap_or(0) != 0
                    || result["aborted"] == true
                    || !result["error"].is_null();
                // Zero stands for a model without a known price.
                let usd = result["usage"]["cost"]["total"].as_f64();
                task.cost = usd
                    .map(|usd| (usd * 1_000_000.0).round() as u64)
                    .filter(|micros| *micros > 0);
            }
        }
    }

    /// A job of omp, or a subagent of Claude Code, ended in the background.
    pub(crate) fn job_ended(&mut self, job: &str, completed: bool, at: i64) {
        self.ended(hash(&["job", job]), completed, at);
    }

    /// Reads the message with which Claude Code reports the end of a subagent.
    pub(crate) fn notice(&mut self, text: &str, at: i64) {
        if self.runs.is_empty() {
            return;
        }
        let Some(notice) = notice_in(text) else {
            return;
        };
        let part = |name: &str| {
            let (_, rest) = notice.split_once(&format!("<{name}>"))?;
            Some(rest.split_once(&format!("</{name}>"))?.0)
        };
        if let (Some(call), Some(status)) = (part("tool-use-id"), part("status")) {
            self.ended(hash(&["call", call]), status == "completed", at);
        }
    }

    fn ended(&mut self, wait: u64, completed: bool, at: i64) {
        self.results = self.results.saturating_add(1);
        // This was no step of the agent, so the last read is still the last one.
        for text in &mut self.reads {
            if text.result.saturating_add(1) == self.results {
                text.result = self.results;
            }
        }
        if !completed {
            self.runs.retain(|run| !run.waits.contains(&wait));
            return;
        }
        for run in &mut self.runs {
            let before = run.waits.len();
            run.waits.retain(|other| *other != wait);
            if run.waits.is_empty() && before > 0 {
                run.end = Some((at, self.results));
                run.inside = self.aside_at.is_some_and(|aside| aside >= run.start);
            }
        }
    }

    /// A command that rewrites files ran. Which ones is unknown.
    pub(crate) fn rewritten(&mut self) {
        self.forget_texts();
    }

    /// Compares one result with the earlier ones. `failed` is `None` when the
    /// history doesn't show how the call ended.
    pub(crate) fn answer(
        &mut self,
        log: &mut Log,
        id: &str,
        ask: Option<Ask>,
        (failed, at, output): (Option<bool>, i64, &str),
    ) {
        self.results = self.results.saturating_add(1);
        let Some(ask) = ask else {
            return;
        };
        match ask {
            // An edit without a known end can have changed the file.
            Ask::Edit { last_parts, swaps } if failed != Some(true) => {
                self.reads.retain(|text| {
                    text.what == What::Read
                        && !last_parts.is_empty()
                        && !last_parts.contains(&text.last_part)
                });
                if failed == Some(false) {
                    self.compare_edits(log, id, swaps);
                }
            }
            // The name can also be the one of a file in the project, so only this path.
            Ask::Scratch { files } if failed != Some(true) => {
                self.reads
                    .retain(|text| text.what != What::Read || !files.contains(&text.file));
            }
            Ask::Read {
                what,
                request,
                file,
                last_part,
                name,
                after,
            } if failed == Some(false) => {
                let place = self
                    .reads
                    .iter()
                    .position(|text| text.what == what && text.request == request);
                let earlier = place.and_then(|place| self.reads.remove(place));
                let text = without_header(output);
                let text = text.trim_end_matches('\n');
                if text.len() < TEXT_BYTES_MIN {
                    return;
                }
                let output = text_hash(text);
                // The agent had the earlier text, and did something else since. The
                // suggestion about the same read twice in a row counts the others.
                if earlier.is_some_and(|earlier| {
                    earlier.output == output
                        && after >= earlier.result
                        && self.results - earlier.result > 1
                }) {
                    log.add(Again {
                        what,
                        name,
                        file,
                        call: hash(&["call", id]),
                        characters: text.chars().count() as u64,
                        cost: None,
                        run: None,
                    });
                }
                let seen = SeenText {
                    what,
                    request,
                    output,
                    file,
                    last_part,
                    result: self.results,
                };
                push(&mut self.reads, seen, READS_KEPT);
            }
            Ask::Tasks {
                tasks,
                mut waits,
                asked,
                after,
            } if failed == Some(false) => {
                for wait in waits.iter_mut().filter(|wait| **wait == 0) {
                    *wait = hash(&["call", id]);
                }
                // The text says it where an older record has no status.
                if waits.is_empty() && output.starts_with("Async agent launched") {
                    waits.push(hash(&["call", id]));
                }
                for task in tasks.iter().filter(|task| !task.failed) {
                    let earlier = self.runs.iter().rev().find_map(|run| {
                        let (end, result) = run.end.filter(|_| run.key == task.key)?;
                        (result <= after).then_some(Earlier {
                            start: run.start,
                            end,
                            again: asked,
                            inside: run.inside,
                        })
                    });
                    if earlier.is_some() {
                        log.add(Again {
                            what: What::Delegation,
                            name: task.name.clone(),
                            file: 0,
                            // Copies in one call count once.
                            call: hash(&["call", id, &task.key.to_string()]),
                            characters: 0,
                            cost: task.cost,
                            run: earlier,
                        });
                    }
                }
                for task in tasks.into_iter().filter(|task| !task.failed) {
                    let run = Run {
                        key: task.key,
                        start: asked,
                        end: waits.is_empty().then_some((at, self.results)),
                        waits: waits.clone(),
                        inside: self.aside_at.is_some_and(|aside| aside >= asked),
                    };
                    push(&mut self.runs, run, RUNS_KEPT);
                }
            }
            Ask::Edit { .. } | Ask::Scratch { .. } | Ask::Read { .. } | Ask::Tasks { .. } => {}
        }
    }

    fn compare_edits(&mut self, log: &mut Log, id: &str, swaps: Vec<Swap>) {
        let mut counted = BTreeSet::new();
        for mut swap in swaps {
            let same = |other: &Swap, old: u64, new: u64| {
                (other.file, other.old, other.new) == (swap.file, old, new)
            };
            // The edit came back, so it was only taken back for a while, such as to
            // see a test fail without it.
            let returned = self
                .taken_back
                .iter()
                .rposition(|(edit, _)| same(edit, swap.old, swap.new));
            if let Some((edit, call)) = returned.and_then(|place| self.taken_back.remove(place)) {
                swap.earlier = edit.earlier;
                log.again
                    .retain(|again| again.call != call && !swap.earlier.contains(&again.call));
                if swap.earlier.len() < EARLIER_KEPT {
                    swap.earlier.push(call);
                }
                push(&mut self.edits, swap, EDITS_KEPT);
                continue;
            }
            let replaced = self
                .edits
                .iter()
                .rposition(|edit| same(edit, swap.new, swap.old));
            let Some(edit) = replaced.and_then(|place| self.edits.remove(place)) else {
                push(&mut self.edits, swap, EDITS_KEPT);
                continue;
            };
            let call = hash(&["call", id, &swap.file.to_string()]);
            // Taken back once more, so the times before were no short try either.
            for call in edit.earlier.iter().copied().chain([call]) {
                if !counted.insert(call) || log.again.iter().any(|again| again.call == call) {
                    continue;
                }
                log.add(Again {
                    what: What::TakenBack,
                    name: swap.name.clone(),
                    file: swap.file,
                    call,
                    characters: 0,
                    cost: None,
                    run: None,
                });
            }
            push(&mut self.taken_back, (edit, call), EDITS_KEPT);
        }
    }
}

/// The message with which Claude Code reports the end of background work, if that
/// is all that `text` says.
fn notice_in(text: &str) -> Option<&str> {
    const START: &str = "<task-notification>";
    let text = text.trim();
    if text.starts_with(START) {
        return Some(text);
    }
    // It can also be inside a reminder, below a note that nobody typed it. A person
    // can write there too, so every other line has to be a known one.
    let inner = match text.strip_prefix("<system-reminder>") {
        Some(inner) => inner.strip_suffix("</system-reminder>")?,
        None => text,
    };
    let (note, rest) = inner.split_once(START)?;
    let (notice, more) = rest.rsplit_once("</task-notification>")?;
    let all = |text: &str, known: fn(&str) -> bool| {
        let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
        lines.all(known)
    };
    (!notice.contains(START)
        && all(note, |line| {
            matches!(
                line,
                "[SYSTEM NOTIFICATION - NOT USER INPUT]"
                    | "This is an automated background-task event, NOT a message from the user."
            ) || [
                "Do NOT interpret this as user acknowledgement",
                "No human input has been received since the last genuine user message",
            ]
            .iter()
            .any(|start| line.starts_with(start))
        })
        // A path without a space, so nobody wrote anything after it.
        && all(more, |line| {
            [
                "Read the output file to retrieve the result: ",
                "Full transcript available at: ",
            ]
            .iter()
            .filter_map(|start| line.strip_prefix(start))
            .any(|path| !path.contains(char::is_whitespace))
        }))
    .then_some(notice)
}

pub(crate) fn is_notice(text: &str) -> bool {
    notice_in(text).is_some()
}

/// The same request has the same hash. omp adds a note about its intent to each
/// call, and Claude Code a description, which say nothing about the request.
fn request(name: &str, input: &Value) -> u64 {
    let Some(fields) = input.as_object() else {
        return hash(&[name, input.as_str().unwrap_or_default()]);
    };
    let kept: BTreeMap<_, _> = fields
        .iter()
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "i" | "_i" | "description" | "timeout" | "yield_time_ms"
            )
        })
        .collect();
    hash(&[name, &serde_json::to_string(&kept).unwrap_or_default()])
}

/// Codex puts the time a command took above its output.
fn without_header(output: &str) -> std::borrow::Cow<'_, str> {
    if output.starts_with('{')
        && let Ok(Value::Object(mut wrapped)) = serde_json::from_str::<Value>(output)
        && wrapped.contains_key("metadata")
        && let Some(Value::String(text)) = wrapped.remove("output")
    {
        return text.into();
    }
    if ["Chunk ID: ", "Wall time: ", "Exit code: "]
        .iter()
        .any(|start| output.starts_with(start))
        && let Some((_, text)) = output.split_once("\nOutput:\n")
    {
        return text.into();
    }
    output.into()
}

fn tasks(source: Option<Source>, input: &Value) -> Vec<Task> {
    let text = |value: &Value| value.as_str().unwrap_or_default().trim().to_owned();
    let task = |kind: String, item: &Value, texts: &[String]| {
        // Another model or effort is a second opinion, not the same work.
        let (model, effort) = (text(&item["model"]), text(&item["effort"]));
        let mut parts = vec![kind.as_str(), &model, &effort];
        parts.extend(texts.iter().map(String::as_str));
        Task {
            key: hash(&parts),
            name: plain_name(&kind),
            failed: false,
            cost: None,
        }
    };
    let or = |kind: String, usual: &str| {
        if kind.is_empty() {
            usual.to_owned()
        } else {
            kind
        }
    };
    if source == Some(Source::Claude) {
        let kind = or(text(&input["subagent_type"]), "general-purpose");
        let prompt = text(&input["prompt"]);
        // A fork also gets the conversation, which is another one each time.
        if prompt.is_empty() || kind == "fork" {
            return Vec::new();
        }
        return vec![task(kind, input, &[prompt])];
    }
    let items = match input["tasks"].as_array() {
        Some(items) => items.iter().collect(),
        None => vec![input],
    };
    let known = items.into_iter().map(|item| {
        let mut texts = vec![text(&item["task"]), text(&item["assignment"])];
        texts.extend(item["steps"].as_array().into_iter().flatten().map(text));
        if texts.iter().all(String::is_empty) {
            return None;
        }
        texts.push(text(&input["context"]));
        let kind = or(text(&item["agent"]), &text(&input["agent"]));
        Some(task(or(kind, "task"), item, &texts))
    });
    // Without the text of one task, the results can't be told apart.
    known.collect::<Option<_>>().unwrap_or_default()
}

/// The texts that a call replaces. Empty when its input doesn't show the old text,
/// as with a whole new file or an edit by line numbers.
fn swaps(input: &Value, project: Option<&Root>) -> Vec<Swap> {
    let words = ["command", "cmd"]
        .iter()
        .find_map(|key| input[*key].as_array());
    let patch = input
        .as_str()
        .or_else(|| input["input"].as_str())
        .or_else(|| input["patch"].as_str())
        .or_else(|| {
            let words = words.filter(|words| words[..].first().is_some_and(|w| w == "apply_patch"));
            words?.get(1)?.as_str()
        });
    let mut found = Vec::new();
    if let Some(patch) = patch {
        patched(None, patch, project, &mut found);
    } else if let Some(path) = edited_files(input).last() {
        let lists = [&input["edits"], &input["ReplacementChunks"]];
        let items = lists.iter().filter_map(|list| list.as_array()).flatten();
        for item in std::iter::once(input).chain(items) {
            let text = |keys: [&str; 4]| keys.iter().find_map(|key| item[*key].as_str());
            if let (Some(old), Some(new)) = (
                text(["old_string", "oldText", "old_text", "TargetContent"]),
                text(["new_string", "newText", "new_text", "ReplacementContent"]),
            ) {
                add_swap(path, old, new, project, &mut found);
            } else if let Some(diff) = item["diff"].as_str() {
                patched(Some(path), diff, project, &mut found);
            }
        }
    }
    found
}

fn add_swap(path: &str, old: &str, new: &str, project: Option<&Root>, found: &mut Vec<Swap>) {
    if found.len() < SWAPS_KEPT
        && !is_scratch(path, project)
        && replaces(old, new)
        && let Some(name) = file_name(path)
    {
        found.push(Swap {
            file: hash(&[path.trim()]),
            name,
            old: text_hash(old),
            new: text_hash(new),
            earlier: Vec::new(),
        });
    }
}

/// The hunks of a patch, each with the lines around the change.
fn patched(path: Option<&str>, patch: &str, project: Option<&Root>, found: &mut Vec<Swap>) {
    let mut file = path;
    let (mut old, mut new) = (String::new(), String::new());
    for line in patch.lines().chain(["@@"]) {
        let header = line.starts_with("*** ");
        if header || line.starts_with("@@") {
            if let Some(file) = file {
                add_swap(file, &old, &new, project, found);
            }
            old.clear();
            new.clear();
            if header {
                file = line.strip_prefix("*** Update File: ").or(path);
            }
            continue;
        }
        let (text, removed, added) = match line.as_bytes().first() {
            Some(b'-') => (&line[1..], true, false),
            Some(b'+') => (&line[1..], false, true),
            _ => (line, true, true),
        };
        for (side, wanted) in [(&mut old, removed), (&mut new, added)] {
            if wanted {
                side.push_str(text);
                side.push('\n');
            }
        }
    }
}

/// Whether an edit replaced a text with another one. To add lines and take them
/// out again, such as for a debug message, is no change of mind.
fn replaces(old: &str, new: &str) -> bool {
    fn only_adds(old: &str, new: &str) -> bool {
        let mut lines = new.lines();
        if old.lines().all(|line| lines.any(|other| other == line)) {
            return true;
        }
        let start: usize = old
            .chars()
            .zip(new.chars())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum();
        new[start..].ends_with(&old[start..])
    }
    !old.trim().is_empty() && !new.trim().is_empty() && !only_adds(old, new) && !only_adds(new, old)
}

/// One thing that a session did again, with the session it belongs to.
pub(crate) struct Seen<'a> {
    pub(crate) agent: Source,
    pub(crate) what: What,
    pub(crate) name: &'a str,
    pub(crate) project: &'a str,
    file: u64,
    characters: u64,
    cost: Option<u64>,
    /// The place of the session in [`Facts::checks`].
    pub(crate) session: usize,
}

/// Everything that was done again. A delegation counts only when the files of the
/// session and of its subagents show no change since the earlier run began.
pub(crate) fn seen(facts: &Facts) -> Vec<Seen<'_>> {
    if facts
        .checks
        .iter()
        .all(|(_, file)| file.log.again.is_empty())
    {
        return Vec::new();
    }
    let sessions = sessions_of(&facts.checks);
    let mut files = BTreeMap::<usize, Vec<usize>>::new();
    for (file, session) in sessions.iter().enumerate() {
        files.entry(*session).or_default().push(file);
    }
    let projects: BTreeMap<_, _> = facts
        .sessions
        .iter()
        .filter_map(|session| Some((session.check?, session.project.as_str())))
        .collect();
    let unchanged = |session: usize, run: Earlier| {
        let logs = || {
            let files = files[&session].iter();
            files.map(|file| &facts.checks[*file].1)
        };
        let overlaps = |(from, to): (i64, i64), start: i64, end: i64| from <= end && to >= start;
        // Without the work of the earlier run, its edits are unknown.
        let known = run.inside
            || logs().any(|file| {
                file.is_subagent()
                    && file
                        .log
                        .span
                        .is_some_and(|span| overlaps(span, run.start, run.end))
            });
        known
            && !logs()
                .flat_map(|file| &file.log.changes)
                .any(|change| overlaps(*change, run.start, run.again))
    };
    let mut calls = BTreeSet::new();
    let mut seen = Vec::new();
    for (index, (agent, file)) in facts.checks.iter().enumerate() {
        for again in &file.log.again {
            if again
                .run
                .is_some_and(|run| !unchanged(sessions[index], run))
                || !calls.insert((*agent, again.call))
            {
                continue;
            }
            seen.push(Seen {
                agent: *agent,
                what: again.what,
                name: &again.name,
                project: projects.get(&index).copied().unwrap_or("other"),
                file: again.file,
                characters: again.characters,
                cost: again.cost,
                session: sessions[index],
            });
        }
    }
    seen
}

/// What is above the limits, by kind, project and name. A delegation has no
/// project, and a search no name.
pub(crate) fn above_limits(facts: &Facts) -> BTreeMap<(What, String, String), Vec<AgentRepeats>> {
    let mut subjects = BTreeMap::<_, Vec<Seen>>::new();
    for item in seen(facts) {
        let project = match item.what {
            What::Delegation => "",
            _ => item.project,
        };
        let subject = (item.what, project, item.name, item.agent, item.file);
        subjects.entry(subject).or_default().push(item);
    }
    let sessions = |items: &[Seen]| {
        let sessions: BTreeSet<_> = items.iter().map(|item| item.session).collect();
        sessions.len()
    };
    let mut named = BTreeMap::<_, BTreeMap<Source, Vec<Seen>>>::new();
    for ((what, project, name, agent, _), items) in subjects {
        if items.len() as u64 >= TIMES_MIN && sessions(&items) >= SESSIONS_MIN {
            // Two files with the same name in one project share an entry.
            named
                .entry((what, project.to_owned(), name.to_owned()))
                .or_default()
                .entry(agent)
                .or_default()
                .extend(items);
        }
    }
    let row = |(agent, items): (Source, Vec<Seen>)| AgentRepeats {
        agent,
        times: items.len() as u64,
        sessions: sessions(&items) as u64,
        characters: items.iter().map(|item| item.characters).sum(),
        cost_micros: items.iter().map(|item| item.cost).sum(),
    };
    named
        .into_iter()
        .map(|(subject, agents)| (subject, agents.into_iter().map(row).collect()))
        .collect()
}
