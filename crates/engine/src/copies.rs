//! Records that an agent copied from one session file into another.
//!
//! A fork, a rewind or an edited request starts a new session file with the records
//! of an earlier one. The work happened once, so the scan counts such a record in
//! one file and leaves it out in the others. Only IDs decide what is a copy, never
//! a text: a person can ask for the same thing twice. A record that has no ID, or
//! that no other file is known to share, counts wherever it is.
//!
//! The local store keeps one row for each session file, under a hash of its path:
//! - its size and the time of its last change
//! - hashes of its session ID and of the IDs of some of its records, by which the
//!   files are found that belong together
//! - its first and last time, whether it is a fork, and whether it is in the scope
//! - a hash of the files that it was compared with
//! - the byte places of the copies in it
//!
//! It keeps no text, no ID and no path in plain form.

use crate::history::History;
use crate::records::{ParsedLine, Place, RecordState, is_user_item, is_uuid, plain};
use crate::scope::Scope;
use crate::source::Source;
use crate::transcript_files::{
    Budget, DEPTH_MAX, TranscriptFormat, excluded_entry, fingerprint, open_transcript,
    transcript_format,
};
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "copies_tests.rs"]
mod tests;

/// Most copies start with the first records of their original. A few of them are
/// enough to find the files that belong together, also if an agent changed one.
const LINKS_MAX: usize = 4;
/// How many records after a compaction of Claude Code link files too. A fork can
/// start with the compaction, or right after it.
const LINKS_AFTER_COMPACTION: usize = 2;
const COMPACTION: &str = "compact_boundary";
/// Files without IDs aren't read further than this to look for one. Claude Code's
/// are read to the end anyway, for their compactions.
const HEAD_BYTES_MAX: u64 = 1024 * 1024;
/// Leaves room below the limit of the local store for one value.
const RANGES_MAX: usize = 16 * 1024;

fn hash(parts: &[&str]) -> u64 {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    let digest = digest.finalize();
    u64::from_le_bytes(std::array::from_fn(|index| digest[index]))
}

/// The places of the copied records in one file: the first byte of the first
/// record, and the byte after the last one. In order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Copied(Vec<(u64, u64)>);

impl Copied {
    fn add(&mut self, place: &Range<u64>) {
        match self.0.last_mut() {
            Some((_, end)) if *end == place.start => *end = place.end,
            _ => self.0.push((place.start, place.end)),
        }
    }

    /// Whether the record that starts at this byte is a copy.
    pub(crate) fn contains(&self, start: u64) -> bool {
        let next = self.0.partition_point(|(from, _)| *from <= start);
        next > 0 && start < self.0[next - 1].1
    }

    /// Names the copies in the first `len` bytes. Empty without copies.
    pub(crate) fn name(&self, len: u64) -> String {
        let mut digest = Sha256::new();
        let mut any = false;
        for (from, to) in self.0.iter().filter(|(from, _)| *from < len) {
            any = true;
            digest.update(from.to_le_bytes());
            digest.update(to.min(&len).to_le_bytes());
        }
        if !any {
            return String::new();
        }
        format!("{:x}", digest.finalize())
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Payload<'a> {
    #[serde(rename = "type", borrow)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    turn_id: Option<&'a RawValue>,
    #[serde(borrow)]
    response_id: Option<&'a RawValue>,
    #[serde(borrow)]
    item: Option<&'a RawValue>,
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    #[serde(borrow)]
    forked_from_id: Option<&'a RawValue>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Line<'a> {
    #[serde(rename = "type", borrow)]
    kind: Option<Cow<'a, str>>,
    timestamp: Option<DateTime<Utc>>,
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    #[serde(borrow)]
    uuid: Option<&'a RawValue>,
    #[serde(rename = "parentSession", borrow)]
    parent_session: Option<&'a RawValue>,
    // Claude Code's SDK gives each copy a new ID and names the old one here.
    #[serde(rename = "forkedFrom", borrow)]
    forked_from: Option<&'a RawValue>,
    #[serde(borrow)]
    payload: Option<Payload<'a>>,
    #[serde(rename = "isMeta", borrow)]
    is_meta: Option<&'a RawValue>,
    #[serde(borrow)]
    subtype: Option<&'a RawValue>,
}

impl Line<'_> {
    /// Whether a person or a model wrote it, not the agent or a hook.
    fn is_message(&self) -> bool {
        matches!(
            self.kind.as_deref(),
            Some("user" | "assistant" | "message" | "custom_message")
        ) && self.is_meta.is_none_or(|meta| meta.get() != "true")
    }
}

/// The text of a JSON string without escapes, which no ID has.
/// What a record is known by: its own ID, and the ID of the record it was copied
/// from if the agent says so.
type Keys = [Option<u64>; 2];

/// Reads the IDs of the records of one file.
#[derive(Default)]
struct Reader {
    /// Codex: the turn that is open.
    turn: Option<u64>,
    /// Codex: how many records of a kind the turn had so far.
    places: HashMap<(u64, u64), u32>,
}

impl Reader {
    fn keys(&mut self, line: &Line, source: Source) -> Keys {
        // An ID of a few characters is only unique in its session.
        let timed = |id: &str| {
            let time = line.timestamp?.to_rfc3339();
            Some(hash(&["record", id, &time]))
        };
        match source {
            Source::Claude => {
                let key = |id: &str| {
                    if is_uuid(id) {
                        Some(hash(&["record", id]))
                    } else {
                        timed(id)
                    }
                };
                #[derive(Default, Deserialize)]
                #[serde(default)]
                struct Origin<'a> {
                    #[serde(rename = "messageUuid", borrow)]
                    record: Option<&'a RawValue>,
                }
                let origin = line
                    .forked_from
                    .and_then(|raw| serde_json::from_str::<Origin>(raw.get()).ok())
                    .unwrap_or_default();
                [
                    plain(line.uuid).and_then(key),
                    plain(origin.record).and_then(key),
                ]
            }
            Source::Pi | Source::Omp if line.kind.as_deref() != Some("session") => {
                [plain(line.id).and_then(timed), None]
            }
            Source::Codex => [self.codex_key(line), None],
            Source::Pi | Source::Omp | Source::Agy => [None, None],
        }
    }

    /// Codex gives a copied record a new time. The usage of a response names the
    /// response, but most records have no ID. Their turn has one, and a copy keeps its
    /// place among the records of its kind.
    fn codex_key(&mut self, line: &Line) -> Option<u64> {
        let payload = line.payload.as_ref()?;
        let kind = line.kind.as_deref()?;
        let part = payload.kind.as_deref().unwrap_or_default();
        if kind == "token_usage_record"
            && let Some(id) = plain(payload.response_id)
        {
            return Some(hash(&["response", id]));
        }
        let is_prompt_item = part == "item_completed" && payload.item.is_some_and(is_user_item);
        let named = || {
            plain(payload.turn_id)
                .filter(|id| is_uuid(id))
                .map(|id| hash(&["turn", id]))
        };
        match (kind, part) {
            ("event_msg", "task_started" | "turn_started") => self.turn = named(),
            ("turn_context", _) => self.turn = named().or(self.turn),
            _ => {}
        }
        let turn = self.turn?;
        // Without this, the first record after the turn could stand for another one
        // in each file.
        if kind == "event_msg" && matches!(part, "task_complete" | "turn_complete" | "turn_aborted")
        {
            self.turn = None;
        }
        let place = self
            .places
            .entry((turn, hash(&[kind, part, &is_prompt_item.to_string()])))
            .or_insert(0_u32);
        *place += 1;
        // Codex can rewrite one of two related files with the prompts as items. Each form
        // has places of its own, so that a file with both names a prompt once.
        let part = if is_prompt_item { "user_message" } else { part };
        Some(hash(&[
            "place",
            &turn.to_string(),
            kind,
            part,
            &place.to_string(),
        ]))
    }
}

/// What the start of a file says about where it belongs. Later records don't
/// change it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Head {
    /// Files that share one of these can hold the same records.
    links: Vec<u64>,
    /// Whether the agent says that the file is a fork.
    fork: bool,
    start: Option<i64>,
    /// Whether the scan reads this session.
    inside: bool,
}

/// What the local store keeps for one file.
#[derive(Serialize, Deserialize)]
struct Known {
    fingerprint: String,
    head: Head,
    /// The first and the last time in the file.
    span: Option<(i64, i64)>,
    /// The files that were compared, and the copies that this showed.
    family: String,
    copied: Vec<(u64, u64)>,
}

struct File {
    /// The place below the home directory, and the name that the session has there.
    path: PathBuf,
    session: PathBuf,
    format: TranscriptFormat,
    len: u64,
    fingerprint: String,
    known: Option<Known>,
    changed: bool,
}

struct Record {
    place: Range<u64>,
    keys: Keys,
    /// Whether the scan counts it in this file, if no other file owns it.
    counts: bool,
    /// Whether it stands for the work of a subagent there. A request in it counts
    /// as no task.
    subagent: bool,
    /// The answer of the model that it is a part of, or that it has a result for.
    response: Option<u64>,
    /// How many calls of that answer have no result in this file.
    open_calls: usize,
}

/// The records of one file, with its first and last time.
#[derive(Default)]
struct Contents {
    records: Vec<Record>,
    span: Option<(i64, i64)>,
}

/// The copies in all session files of one agent.
#[derive(Default)]
pub(crate) struct Copies(HashMap<PathBuf, Arc<Copied>>);

impl Copies {
    pub(crate) fn of(&self, session: &Path) -> Arc<Copied> {
        self.0.get(session).cloned().unwrap_or_default()
    }

    /// Finds the copies below `roots`. The scan reports what it can't read, so this
    /// passes over it.
    pub(crate) fn find(
        (home, home_path): (&Dir, &Path),
        roots: &[PathBuf],
        source: Source,
        scope: &Scope,
        window: &Range<DateTime<Utc>>,
        history: Option<&History>,
        budget: &Budget,
    ) -> Result<Self, String> {
        // Antigravity's conversations name no project, so the scan of one has none.
        if source == Source::Agy && !matches!(scope, Scope::User) {
            return Ok(Self::default());
        }
        let mut files = Vec::new();
        for root in roots {
            if let Ok(directory) = open_directory(home, root) {
                list(&directory, root, 1, source, &mut files, budget)?;
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let key = |file: &File| History::session_key(&file.session, scope);
        if let Some(history) = history {
            for file in &mut files {
                file.known = history
                    .copies(&key(file))
                    .and_then(|known| serde_json::from_str::<Known>(&known).ok())
                    .filter(|known| known.fingerprint == file.fingerprint);
            }
        }
        let unknown: Vec<_> = (0..files.len())
            .filter(|index| files[*index].known.is_none())
            .collect();
        let heads = in_parallel(&unknown, |index| {
            budget.check()?;
            Ok(match files[index].format {
                TranscriptFormat::Sqlite => read_steps(home_path, &files[index], true)
                    .ok()
                    .map(|(head, _)| head),
                _ => read_head(home, &files[index], source, scope).ok(),
            })
        })?;
        for (index, head) in unknown.into_iter().zip(heads) {
            // Look again in the next scan if the file couldn't be read.
            let Some(head) = head else {
                continue;
            };
            let file = &mut files[index];
            file.changed = true;
            file.known = Some(Known {
                fingerprint: file.fingerprint.clone(),
                head,
                span: None,
                family: String::new(),
                copied: Vec::new(),
            });
        }
        let mut copies = Self::default();
        for family in families(&files) {
            budget.check()?;
            for (index, copied) in compare(
                (home, home_path),
                &mut files,
                &family,
                source,
                scope,
                window,
                budget,
            )? {
                if !copied.0.is_empty() {
                    copies
                        .0
                        .insert(files[index].session.clone(), Arc::new(copied));
                }
            }
        }
        if let Some(history) = history {
            for file in files.iter().filter(|file| file.changed) {
                if let Some(known) = &file.known
                    && let Ok(known) = serde_json::to_string(known)
                {
                    history.save_copies(&key(file), &known)?;
                }
            }
        }
        Ok(copies)
    }
}

/// Opens a directory below the home directory without following a link.
fn open_directory(home: &Dir, path: &Path) -> io::Result<Dir> {
    path.components()
        .try_fold(home.try_clone()?, |parent, component| {
            parent.open_dir_nofollow(component)
        })
}

/// Lists the session files that the scan reads.
fn list(
    directory: &Dir,
    path: &Path,
    depth: u32,
    source: Source,
    files: &mut Vec<File>,
    budget: &Budget,
) -> Result<(), String> {
    let Ok(entries) = directory.entries() else {
        return Ok(());
    };
    for entry in entries.flatten() {
        budget.check()?;
        let name = entry.file_name();
        if excluded_entry(&name) {
            continue;
        }
        let Ok(metadata) = directory.symlink_metadata(&name) else {
            continue;
        };
        if metadata.is_dir() {
            // The scan reads only the immediate children for Antigravity.
            if depth < DEPTH_MAX
                && source != Source::Agy
                && let Ok(child) = directory.open_dir_nofollow(&name)
            {
                list(&child, &path.join(&name), depth + 1, source, files, budget)?;
            }
        } else if metadata.is_file()
            && let Some(format) = transcript_format(&name, source)
            && let Ok(fingerprint) = fingerprint(
                directory,
                &name,
                &metadata,
                matches!(format, TranscriptFormat::Sqlite),
            )
        {
            let plain = name.to_str().and_then(crate::compressed::plain_name);
            // Both exist for a moment while Codex compresses a session.
            if plain.is_some_and(|plain| directory.symlink_metadata(plain).is_ok()) {
                continue;
            }
            files.push(File {
                session: path.join(plain.map_or(name.as_os_str(), |plain| plain.as_ref())),
                path: path.join(&name),
                format,
                len: metadata.len(),
                fingerprint,
                known: None,
                changed: false,
            });
        }
    }
    Ok(())
}

/// Runs `work` for each index on several threads and returns the results in order.
fn in_parallel<T: Send>(
    indexes: &[usize],
    work: impl Fn(usize) -> Result<T, String> + Sync,
) -> Result<Vec<T>, String> {
    let workers = std::thread::available_parallelism()
        .map_or(4, usize::from)
        .min(indexes.len());
    if workers <= 1 {
        return indexes.iter().map(|index| work(*index)).collect();
    }
    let next = AtomicUsize::new(0);
    let (next, work) = (&next, &work);
    let mut done = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(move || {
                    let mut done = Vec::new();
                    while let Some(index) = indexes.get(next.fetch_add(1, Ordering::Relaxed)) {
                        done.push((*index, work(*index)));
                    }
                    done
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().map_err(|_| "session comparison failed"))
            .collect::<Result<Vec<_>, _>>()
    })?
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

/// Calls `line` with each record that the scan can read, until it returns false.
fn each_line(
    home: &Dir,
    file: &File,
    mut line: impl FnMut(Range<u64>, &[u8]) -> bool,
) -> io::Result<()> {
    let name = file.path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let directory = open_directory(home, file.path.parent().unwrap_or(Path::new("")))?;
    let mut opened = open_transcript(&directory, &name.to_owned())?;
    let mut reader = BufReader::with_capacity(64 * 1024, file.format.reader(&mut opened, file.len));
    let (mut start, mut record) = (0, Vec::new());
    loop {
        record.clear();
        let read = (&mut reader)
            .take(crate::pii::RECORD_BYTES_MAX as u64 + 1)
            .read_until(b'\n', &mut record)?;
        if read == 0 {
            return Ok(());
        }
        let mut end = start + read as u64;
        if record.last() != Some(&b'\n') {
            // The rest of a record that is too large, or the end of the file.
            loop {
                let rest = reader.fill_buf()?;
                let (skipped, last) = match memchr::memchr(b'\n', rest) {
                    Some(newline) => (newline + 1, true),
                    None => (rest.len(), rest.is_empty()),
                };
                reader.consume(skipped);
                end += skipped as u64;
                if last {
                    break;
                }
            }
        }
        if !line(start..end, &record) {
            return Ok(());
        }
        start = end;
    }
}

fn read_head(home: &Dir, file: &File, source: Source, scope: &Scope) -> io::Result<Head> {
    let mut head = Head::default();
    let mut reader = Reader::default();
    let mut inside = matches!(scope, Scope::User).then_some(true);
    let (mut keys, mut messages) = (0, 0);
    let mut first = true;
    let mut at_start = true;
    let mut after_compaction = 0;
    let compaction = memchr::memmem::Finder::new(COMPACTION);
    each_line(home, file, |place, raw| {
        if !at_start {
            // Only the compactions matter in the rest.
            if after_compaction == 0 && compaction.find(raw).is_none() {
                return true;
            }
            if let Ok(line) = serde_json::from_slice::<Line>(raw) {
                let found = reader.keys(&line, source);
                if plain(line.subtype) == Some(COMPACTION) {
                    after_compaction = 1 + LINKS_AFTER_COMPACTION;
                }
                if after_compaction > 0 && found != [None, None] {
                    after_compaction -= 1;
                    head.links.extend(found.into_iter().flatten());
                }
            }
            return true;
        }
        if inside.is_none()
            && let Ok(crate::records::ParsedLine::Entry(entry)) = crate::records::parse_line(raw)
            && let Ok(directory) = entry.scope_directory(source)
        {
            inside = scope
                .admits_directory(directory.as_deref())
                .unwrap_or(Some(false))
                // A copy from elsewhere says nothing about the fork.
                .filter(|inside| *inside || !entry.names_origin());
        }
        if let Ok(line) = serde_json::from_slice::<Line>(raw) {
            if head.start.is_none() {
                head.start = line.timestamp.map(|time| time.timestamp_millis());
            }
            head.fork |= line.forked_from.is_some();
            // The first header is the session's own. Others come with the copies.
            if first && matches!(line.kind.as_deref(), Some("session" | "session_meta")) {
                first = false;
                head.fork |= plain(line.parent_session).is_some();
                if let Some(payload) = &line.payload {
                    let from = plain(payload.forked_from_id);
                    head.fork |= from.is_some();
                    let sessions = [plain(payload.id), from];
                    let sessions = sessions.into_iter().flatten();
                    head.links.extend(sessions.map(|id| hash(&["session", id])));
                }
            }
            let found = reader.keys(&line, source);
            let compacts = plain(line.subtype) == Some(COMPACTION);
            if compacts {
                after_compaction = 1 + LINKS_AFTER_COMPACTION;
            }
            // An agent or a hook can write records of its own before the copies, so
            // the first messages count apart.
            let message = line.is_message() && messages < LINKS_MAX;
            if found != [None, None] && (keys < LINKS_MAX || message || after_compaction > 0) {
                keys += 1;
                messages += usize::from(message);
                after_compaction = after_compaction.saturating_sub(1);
                head.links.extend(found.into_iter().flatten());
            }
        }
        let linked = keys >= LINKS_MAX && (messages >= LINKS_MAX || source == Source::Codex);
        let to_the_end = source == Source::Claude;
        at_start = !(linked && inside.is_some()) && (to_the_end || place.end < HEAD_BYTES_MAX);
        at_start || to_the_end
    })?;
    head.inside = inside == Some(true);
    Ok(head)
}

/// How many steps with a call link the conversations of Antigravity.
const CALL_LINKS_MAX: usize = 64;

/// Reads a conversation of Antigravity, or with `head_only` its start. A copy keeps
/// the IDs of the calls and the times of the steps, to the nanosecond.
fn read_steps(home_path: &Path, file: &File, head_only: bool) -> Result<(Head, Contents), String> {
    let mut head = Head {
        inside: true,
        ..Head::default()
    };
    let mut contents = Contents::default();
    let mut calls = HashMap::<u64, (u64, bool)>::new();
    let mut steps = 0;
    let path = home_path.join(&file.path);
    let (subagent, model_calls) = crate::agy_database::each_step(&path, |place, step| {
        let time = step.at.timestamp_millis();
        contents.extend_span(time);
        head.start = head.start.or(Some(time));
        let mut name = vec![step.kind.to_string(), step.at.to_rfc3339()];
        name.extend(step.calls.iter().map(|(call, _)| call.to_string()));
        // Whole seconds are too coarse to tell steps without a call apart.
        let exact = step.at.timestamp_subsec_nanos() != 0;
        if step.calls.is_empty() && !exact {
            name.push(place.to_string());
        }
        let name: Vec<&str> = name.iter().map(String::as_str).collect();
        let key = hash(&name);
        if exact || !step.calls.is_empty() {
            steps += 1;
            head.links.push(key);
        }
        let mut response = None;
        for (call, asks) in step.calls {
            if asks {
                let response = *response.get_or_insert(call);
                calls.entry(call).or_insert((response, true));
            } else {
                let (asked, open) = calls.entry(call).or_insert((call, true));
                *open = false;
                response = Some(*asked);
            }
        }
        contents.records.push(Record {
            place: place..place + 1,
            keys: [Some(key), None],
            counts: true,
            subagent: false,
            response,
            open_calls: 0,
        });
        !(head_only && steps >= CALL_LINKS_MAX)
    })?;
    let changed = crate::agy_database::modified(&path).unwrap_or(std::time::UNIX_EPOCH);
    let changed = DateTime::<Utc>::from(changed).timestamp_millis();
    for call in model_calls {
        contents.extend_span(call.at.map_or(changed, |at| at.timestamp_millis()));
        contents.records.push(Record {
            place: call.place..call.place + 1,
            keys: [model_call_key(&call), None],
            counts: true,
            subagent: false,
            response: None,
            open_calls: 0,
        });
    }
    for record in &mut contents.records {
        record.subagent = subagent;
    }
    contents.count_open(&calls);
    Ok((head, contents))
}

/// A copy keeps the time of the step, the model and the counts of a call. Without an
/// exact time or without a count, two equal calls can be different ones.
fn model_call_key(call: &crate::agy_database::CallIdentity) -> Option<u64> {
    let at = call.at.filter(|at| at.timestamp_subsec_nanos() != 0)?;
    let usage = &call.usage;
    let counts = [
        usage.input_tokens,
        usage.output_tokens,
        usage.cache_read_tokens,
    ];
    if counts[1] == 0 || counts[0] == 0 && counts[2] == 0 {
        return None;
    }
    let [input, output, cached] = counts.map(|count| count.to_string());
    let at = at.to_rfc3339();
    Some(hash(&[
        "model",
        &at,
        &usage.model,
        &input,
        &output,
        &cached,
    ]))
}

impl Contents {
    fn extend_span(&mut self, time: i64) {
        let (first, last) = self.span.unwrap_or((time, time));
        self.span = Some((first.min(time), last.max(time)));
    }

    fn count_open(&mut self, calls: &HashMap<u64, (u64, bool)>) {
        let mut open = HashMap::<u64, usize>::new();
        for (response, _) in calls.values().filter(|(_, open)| *open) {
            *open.entry(*response).or_default() += 1;
        }
        for record in &mut self.records {
            let response = record.response.and_then(|response| open.get(&response));
            record.open_calls = response.copied().unwrap_or_default();
        }
    }
}

/// Reads the records of a file the way the scan does. One that the scan won't
/// report must not own a record, or its work would count nowhere.
fn read_contents(home: &Dir, file: &File, source: Source, scope: &Scope) -> io::Result<Contents> {
    let project = !matches!(scope, Scope::User);
    let mut contents = Contents::default();
    let mut reader = Reader::default();
    let mut state = RecordState::default();
    if source == Source::Omp {
        state.place(&file.path);
    }
    let mut selected = !project;
    let mut left_out = false;
    // The answer that each call is a part of, and whether the call has no result yet.
    let mut calls = HashMap::<u64, (u64, bool)>::new();
    each_line(home, file, |place, raw| {
        let content = raw.strip_suffix(b"\n").unwrap_or(raw);
        if content.len() >= crate::pii::RECORD_BYTES_MAX {
            // A scan of one project skips the whole file then.
            left_out = project;
            return !left_out;
        }
        let entry = match crate::records::parse_line(content) {
            Ok(ParsedLine::Entry(entry)) => Some(entry),
            _ => None,
        };
        let mut away = false;
        if project && let Some(entry) = &entry {
            let included = entry
                .scope_directory(source)
                .and_then(|directory| scope.admits_directory(directory.as_deref()));
            match state.place_in_scope(entry, source, included) {
                Ok(Place::Decides(Some(true))) => selected = true,
                Ok(Place::Decides(None)) => {}
                Ok(Place::Away | Place::Unclear) => away = true,
                Ok(Place::Decides(Some(false))) | Err(_) => {
                    left_out = true;
                    return false;
                }
            }
        }
        if let Ok(line) = serde_json::from_slice::<Line>(content) {
            let subagent = entry
                .as_ref()
                .is_some_and(|entry| state.is_subagent_record(entry, source));
            if let Some(time) = line.timestamp.map(|time| time.timestamp_millis()) {
                contents.extend_span(time);
            }
            let keys = reader.keys(&line, source);
            if keys != [None, None] {
                let counts = selected && !away && entry.is_some() && line.timestamp.is_some();
                let mut response = None;
                if let Some(entry) = entry.as_ref().filter(|_| counts) {
                    response = entry.response();
                    entry.each_call(|call, asks| {
                        if asks {
                            let response = *response.get_or_insert(call);
                            calls.insert(call, (response, true));
                        } else if let Some((asked, open)) = calls.get_mut(&call) {
                            *open = false;
                            response = Some(*asked);
                        }
                    });
                }
                contents.records.push(Record {
                    place,
                    keys,
                    counts,
                    subagent,
                    response,
                    open_calls: 0,
                });
            }
        }
        true
    })?;
    if left_out {
        contents.records.clear();
    }
    contents.count_open(&calls);
    Ok(contents)
}

/// The groups of files that can hold the same records.
fn families(files: &[File]) -> Vec<Vec<usize>> {
    fn top(above: &mut [usize], mut index: usize) -> usize {
        while above[index] != index {
            above[index] = above[above[index]];
            index = above[index];
        }
        index
    }
    let mut above: Vec<usize> = (0..files.len()).collect();
    let mut first = HashMap::new();
    let heads = files
        .iter()
        .enumerate()
        .filter_map(|(index, file)| Some((index, &file.known.as_ref()?.head)))
        .filter(|(_, head)| head.inside);
    for (index, head) in heads {
        for link in &head.links {
            let other = *first.entry(*link).or_insert(index);
            let (a, b) = (top(&mut above, index), top(&mut above, other));
            above[a.max(b)] = a.min(b);
        }
    }
    let mut groups = std::collections::BTreeMap::<usize, Vec<usize>>::new();
    for index in 0..files.len() {
        groups
            .entry(top(&mut above, index))
            .or_default()
            .push(index);
    }
    groups
        .into_values()
        .filter(|group| group.len() > 1)
        .collect()
}

/// Finds the copies in one family, or takes them from the last scan if no file
/// changed since.
fn compare(
    (home, home_path): (&Dir, &Path),
    files: &mut [File],
    family: &[usize],
    source: Source,
    scope: &Scope,
    window: &Range<DateTime<Utc>>,
    budget: &Budget,
) -> Result<Vec<(usize, Copied)>, String> {
    let window = window.start.timestamp_millis()..window.end.timestamp_millis();
    // A session with nothing in the window counts nowhere, so another file has to
    // count what it shares with it.
    let counts = |span: Option<(i64, i64)>| {
        span.is_some_and(|(first, last)| last >= window.start && first < window.end)
    };
    // Nothing else shows that a file can't be opened any more.
    let opens: Vec<_> = family
        .iter()
        .map(|index| match files[*index].format {
            TranscriptFormat::Sqlite => read_steps(home_path, &files[*index], true).is_ok(),
            _ => each_line(home, &files[*index], |_, _| false).is_ok(),
        })
        .collect();
    let name = |files: &[File]| {
        let mut digest = Sha256::new();
        for (index, opens) in family.iter().zip(&opens) {
            digest.update([u8::from(*opens)]);
            let known = files[*index].known.as_ref()?;
            digest.update(files[*index].session.as_os_str().as_encoded_bytes());
            digest.update([0]);
            digest.update(files[*index].fingerprint.as_bytes());
            digest.update([0, u8::from(counts(Some(known.span?)))]);
        }
        Some(format!("{:x}", digest.finalize()))
    };
    if let Some(name) = name(files) {
        let known: Option<Vec<_>> = family
            .iter()
            .map(|index| {
                let known = files[*index].known.as_ref()?;
                (known.family == name).then(|| (*index, Copied(known.copied.clone())))
            })
            .collect();
        if let Some(known) = known {
            return Ok(known);
        }
    }
    let contents = in_parallel(family, |index| {
        budget.check()?;
        Ok(match files[index].format {
            TranscriptFormat::Sqlite => read_steps(home_path, &files[index], false)
                .map(|(_, contents)| contents)
                .unwrap_or_default(),
            _ => read_contents(home, &files[index], source, scope).unwrap_or_default(),
        })
    })?;
    let mut order: Vec<usize> = (0..family.len())
        .filter(|place| counts(contents[*place].span))
        .collect();
    // The original keeps its records. A fork can have other costs in its copies.
    order.sort_by_key(|place| {
        let head = files[family[*place]]
            .known
            .as_ref()
            .map(|known| &known.head);
        head.map(|head| (head.fork, head.start.unwrap_or(i64::MAX), *place))
    });
    let mut found = vec![Copied::default(); family.len()];
    // A copy with an ID of its own names the one before, up to the first.
    let origins: HashMap<u64, u64> = contents
        .iter()
        .flat_map(|contents| &contents.records)
        .filter_map(|record| Some((record.keys[0]?, record.keys[1]?)))
        .collect();
    let first = |keys: &Keys| {
        let mut key = keys[1].or(keys[0])?;
        // Damaged files could name each other.
        for _ in 0..files.len() {
            match origins.get(&key) {
                Some(origin) => key = *origin,
                None => break,
            }
        }
        Some(key)
    };
    let mut owners = HashMap::<u64, ((usize, bool), usize)>::new();
    for place in &order {
        for record in contents[*place].records.iter().filter(|r| r.counts) {
            let Some(key) = first(&record.keys) else {
                continue;
            };
            // A call and its result count in one file, or the outcome would be lost.
            // Only a file that a person wrote in counts their request.
            let rank = (record.open_calls, record.subagent);
            let owner = owners.entry(key).or_insert((rank, *place));
            if rank < owner.0 {
                *owner = (rank, *place);
            }
        }
    }
    for place in &order {
        for record in &contents[*place].records {
            let owner = first(&record.keys).and_then(|key| owners.get(&key));
            if owner.is_some_and(|(_, owner)| owner != place) {
                found[*place].add(&record.place);
            }
        }
    }
    for (index, contents) in family.iter().zip(&contents) {
        if let Some(known) = &mut files[*index].known {
            // Without a time, the next scan has to look again.
            known.span = contents.span;
        }
    }
    let name = name(files).unwrap_or_default();
    let mut copies = Vec::new();
    for (index, copied) in family.iter().zip(found) {
        let file = &mut files[*index];
        file.changed = true;
        if let Some(known) = &mut file.known {
            let fits = copied.0.len() <= RANGES_MAX;
            known.family = if fits { name.clone() } else { String::new() };
            known.copied = if fits { copied.0.clone() } else { Vec::new() };
        }
        copies.push((*index, copied));
    }
    Ok(copies)
}
