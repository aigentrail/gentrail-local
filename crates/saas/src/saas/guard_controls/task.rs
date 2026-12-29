//! The tokens of the task that just ended, for the alert on an expensive task.
//! Only model names and token counts are sent. Gentrail prices them.
//!
//! The agent's session file is read for the usage numbers and the model names.
//! Each read starts where the last one stopped, so that a task that ends twice
//! isn't counted twice.
use super::{
    Connection, Mode, available, directory, eprint_line, http_with_timeout, lock, read_limited,
    replace, settings, url,
};
use crate::saas::{
    Rollout, hex_id,
    rollout::{RECORDED, USAGE_KINDS},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REPORT_TIMEOUT: Duration = Duration::from_secs(1);
const LINE_BYTES_MAX: u64 = 8 << 20;
const SEEN_MAX: usize = 50_000;
const CURSOR_BYTES_MAX: u64 = 1 << 20;
const CURSOR_KEPT: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MODELS_MAX: usize = 64;
const SUBAGENTS_MAX: usize = 256;
/// Above this prompt length, Claude Haiku 5.5 has another price per request.
const HAIKU_LONG_PROMPT_TOKENS: u64 = 100_000;

#[derive(Clone, Copy)]
enum Format {
    Claude,
    Codex,
}

/// The server's field names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Usage {
    model: String,
    calls: u64,
    input: u64,
    output: u64,
    cache_read: u64,
    #[serde(rename = "CacheWrite5m")]
    cache_write_5m: u64,
    #[serde(rename = "CacheWrite1h")]
    cache_write_1h: u64,
}

impl Usage {
    fn add(&mut self, other: &Usage) {
        self.calls = self.calls.saturating_add(other.calls);
        self.input = self.input.saturating_add(other.input);
        self.output = self.output.saturating_add(other.output);
        self.cache_read = self.cache_read.saturating_add(other.cache_read);
        self.cache_write_5m = self.cache_write_5m.saturating_add(other.cache_write_5m);
        self.cache_write_1h = self.cache_write_1h.saturating_add(other.cache_write_1h);
    }

    fn tokens(&self) -> u64 {
        [
            self.input,
            self.output,
            self.cache_read,
            self.cache_write_5m,
            self.cache_write_1h,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }
}

type Totals = BTreeMap<String, Usage>;

fn add(totals: &mut Totals, usage: Usage) {
    if usage.tokens() == 0 {
        return;
    }
    totals
        .entry(usage.model.clone())
        .or_insert_with(|| Usage {
            model: usage.model.clone(),
            ..Usage::default()
        })
        .add(&usage);
}

/// Where the next read of one session file starts.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Cursor {
    offset: u64,
    /// What Codex counted up to `offset`, so that a repeated event isn't counted twice.
    codex: Option<Rollout>,
    /// The same in a cursor of 0.8.16 and before.
    #[serde(skip_serializing)]
    codex_total: u64,
    #[serde(skip_serializing)]
    codex_model: String,
    /// Claude messages already counted. A resumed session writes them again.
    seen: Vec<String>,
}

/// The new usage of one file.
struct Batch {
    path: PathBuf,
    start: u64,
    all: Totals,
    /// The latest turn that used tokens. A turn starts with a person's prompt.
    last: Totals,
    turns: usize,
    cursor: Cursor,
}

/// Sends the usage of the task that just ended, if the alert is on.
pub fn report(home: &Path, conn: &Connection, event: &Value) {
    let format = match conn.client.as_str() {
        "claude" => Format::Claude,
        "codex" => Format::Codex,
        _ => return,
    };
    if !available(conn) {
        return;
    }
    let on = settings(home, conn).is_some_and(|config| config.task_alert.mode() != Mode::Off);
    if !on {
        return;
    }
    let session = event["session_id"].as_str().unwrap_or_default();
    let Some(transcript) = transcript(home, format, event["transcript_path"].as_str(), session)
    else {
        return;
    };
    let usage = new_usage(home, format, &transcript);
    if usage.is_empty() {
        return;
    }
    let ended_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let task = json!({
        "session_key": hex_id(&format!("{}\0{}\0{session}", conn.endpoint, conn.agent_id), 12),
        "ended_at": ended_at,
        "usage": usage.into_values().take(MODELS_MAX).collect::<Vec<_>>(),
    });
    let result = http_with_timeout(REPORT_TIMEOUT)
        .post(&url(conn, "/api/v1/guard/task-usage"))
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .send(task.to_string());
    let error = match result {
        Ok(response) if response.status().as_u16() == 200 => return,
        Ok(response) => format!("HTTP {}", response.status().as_u16()),
        Err(error) => error.to_string(),
    };
    eprint_line(&format!("gentrail task alert: {error}"));
}

/// The session file the agent names, or for Codex the one named after the
/// session when it names none.
fn transcript(home: &Path, format: Format, named: Option<&str>, session: &str) -> Option<PathBuf> {
    let path = match named.filter(|path| !path.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => match format {
            Format::Claude => return None,
            Format::Codex => codex_rollout(home, session)?,
        },
    };
    (path.is_absolute() && path.extension().is_some_and(|ext| ext == "jsonl")).then_some(path)
}

fn codex_rollout(home: &Path, session: &str) -> Option<PathBuf> {
    if session.is_empty() || session.contains(['/', '\\']) {
        return None;
    }
    let suffix = format!("{session}.jsonl");
    let mut folders = vec![home.join(".codex").join("sessions")];
    // Year, month and day.
    for _ in 0..3 {
        folders = folders.iter().flat_map(|folder| entries(folder)).collect();
    }
    folders
        .iter()
        .flat_map(|folder| entries(folder))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("rollout-") && name.ends_with(&suffix))
        })
        .max()
}

fn entries(folder: &Path) -> Vec<PathBuf> {
    fs::read_dir(folder)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default()
}

/// Claude Code writes the usage of a subagent to its own file.
fn subagents(format: Format, transcript: &Path) -> Vec<PathBuf> {
    if !matches!(format, Format::Claude) {
        return Vec::new();
    }
    let mut files = entries(&transcript.with_extension("").join("subagents"));
    files.retain(|path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("agent-") && name.ends_with(".jsonl"))
    });
    files.sort();
    files.truncate(SUBAGENTS_MAX);
    files
}

fn new_usage(home: &Path, format: Format, transcript: &Path) -> Totals {
    let cursors = directory(home).join("tasks");
    let Some(_lock) = lock(&cursors.join("cursors")) else {
        return Totals::new();
    };
    let main = read_new(format, &cursors, transcript, true);
    let batches: Vec<_> = subagents(format, transcript)
        .iter()
        .filter_map(|path| read_new(format, &cursors, path, false))
        .collect();
    let mut usage = Totals::new();
    match &main {
        // A first read, or one that has several turns, has only its latest
        // turn as the task that just ended.
        Some(main) if main.start == 0 || main.turns > 1 => usage = main.last.clone(),
        _ => {
            for batch in main.iter().chain(&batches) {
                for total in batch.all.values() {
                    add(&mut usage, total.clone());
                }
            }
        }
    }
    let new_session = main.as_ref().is_some_and(|main| main.start == 0);
    for batch in main.iter().chain(&batches) {
        if let Ok(bytes) = serde_json::to_vec(&batch.cursor) {
            let _ = replace(&cursor_path(&cursors, &batch.path), &bytes);
        }
    }
    if new_session {
        remove_old(&cursors);
    }
    usage
}

/// Named by a hash, so that the path isn't written down again.
fn cursor_path(cursors: &Path, transcript: &Path) -> PathBuf {
    cursors.join(format!(
        "{}.json",
        hex_id(&transcript.to_string_lossy(), 16)
    ))
}

fn remove_old(cursors: &Path) {
    for path in entries(cursors) {
        let old = fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > CURSOR_KEPT));
        if old && path.extension().is_some_and(|ext| ext == "json") {
            let _ = fs::remove_file(path);
        }
    }
}

/// `None` if the file has nothing new or can't be read.
fn read_new(format: Format, cursors: &Path, path: &Path, has_prompts: bool) -> Option<Batch> {
    let mut cursor: Cursor = read_limited(&cursor_path(cursors, path), CURSOR_BYTES_MAX)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    // A shorter file was replaced: start again.
    if cursor.offset > meta.len() {
        cursor = Cursor::default();
    }
    let start = cursor.offset;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    reader.seek(SeekFrom::Start(start)).ok()?;
    let mut seen: HashSet<String> = cursor.seen.iter().cloned().collect();
    let (mut all, mut turn, mut last) = (Totals::new(), Totals::new(), Totals::new());
    let mut turns = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        let mut read = reader
            .by_ref()
            .take(LINE_BYTES_MAX)
            .read_until(b'\n', &mut line)
            .ok()? as u64;
        let mut too_long = false;
        while read > 0 && !line.ends_with(b"\n") {
            // A longer line is file content, which has no usage.
            let mut rest = Vec::new();
            let more = reader
                .by_ref()
                .take(LINE_BYTES_MAX)
                .read_until(b'\n', &mut rest)
                .ok()? as u64;
            if more == 0 {
                // The agent is still writing the last line.
                read = 0;
                break;
            }
            read += more;
            too_long = true;
            line = rest;
        }
        if read == 0 {
            break;
        }
        cursor.offset += read;
        if too_long {
            continue;
        }
        let usage = match format {
            Format::Claude => {
                if has_prompts && is_claude_prompt(&line) {
                    end_turn(&mut turn, &mut last, &mut turns);
                    continue;
                }
                claude_usage(&line, &mut seen, &mut cursor.seen)
            }
            Format::Codex => {
                if has_prompts && is_codex_prompt(&line) {
                    end_turn(&mut turn, &mut last, &mut turns);
                    continue;
                }
                codex_usage(&line, &mut cursor)
            }
        };
        if let Some(usage) = usage {
            add(&mut all, usage.clone());
            add(&mut turn, usage);
        }
    }
    end_turn(&mut turn, &mut last, &mut turns);
    let extra = cursor.seen.len().saturating_sub(SEEN_MAX);
    cursor.seen.drain(..extra);
    (cursor.offset != start).then(|| Batch {
        path: path.to_owned(),
        start,
        all,
        last,
        turns,
        cursor,
    })
}

fn end_turn(turn: &mut Totals, last: &mut Totals, turns: &mut usize) {
    if !turn.is_empty() {
        *last = std::mem::take(turn);
        *turns += 1;
    }
}

fn contains(line: &[u8], text: &str) -> bool {
    memchr::memmem::find(line, text.as_bytes()).is_some()
}

/// Whether the person typed this, not a tool result or a note of the agent.
/// Only the shape of the content is looked at.
fn is_claude_prompt(line: &[u8]) -> bool {
    if !contains(line, r#""type":"user""#) {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    if value["type"] != "user" || value["isMeta"] == true {
        return false;
    }
    match &value["message"]["content"] {
        Value::String(text) => !text.starts_with('<'),
        Value::Array(blocks) => blocks.iter().any(|block| block["type"] == "text"),
        _ => false,
    }
}

/// A session with paginated history has an item in place of the event.
fn is_codex_prompt(line: &[u8]) -> bool {
    (contains(line, r#""user_message""#) || contains(line, r#""UserMessage""#))
        && serde_json::from_slice::<Value>(line).is_ok_and(|value| {
            let payload = &value["payload"];
            value["type"] == "event_msg"
                && (payload["type"] == "user_message"
                    || (payload["type"] == "item_completed"
                        && payload["item"]["type"] == "UserMessage"))
        })
}

fn count(value: &Value) -> u64 {
    value.as_u64().unwrap_or_default()
}

/// Claude Code writes one line for each part of a message, each with the usage
/// of the whole message.
fn claude_usage(line: &[u8], seen: &mut HashSet<String>, order: &mut Vec<String>) -> Option<Usage> {
    if !contains(line, r#""usage""#) {
        return None;
    }
    let value: Value = serde_json::from_slice(line).ok()?;
    let message = &value["message"];
    let usage = message.get("usage").filter(|usage| usage.is_object())?;
    let model = message["model"].as_str().unwrap_or_default();
    if value["type"] != "assistant" || model == "<synthetic>" {
        return None;
    }
    if let Some(id) = message["id"].as_str().filter(|id| !id.is_empty()) {
        let key = hex_id(id, 5);
        if !seen.insert(key.clone()) {
            return None;
        }
        order.push(key);
    }
    let creation = count(&usage["cache_creation_input_tokens"]);
    let mut total = Usage {
        calls: 1,
        input: count(&usage["input_tokens"]),
        output: count(&usage["output_tokens"]),
        cache_read: count(&usage["cache_read_input_tokens"]),
        cache_write_5m: creation,
        ..Usage::default()
    };
    if let Some(split) = usage
        .get("cache_creation")
        .filter(|split| split.is_object())
    {
        let short = count(&split["ephemeral_5m_input_tokens"]);
        let long = count(&split["ephemeral_1h_input_tokens"]);
        if short.checked_add(long) == Some(creation) {
            (total.cache_write_5m, total.cache_write_1h) = (short, long);
        }
    }
    total.model = if model.is_empty() { "unknown" } else { model }.to_owned();
    let prompt = total.tokens() - total.output;
    if model.to_ascii_lowercase().starts_with("claude-haiku-5-5")
        && prompt > HAIKU_LONG_PROMPT_TOKENS
    {
        total.model.push_str(":long-prompt");
    }
    Some(total)
}

/// Codex names the model for a turn, then counts each call.
fn codex_usage(line: &[u8], cursor: &mut Cursor) -> Option<Usage> {
    if !USAGE_KINDS.iter().any(|kind| contains(line, kind)) {
        return None;
    }
    let value: Value = serde_json::from_slice(line).ok()?;
    let (total, model) = (cursor.codex_total, &cursor.codex_model);
    let rollout = cursor
        .codex
        .get_or_insert_with(|| Rollout::after(model, total));
    let message = rollout.message(&value, true, false)?;
    // The record of this call counted already.
    if message[RECORDED] == true {
        return None;
    }
    let usage = message.get("usage")?;
    let model = message["model"].as_str().unwrap_or_default();
    Some(Usage {
        model: if model.is_empty() { "unknown" } else { model }.to_owned(),
        calls: 1,
        input: count(&usage["input"]),
        output: count(&usage["output"]),
        cache_read: count(&usage["cacheRead"]),
        cache_write_5m: count(&usage["cacheWrite"]),
        cache_write_1h: 0,
    })
}
