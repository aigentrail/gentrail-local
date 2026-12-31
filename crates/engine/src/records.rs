use crate::about::Subject;
use std::borrow::Cow;
use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::agent::{Diagnostics, RiskPattern, ToolClass};
use crate::events::{EVENTS_MAX, Event};
use crate::pii::{Match, RECORD_BYTES_MAX};
use crate::repeats::{Ask, Tracker};
use crate::report::{Counts, Coverage, Report, Source};
use crate::result_size::exit_code_text;
use crate::sequence::Sequence;
use crate::source::is_opaque_token;
use crate::taxonomy::{Operation, Pattern};
use crate::usage::{Response, Tokens};
use crate::verification::{Act, At, Moves, Root, Timeline, edit_of};

const PENDING_MAX: usize = 4096;
/// A step is only written again shortly after it.
const ENDED_MAX: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CallPhase {
    Requested,
    Executed,
}

#[derive(Clone, Serialize, Deserialize)]
struct PendingCall {
    signature: [u8; 32],
    risks: Vec<RiskPattern>,
    tool: ToolClass,
    tool_name: String,
    pii: PiiInput,
    history_index: Option<usize>,
    operation: Operation,
    replay: [Option<(crate::test_signal::Tool, bool)>; 2],
    exact_test: Option<crate::test_signal::ExactTest>,
    act: Act,
    at: At,
    /// The command name and the file name, for the names of a suggestion.
    #[serde(default)]
    detail: (String, String),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ask: Option<Ask>,
}

/// What the PII checks found in the input of a call.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct PiiInput {
    any: bool,
    combined: bool,
}

mod pending_map {
    use super::PendingCall;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::HashMap;

    pub fn serialize<S: Serializer>(
        map: &HashMap<[u8; 32], PendingCall>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let entries: Vec<(&[u8; 32], &PendingCall)> = map.iter().collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<HashMap<[u8; 32], PendingCall>, D::Error> {
        let entries = Vec::<([u8; 32], PendingCall)>::deserialize(deserializer)?;
        Ok(entries.into_iter().collect())
    }
}

pub(crate) struct ScanDetector {
    pub client: crate::presidio::Client,
    pub window: std::ops::Range<DateTime<Utc>>,
    pub partial: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// A longer pause is not active time.
const PAUSE_MS_MAX: i64 = 30 * 60 * 1000;

/// Records are not always in order of time, so a time can fall anywhere.
fn add_to_stretches(stretches: &mut Vec<(i64, i64)>, at: i64) {
    let first = stretches.partition_point(|&(_, to)| to < at - PAUSE_MS_MAX);
    let (mut from, mut to, mut end) = (at, at, first);
    while let Some(&(next_from, next_to)) = stretches.get(end)
        && next_from <= at + PAUSE_MS_MAX
    {
        (from, to, end) = (from.min(next_from), to.max(next_to), end + 1);
    }
    stretches.splice(first..end, [(from, to)]);
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct RecordState {
    #[serde(skip)]
    pub(crate) detector: Option<ScanDetector>,
    #[serde(skip)]
    pub(crate) history: Option<Vec<Event>>,
    #[serde(skip)]
    pub(crate) base_history_len: usize,
    #[serde(skip)]
    pub(crate) modified_history_indices: Vec<usize>,
    /// Set for a record that another session file already has.
    #[serde(skip)]
    pub(crate) is_copy: bool,
    /// The copied calls whose result is still to come.
    #[serde(default)]
    copied_calls: std::collections::BTreeSet<u64>,
    /// Codex: set after the header that names the session of the file.
    #[serde(default)]
    named: bool,
    /// The rest is only set in a scan of one project. Codex: the session of the
    /// file, by its first header.
    #[serde(default)]
    first_session: Option<u64>,
    /// Whether the file has records of another session.
    #[serde(default)]
    is_fork: bool,
    /// Whether the last directory in a fork is outside of the project.
    #[serde(default)]
    is_away: bool,
    #[serde(default)]
    fork: Fork,
    source: Option<Source>,
    timestamp: Option<DateTime<Utc>>,
    history_risk_adjustment: i64,
    #[serde(with = "pending_map")]
    pending: HashMap<[u8; 32], PendingCall>,
    /// Calls without an ID or a name, and those beyond `PENDING_MAX`.
    #[serde(default)]
    left_out_calls: u64,
    /// How many of those without an ID were only requested. Antigravity can record
    /// the same call again when it runs.
    #[serde(default)]
    left_out_requests: u64,
    /// The requested calls beyond `PENDING_MAX`. They can still count when they run.
    #[serde(default)]
    crowded_out: std::collections::BTreeSet<u64>,
    /// Antigravity: the last calls that ended, and whether they failed.
    #[serde(default)]
    ended_calls: std::collections::VecDeque<(u64, bool)>,
    turn_calls: u32,
    turn_errors: u32,
    last_failed_tool: Option<String>,
    same_tool_failures: u32,
    diagnostics: Diagnostics,
    frustration: crate::frustration::SessionSignals,
    sequence: Sequence,
    /// The matches of the current record and what they were about.
    #[serde(default)]
    subjects: Vec<Subject>,
    seen_prompts: std::collections::BTreeSet<[u8; 32]>,
    project_name: Option<String>,
    /// Set after the first directory in the file.
    #[serde(default)]
    has_directory: bool,
    /// The project, if that directory is a temporary one.
    #[serde(default)]
    root: Option<Root>,
    /// Set when the session has activity that the report counts.
    active: bool,
    first_ts: Option<DateTime<Utc>>,
    last_ts: Option<DateTime<Utc>>,
    /// The times of the records, in milliseconds, joined when no pause over
    /// `PAUSE_MS_MAX` parts them. In order of time.
    #[serde(default)]
    stretches: Vec<(i64, i64)>,
    saw_sidechain: bool,
    checks: Timeline,
    /// The calls of omp whose commands still run, by the ID of the job.
    #[serde(default)]
    jobs: std::collections::BTreeMap<String, (Act, At)>,
    #[serde(default)]
    repeats: Tracker,
    /// Orders calls with the same time.
    calls_ordered: u32,
    session_metrics: crate::report::ProjectMetrics,
    /// Codex reports usage as running totals.
    rollout: crate::codex_rollout::Rollout,
    prompts: crate::codex_rollout::Prompts,
    /// Antigravity: the calls of the model that the steps name.
    #[serde(default)]
    pub(crate) generations: crate::agy_usage::Generations,
    /// Antigravity: their tokens, if the file has a table with them.
    #[serde(skip)]
    pub(crate) usage: Option<crate::report::ProjectMetrics>,
    /// The latest responses. More records can still add to them.
    responses: std::collections::VecDeque<Response>,
    /// Keys of the latest calls whose outcome was counted.
    outcomes: std::collections::VecDeque<u64>,
}

/// What the directory of a record means for a scan of one project.
pub(crate) enum Place {
    /// It says whether the file belongs to the project.
    Decides(Option<bool>),
    /// The record belongs to work elsewhere, which a fork brought along.
    Away,
    /// The same, but it could also be the first work in the fork.
    Unclear,
}

/// Codex writes the copies all at once when it makes a fork. A record this much
/// later is the fork's own.
const FORK_MS_MAX: i64 = 5_000;
/// Most forks take less time than this, so nothing is unclear before.
const FORK_MS_USUAL: i64 = 1_000;

/// What tells the copies in a Codex fork from its own records.
#[derive(Default, Clone, Serialize, Deserialize)]
struct Fork {
    /// When the header was written.
    written: Option<i64>,
    /// When the session began, by its ID.
    began: Option<i64>,
    /// Whether the open turn began in a session before.
    copied_turn: bool,
    /// Set after the last copy.
    is_past_copies: bool,
}

impl Fork {
    /// Reads the next record after the header. Returns whether it is a copy, or
    /// `None` if nothing shows it.
    fn is_copy(&mut self, entry: &Entry) -> Option<bool> {
        if self.is_past_copies {
            return Some(false);
        }
        let payload = entry.payload.as_ref();
        let turn = payload.and_then(|payload| id_time(payload.turn_id));
        let own_turn = turn.zip(self.began).map(|(turn, began)| turn >= began);
        if let Some(own) = own_turn {
            self.copied_turn = !own;
        }
        let copied_turn = self.copied_turn;
        let kind = payload.and_then(|payload| payload.kind.as_deref());
        if matches!(
            kind,
            Some("task_complete" | "turn_complete" | "turn_aborted")
        ) {
            self.copied_turn = false;
        }
        if copied_turn {
            return Some(true);
        }
        let after = entry.timestamp?.timestamp_millis() - self.written?;
        self.is_past_copies = own_turn == Some(true) || after > FORK_MS_MAX;
        (self.is_past_copies || after <= FORK_MS_USUAL).then_some(!self.is_past_copies)
    }
}

pub(crate) fn plain(raw: Option<&RawValue>) -> Option<&str> {
    raw?.get()
        .strip_prefix('"')?
        .strip_suffix('"')
        .filter(|id| !id.is_empty() && !id.contains('\\'))
}

pub(crate) fn is_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// The time in an ID of Codex, a UUID of version 7.
fn id_time(raw: Option<&RawValue>) -> Option<i64> {
    let id = plain(raw).filter(|id| is_uuid(id))?;
    if id.as_bytes()[14] != b'7' {
        return None;
    }
    i64::from_str_radix(&format!("{}{}", &id[..8], &id[9..13]), 16).ok()
}

/// Records of the same response are close together, even with parallel subagents.
const RESPONSES_MAX: usize = 32;

pub(crate) fn call_key(id: &str) -> u64 {
    let digest = Sha256::digest(id.as_bytes());
    u64::from_le_bytes(std::array::from_fn(|index| digest[index]))
}

/// The model name on messages that Claude Code writes itself, without a request.
const SYNTHETIC_MODEL: &str = "<synthetic>";

impl Clone for ScanDetector {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            window: self.window.clone(),
            partial: self.partial.clone(),
        }
    }
}

// Records borrow from the line buffer. Nested values stay unparsed `RawValue`
// slices until a rule needs them, so prose and outputs never become a DOM.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Block<'a> {
    #[serde(rename = "type", borrow)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    id: Option<Cow<'a, str>>,
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow, deserialize_with = "present_raw")]
    input: Option<&'a RawValue>,
    #[serde(borrow)]
    tool_use_id: Option<Cow<'a, str>>,
    #[serde(borrow)]
    arguments: Option<&'a RawValue>,
    is_error: Option<bool>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
    #[serde(borrow)]
    text: Option<Cow<'a, str>>,
}

/// A message `content` value, parsed once per record.
enum Content<'a> {
    Text(Cow<'a, str>),
    Blocks(Vec<Option<Block<'a>>>),
    /// An array whose items are not all valid blocks.
    InvalidBlocks,
    Other,
}

impl<'a> Content<'a> {
    fn parse(raw: &'a RawValue) -> Self {
        #[derive(Deserialize)]
        struct Text<'a>(#[serde(borrow)] Cow<'a, str>);
        let text = raw.get();
        match text.as_bytes().first() {
            Some(b'"') => {
                serde_json::from_str::<Text>(text).map_or(Self::Other, |t| Self::Text(t.0))
            }
            Some(b'[') => serde_json::from_str(text).map_or(Self::InvalidBlocks, Self::Blocks),
            _ => Self::Other,
        }
    }

    fn text(&self) -> Cow<'_, str> {
        match self {
            Self::Text(text) => Cow::Borrowed(text),
            Self::Blocks(blocks) => {
                let mut text = String::new();
                for block in blocks.iter().flatten() {
                    if matches!(block.kind.as_deref(), Some("text" | "output_text")) {
                        text.push_str(block.text.as_deref().unwrap_or_default());
                        text.push('\n');
                    }
                }
                Cow::Owned(text)
            }
            Self::InvalidBlocks | Self::Other => Cow::Borrowed(""),
        }
    }
}

fn output_text(raw: Option<&RawValue>) -> String {
    raw.map(Content::parse)
        .map_or_else(String::new, |content| content.text().into_owned())
}

fn raw_characters(result: Option<&RawValue>) -> Option<u64> {
    crate::result_size::result_characters(result?.get())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct UsageCost {
    total: Option<f64>,
}

/// Whether every tool call only reads or searches. `None` without calls.
fn only_routine_tools(content: Option<&Content>) -> Option<bool> {
    let Some(Content::Blocks(blocks)) = content else {
        return None;
    };
    let mut routine = None;
    for block in blocks.iter().flatten() {
        if matches!(block.kind.as_deref(), Some("tool_use" | "toolCall")) {
            let name = block.name.as_deref().unwrap_or_default();
            let reads = matches!(
                name.to_ascii_lowercase().as_str(),
                "read" | "read_file" | "glob" | "grep" | "find" | "search" | "ls" | "list_dir"
            );
            routine = Some(routine.unwrap_or(true) && reads);
        }
    }
    routine
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct CacheCreation {
    ephemeral_1h_input_tokens: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Usage<'a> {
    input: Option<u64>,
    input_tokens: Option<u64>,
    output: Option<u64>,
    output_tokens: Option<u64>,
    #[serde(rename = "cacheRead")]
    cache_read: Option<u64>,
    cache_read_input_tokens: Option<u64>,
    #[serde(rename = "cacheWrite")]
    cache_write: Option<u64>,
    cache_creation_input_tokens: Option<u64>,
    #[serde(borrow)]
    cache_creation: Option<&'a RawValue>,
    cost: Option<UsageCost>,
}

impl Usage<'_> {
    fn tokens(&self) -> Tokens {
        let hour = self
            .cache_creation
            .and_then(|raw| serde_json::from_str::<CacheCreation>(raw.get()).ok())
            .and_then(|writes| writes.ephemeral_1h_input_tokens);
        Tokens {
            input: self.input.or(self.input_tokens).unwrap_or(0),
            output: self.output.or(self.output_tokens).unwrap_or(0),
            cache_read: self
                .cache_read
                .or(self.cache_read_input_tokens)
                .unwrap_or(0),
            cache_write: self
                .cache_write
                .or(self.cache_creation_input_tokens)
                .unwrap_or(0),
            cache_write_1h: hour.unwrap_or(0),
        }
    }

    fn recorded_micros(&self) -> u64 {
        self.cost
            .as_ref()
            .and_then(|cost| cost.total)
            .filter(|usd| usd.is_finite() && *usd > 0.0)
            .map_or(0, |usd| (usd * 1_000_000.0).round() as u64)
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Message<'a> {
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
    #[serde(borrow)]
    role: Option<Cow<'a, str>>,
    #[serde(borrow)]
    model: Option<Cow<'a, str>>,
    #[serde(borrow)]
    usage: Option<Usage<'a>>,
    #[serde(rename = "toolCallId", borrow)]
    tool_call_id: Option<Cow<'a, str>>,
    #[serde(rename = "isError")]
    is_error: Option<bool>,
    #[serde(borrow)]
    details: Option<&'a RawValue>,
    #[serde(rename = "stopReason", borrow)]
    stop_reason: Option<Cow<'a, str>>,
    /// omp says who started a message, and whether it wrote the message itself.
    #[serde(borrow)]
    attribution: Option<&'a RawValue>,
    #[serde(borrow)]
    synthetic: Option<&'a RawValue>,
}

impl Message<'_> {
    fn names_person(&self) -> bool {
        self.attribution.is_some_and(|who| who.get() == "\"user\"")
    }

    /// Whether a message with the user role is not from a person.
    fn is_from_agent(&self) -> bool {
        self.attribution.is_some_and(|who| who.get() == "\"agent\"")
            || self.synthetic.is_some_and(|value| value.get() == "true")
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Payload<'a> {
    #[serde(rename = "type", borrow)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    role: Option<Cow<'a, str>>,
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow)]
    call_id: Option<Cow<'a, str>>,
    #[serde(borrow, deserialize_with = "present_raw")]
    arguments: Option<&'a RawValue>,
    #[serde(borrow, deserialize_with = "present_raw")]
    input: Option<&'a RawValue>,
    #[serde(borrow, deserialize_with = "present_raw")]
    action: Option<&'a RawValue>,
    #[serde(borrow)]
    output: Option<&'a RawValue>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
    #[serde(borrow)]
    message: Option<Cow<'a, str>>,
    #[serde(borrow)]
    source: Option<&'a RawValue>,
    #[serde(borrow)]
    parent_thread_id: Option<Cow<'a, str>>,
    // Raw: another kind of payload can give `id` any shape.
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    // Only in the header of a Codex session.
    #[serde(borrow)]
    forked_from_id: Option<&'a RawValue>,
    #[serde(borrow)]
    turn_id: Option<&'a RawValue>,
    #[serde(borrow)]
    cwd: Option<&'a RawValue>,
    /// What an `item_completed` event of a paginated Codex session is about.
    #[serde(borrow)]
    item: Option<&'a RawValue>,
}

impl<'a> Payload<'a> {
    /// The text of a person's message, or nothing for another kind of item. Codex joins
    /// the texts in this way for the event.
    fn user_item(&self) -> Option<String> {
        let item = Item::parse(self.item?).filter(Item::is_from_user)?;
        let parts = item
            .content
            .and_then(|raw| serde_json::from_str(raw.get()).ok());
        let parts: Vec<Value> = parts.unwrap_or_default();
        let texts = parts.iter().filter(|part| part["type"] == "text");
        Some(texts.filter_map(|part| part["text"].as_str()).collect())
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Item<'a> {
    #[serde(rename = "type", borrow)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
}

/// Whether this item is a message that was sent to Codex.
pub(crate) fn is_user_item(raw: &RawValue) -> bool {
    Item::parse(raw).is_some_and(|item| item.is_from_user())
}

impl<'a> Item<'a> {
    fn is_from_user(&self) -> bool {
        self.kind.as_deref() == Some("UserMessage")
    }

    fn parse(raw: &'a RawValue) -> Option<Self> {
        serde_json::from_str(raw.get()).ok()
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Entry<'a> {
    #[serde(rename = "type", borrow)]
    kind: Option<Cow<'a, str>>,
    timestamp: Option<DateTime<Utc>>,
    #[serde(borrow)]
    cwd: Option<Cow<'a, str>>,
    #[serde(rename = "isMeta")]
    is_meta: Option<bool>,
    #[serde(rename = "isSidechain", alias = "is_sidechain")]
    is_sidechain: Option<bool>,
    #[serde(rename = "isSubagent", alias = "is_subagent", alias = "subagent")]
    is_subagent: Option<bool>,
    #[serde(
        rename = "parentSession",
        alias = "parent_session",
        alias = "parentSessionId",
        alias = "parent_session_id",
        borrow
    )]
    parent_session: Option<Cow<'a, str>>,
    #[serde(rename = "parentToolCallId", alias = "parent_tool_call_id", borrow)]
    parent_tool_call_id: Option<Cow<'a, str>>,
    #[serde(borrow)]
    message: Option<Message<'a>>,
    #[serde(borrow)]
    payload: Option<Payload<'a>>,
    // Claude Code gives a subagent's records the ID of the session above it.
    #[serde(rename = "sessionId", borrow)]
    session_id: Option<&'a RawValue>,
    // Only on the messages and `model_usage` records of pi and omp. They stay raw,
    // so another agent's field with the same name can't make a record invalid.
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    #[serde(borrow)]
    model: Option<&'a RawValue>,
    #[serde(borrow)]
    usage: Option<&'a RawValue>,
    #[serde(borrow)]
    purpose: Option<&'a RawValue>,
    #[serde(rename = "stopReason", borrow)]
    stop_reason: Option<&'a RawValue>,
    // Only on records that an extension or omp itself adds to a session.
    #[serde(rename = "customType", borrow)]
    custom_type: Option<&'a RawValue>,
    #[serde(borrow)]
    data: Option<&'a RawValue>,
    #[serde(borrow)]
    details: Option<&'a RawValue>,
    // Claude Code: the kind of a `system` record, the ID of a record, and what a
    // result or a queued message holds beside its text.
    #[serde(borrow)]
    subtype: Option<&'a RawValue>,
    // omp: who sent a message that has its own kind, and its text.
    #[serde(borrow)]
    attribution: Option<&'a RawValue>,
    #[serde(borrow)]
    content: Option<&'a RawValue>,
    #[serde(rename = "isCompactSummary", borrow)]
    is_compact_summary: Option<&'a RawValue>,
    #[serde(borrow)]
    uuid: Option<&'a RawValue>,
    // Which record Claude Code's SDK copied into a fork.
    #[serde(rename = "forkedFrom", borrow)]
    forked_from: Option<&'a RawValue>,
    // The record before this one. `null` stands for the start.
    #[serde(rename = "parentUuid", borrow, deserialize_with = "present_raw")]
    parent_uuid: Option<&'a RawValue>,
    // The same for pi and omp.
    #[serde(rename = "parentId", borrow, deserialize_with = "present_raw")]
    parent_id: Option<&'a RawValue>,
    #[serde(rename = "toolUseResult", borrow)]
    tool_use_result: Option<&'a RawValue>,
    #[serde(borrow)]
    attachment: Option<&'a RawValue>,
}

impl<'a> Entry<'a> {
    /// Whether this is a line that Claude Code keeps for itself, such as the title
    /// of a session or a list of saved files. Most of them have no date, and nothing
    /// is missing without one. The kinds below can hold a message or an event.
    fn is_note(&self, source: Source) -> bool {
        source == Source::Claude
            && self.message.is_none()
            && self.kind.as_deref().is_some_and(|kind| {
                !matches!(
                    kind,
                    "user" | "assistant" | "system" | "attachment" | "queue-operation"
                )
            })
    }

    /// Extract the session scope directory without re-parsing the record JSON.
    /// Rejects non-string `payload.cwd` values to match `Scope::includes_session`.
    pub(crate) fn scope_directory(&self, source: Source) -> Result<Option<Cow<'a, str>>, String> {
        let payload_cwd = match self.payload.as_ref().and_then(|payload| payload.cwd) {
            None => None,
            Some(raw) => {
                let text = raw.get().trim_ascii_start();
                if text == "null" {
                    None
                } else if text.starts_with('"') {
                    Some(
                        serde_json::from_str::<Cow<'a, str>>(text)
                            .map_err(|_| "invalid session scope metadata".to_owned())?,
                    )
                } else {
                    return Err("invalid session scope metadata".into());
                }
            }
        };
        Ok(match source {
            Source::Claude => self.cwd.clone(),
            Source::Codex
                if matches!(self.kind.as_deref(), Some("session_meta" | "turn_context")) =>
            {
                payload_cwd
            }
            Source::Pi | Source::Omp if self.kind.as_deref() == Some("session") => self.cwd.clone(),
            Source::Codex | Source::Pi | Source::Omp | Source::Agy => None,
        })
    }

    /// Whether an agent says that it copied this record from another session.
    pub(crate) fn names_origin(&self) -> bool {
        raw_value(self.forked_from).is_some_and(|origin| !origin.is_null())
    }

    /// Names each call in the record with true, and each call that it has a result
    /// for with false.
    pub(crate) fn each_call(&self, mut step: impl FnMut(u64, bool)) {
        let mut step = |id: Option<&str>, asks: bool| {
            if let Some(id) = id {
                step(call_key(id), asks);
            }
        };
        if let Some(message) = &self.message {
            step(message.tool_call_id.as_deref(), false);
            if let Some(Content::Blocks(blocks)) = message.content.map(Content::parse) {
                for block in blocks.iter().flatten() {
                    match block.kind.as_deref() {
                        Some("tool_use" | "toolCall") => step(block.id.as_deref(), true),
                        Some("tool_result") => step(block.tool_use_id.as_deref(), false),
                        _ => {}
                    }
                }
            }
        } else if let Some(payload) = &self.payload {
            match payload.kind.as_deref() {
                Some("function_call" | "custom_tool_call" | "local_shell_call") => {
                    step(payload.call_id.as_deref(), true);
                }
                Some("function_call_output" | "custom_tool_call_output") => {
                    step(payload.call_id.as_deref(), false);
                }
                _ => {}
            }
        }
    }

    /// The answer of the model that the record is a part of. Claude Code writes one
    /// answer as several records.
    pub(crate) fn response(&self) -> Option<u64> {
        let id = self.message.as_ref()?.id?;
        Some(call_key(id.get()))
    }

    /// The request that a person sent to omp in another way than as a message: with
    /// `/skill:<name>`, as a guest of a shared session, or from a side question. omp
    /// writes no user message for these.
    fn sent_request(&self, source: Source) -> Option<String> {
        if source != Source::Omp
            || self.kind.as_deref() != Some("custom_message")
            || self.attribution?.get() != "\"user\""
        {
            return None;
        }
        let skill = match self.custom_type?.get() {
            "\"skill-prompt\"" => true,
            "\"collab-prompt\"" | "\"btw-inject\"" => false,
            _ => return None,
        };
        // The text of a skill is mostly the skill, not what the person typed.
        if skill && let Some(details) = raw_value(self.details) {
            let part = |name: &str| details[name].as_str().filter(|text| !text.is_empty());
            if let Some(prompt) = part("prompt") {
                return Some(prompt.to_owned());
            }
            if let Some(name) = part("name") {
                let arguments = part("args").unwrap_or_default();
                return Some(format!("/skill:{name} {arguments}").trim_end().to_owned());
            }
        }
        Some(self.content.map(Content::parse)?.text().into_owned())
    }

    /// The text that a person sent to Codex, and whether it is in an item. A session
    /// with paginated history has an item in place of the `user_message` event.
    fn codex_prompt(&self) -> Option<(Cow<'_, str>, bool)> {
        if self.kind.as_deref() != Some("event_msg") {
            return None;
        }
        let payload = self.payload.as_ref()?;
        match payload.kind.as_deref()? {
            "user_message" => {
                let text = payload.message.as_deref().unwrap_or_default();
                Some((Cow::Borrowed(text), false))
            }
            "item_completed" => Some((Cow::Owned(payload.user_item()?), true)),
            _ => None,
        }
    }

    /// Whether the texts before this record left the context of the model.
    fn starts_over(&self, source: Source) -> bool {
        let kind = self.kind.as_deref();
        match source {
            Source::Claude => {
                let summary = self.is_compact_summary.map(RawValue::get) == Some("true");
                let subtype = self.subtype.map(RawValue::get);
                summary
                    || (kind == Some("system")
                        && matches!(
                            subtype,
                            Some("\"compact_boundary\"" | "\"microcompact_boundary\"")
                        ))
            }
            Source::Codex => {
                let payload = self.payload.as_ref();
                let part = payload.and_then(|payload| payload.kind.as_deref());
                let compacts = || {
                    let item = payload.and_then(|payload| Item::parse(payload.item?));
                    item.is_some_and(|item| item.kind.as_deref() == Some("ContextCompaction"))
                };
                (part == Some("item_completed") && compacts())
                    || matches!(
                        (kind, part),
                        (Some("compacted"), _)
                            | (
                                Some("event_msg"),
                                Some("context_compacted" | "thread_rolled_back")
                            )
                            | (
                                Some("response_item"),
                                Some("compaction" | "compaction_summary" | "context_compaction")
                            )
                    )
            }
            Source::Pi | Source::Omp => matches!(
                kind,
                Some("compaction" | "branch_summary" | "reset_boundary")
            ),
            Source::Agy => false,
        }
    }
}

/// Leaves room for a model name with every route prefix. A name cut before its end
/// could lose `:free` or `-fast` and get the price of another model.
const MODEL_NAME_CHARS_MAX: usize = 80;

fn model_name(name: Option<&str>) -> Option<String> {
    let name = name?.trim();
    (!name.is_empty()).then(|| name.chars().take(MODEL_NAME_CHARS_MAX).collect())
}

// Stack-only transient value: boxing would add a heap allocation per JSONL line.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ParsedLine<'a> {
    Entry(Entry<'a>),
    Null,
    Invalid,
}

pub(crate) fn parse_line(raw: &[u8]) -> Result<ParsedLine<'_>, String> {
    if raw.len() > RECORD_BYTES_MAX {
        return Err("local record size limit exceeded".into());
    }
    // serde_json otherwise replaces malformed UTF-8 inside JSON strings.
    let Ok(text) = std::str::from_utf8(raw) else {
        return Ok(ParsedLine::Invalid);
    };
    match serde_json::from_str::<Option<Entry<'_>>>(text) {
        Ok(Some(entry)) => Ok(ParsedLine::Entry(entry)),
        Ok(None) => Ok(ParsedLine::Null),
        Err(_) => Ok(ParsedLine::Invalid),
    }
}

impl RecordState {
    pub(crate) fn count_output(&mut self, text: &str, counts: &mut Counts) -> Result<(), String> {
        // A local match already accounts for this output. Never send it twice.
        let mut matched = crate::pii::match_text(text)?;
        if matched == Match::None
            && !text.trim().is_empty()
            && let Some(detector) = &self.detector
        {
            if !self
                .timestamp
                .is_some_and(|time| detector.window.contains(&time))
            {
                detector
                    .partial
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                return Ok(());
            }
            matched = Match::of(
                &detector
                    .client
                    .detect(text)
                    .map_err(|error| format!("Presidio scan incomplete: {error}"))?,
            );
        }
        self.count_match(matched, counts);
        Ok(())
    }

    fn count_match(&mut self, matched: Match, counts: &mut Counts) {
        counts.potential_pii_outputs += u64::from(matched != Match::None);
        if let Match::Kind(kind) = matched {
            *self.diagnostics.pii.entry(kind).or_default() += 1;
        }
    }

    /// Stream-scan an arbitrarily large output payload for PII in fixed windows
    /// without allocating the full text in RAM. Returns false if it isn't UTF-8.
    pub(crate) fn count_output_reader(
        &mut self,
        reader: &mut impl std::io::Read,
        presidio_preview: Option<&str>,
        counts: &mut Counts,
    ) -> Result<bool, String> {
        let Some(mut matched) = crate::pii::match_reader(reader)? else {
            return Ok(false);
        };
        if matched == Match::None
            && let Some(detector) = &self.detector
            && let Some(text) = presidio_preview
            && !text.trim().is_empty()
        {
            if !self
                .timestamp
                .is_some_and(|time| detector.window.contains(&time))
            {
                detector
                    .partial
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                return Ok(true);
            }
            matched = Match::of(
                &detector
                    .client
                    .detect(text)
                    .map_err(|error| format!("Presidio scan incomplete: {error}"))?,
            );
        }
        self.count_match(matched, counts);
        Ok(true)
    }

    /// A record that we can't read can hold an edit.
    pub(crate) fn mark_unreadable(&mut self) {
        let time = self.last_ts.map_or(0, |time| time.timestamp_millis());
        self.checks.unseen((time, self.calls_ordered));
        self.repeats.forget_texts();
    }

    /// Whether a subagent has this record, as far as its file says so up to here.
    pub(crate) fn is_subagent_record(&mut self, entry: &Entry, source: Source) -> bool {
        if source == Source::Claude {
            return entry.is_sidechain == Some(true);
        }
        let header = matches!(entry.kind.as_deref(), Some("session" | "session_meta"));
        if header && !std::mem::replace(&mut self.named, true) {
            self.identify(entry, source);
        }
        self.checks.is_subagent()
    }

    /// Decides for a scan of one project what the directory of a record says.
    /// `included` is whether it is in the project, `None` for a record without one.
    ///
    /// A fork brings directories of the sessions it was copied from. They say
    /// nothing about the fork, only where the records up to the next directory
    /// belong. What is outside is left out like a copy. After the last copy, the
    /// fork's own header counts again until there is a new directory.
    pub(crate) fn place_in_scope(
        &mut self,
        entry: &Entry,
        source: Source,
        included: Result<Option<bool>, String>,
    ) -> Result<Place, String> {
        match source {
            Source::Codex if entry.kind.as_deref() == Some("session_meta") => {
                let payload = entry.payload.as_ref();
                let id = payload.and_then(|payload| payload.id);
                let id = call_key(id.map_or("", RawValue::get));
                let Some(first) = self.first_session else {
                    self.first_session = Some(id);
                    let from = payload.and_then(|payload| payload.forked_from_id);
                    self.is_fork = raw_value(from).is_some_and(|from| !from.is_null());
                    self.fork.written = entry.timestamp.map(|time| time.timestamp_millis());
                    self.fork.began = id_time(payload.and_then(|payload| payload.id));
                    // The session's own header, which decides about the file.
                    return included.map(Place::Decides);
                };
                self.is_fork |= id != first;
            }
            Source::Claude => self.is_fork |= entry.names_origin(),
            _ => {}
        }
        if !self.is_fork {
            return included.map(Place::Decides);
        }
        // Nobody can fix the directory of a copy, so an unclear one is outside too.
        let included = included.unwrap_or(Some(false));
        let was_past = self.fork.is_past_copies;
        let copy = if source == Source::Codex {
            self.fork.is_copy(entry)
        } else {
            Some(true)
        };
        if let Some(inside) = included {
            self.is_away = !inside;
        } else if copy == Some(false) && !was_past {
            self.is_away = false;
        }
        Ok(match (self.is_away, copy) {
            (false, _) => Place::Decides(included),
            (true, None) if included.is_none() => Place::Unclear,
            (true, _) => Place::Away,
        })
    }

    /// Whether the last directory in the file was one outside of the project.
    pub(crate) fn is_away(&self) -> bool {
        self.is_away
    }

    pub(crate) fn mark_subagent(&mut self) {
        self.saw_sidechain = true;
    }

    /// Antigravity marks a subagent before its first record. For the other agents
    /// this flag is also set by a fork, which a person can write in.
    pub(crate) fn is_agy_subagent(&self) -> bool {
        self.saw_sidechain
    }

    /// omp doesn't name the session of a subagent in its file, so take it from the
    /// folder before the first record. An agent sends the prompts in such a file.
    pub(crate) fn place(&mut self, path: &std::path::Path) {
        if let Some(session) = crate::verification::omp_parent(path) {
            self.checks.mark_subagent(Some(session));
        }
    }

    /// The state for the records after one that was too large to read.
    pub(crate) fn after_unreadable(&self) -> Self {
        Self {
            checks: self.checks.next_part(),
            named: self.named,
            has_directory: self.has_directory,
            root: self.root.clone(),
            sequence: self.sequence.after_unreadable(),
            // The totals go on, and the event of a counted response can still come.
            rollout: self.rollout.clone(),
            prompts: self.prompts.clone(),
            ..Self::default()
        }
    }

    /// Whether a person wrote a message with the user role. In the file of a
    /// subagent, only omp says so, when a person writes to the subagent directly.
    fn is_from_person(&self, message: &Message) -> bool {
        !message.is_from_agent() && (!self.checks.is_subagent() || message.names_person())
    }

    pub fn finish(&self, report: &mut Report) {
        report.coverage.unresolved_tool_calls += self.unresolved_calls();
        report.coverage.left_out_calls += self.left_out_calls + self.crowded_out.len() as u64;
        report.diagnostics.merge(self.diagnostics.clone());
        let mut metrics = self.session_metrics.clone();
        for response in &self.responses {
            response.add_to(&mut metrics);
        }
        if let Some(usage) = &self.usage {
            metrics.merge(usage);
        }
        let counted = metrics.usage().tokens.is_some();
        let mut checks = self.checks.clone();
        let mut open: Vec<_> = self.pending.values().collect();
        open.sort_by_key(|call| call.at);
        for call in open {
            checks.add(&call.act, call.at, None, "");
        }
        for (act, at) in self.jobs.values() {
            checks.add(act, *at, None, "");
        }
        checks.log.span = self
            .first_ts
            .zip(self.last_ts)
            .map(|(first, last)| (first.timestamp_millis(), last.timestamp_millis()));
        // A subagent has no task of its own, so a failed call can be all that it has.
        let called = !metrics.call_outcomes.is_empty();
        if self.active || metrics.tool_calls > 0 || counted || called {
            metrics.sessions = 1;
            // Old versions of Antigravity and Codex leave out the counts altogether.
            // The other agents have a record for each response.
            let silent = !matches!(self.source, Some(Source::Claude | Source::Pi | Source::Omp));
            if !counted && self.usage.is_none() && (silent || metrics.tool_calls > 0) {
                metrics.sessions_without_usage = 1;
            }
            if self.saw_sidechain {
                metrics.sub_agents = metrics.sub_agents.max(1);
            }
            metrics.span = self.first_ts.zip(self.last_ts);
            let active: i64 = self.stretches.iter().map(|(from, to)| to - from).sum();
            metrics.active_ms = u64::try_from(active).unwrap_or(0);
            if let Some((first, last)) = metrics.span {
                let elapsed = (last - first).num_milliseconds().max(0) as u64;
                // Cap single-session wall span at 24h so resumed week-old logs don't skew totals.
                metrics.duration_ms = elapsed.min(86_400_000);
            }
            metrics.span = metrics.span.or(metrics.usage_span);
            let name = self
                .project_name
                .clone()
                .unwrap_or_else(|| "other".to_owned());
            let project = report.projects.entry(name).or_default();
            project.merge(&metrics);
            project.checks.push(checks);
        }
    }

    pub(crate) fn is_open(&self, id: &str) -> bool {
        self.pending
            .contains_key(&<[u8; 32]>::from(Sha256::digest(id.as_bytes())))
    }

    pub(crate) fn unresolved_calls(&self) -> u64 {
        self.pending.len() as u64
    }

    pub(crate) fn capture(&mut self, before: &Counts, after: &Counts) -> Result<(), String> {
        if let (Some(events), Some(timestamp)) = (&mut self.history, self.timestamp) {
            let mut before = before.clone();
            before.potentially_risky_actions = before
                .potentially_risky_actions
                .checked_add_signed(self.history_risk_adjustment)
                .ok_or("invalid local history risk correction")?;
            let mut event = Event::delta(timestamp, &before, after);
            event.diagnostics = std::mem::take(&mut self.diagnostics);
            event.patterns = std::mem::take(&mut self.sequence.matches);
            event.subjects = std::mem::take(&mut self.subjects);
            self.history_risk_adjustment = 0;
            if event.counts != Counts::default()
                || !event.patterns.is_empty()
                || event.diagnostics.approvals.is_some()
            {
                self.active = true;
                if events.len() == EVENTS_MAX {
                    return Err("local history event limit exceeded".into());
                }
                events.push(event);
            }
        } else {
            self.active |= before != after;
            self.sequence.matches.clear();
            self.subjects.clear();
        }
        Ok(())
    }

    pub(crate) fn set_timestamp(&mut self, timestamp: DateTime<Utc>) {
        self.timestamp = Some(timestamp);
    }

    /// Call for each record in the report window.
    pub(crate) fn extend_span(&mut self, timestamp: DateTime<Utc>) {
        self.first_ts = Some(
            self.first_ts
                .map_or(timestamp, |first| first.min(timestamp)),
        );
        self.last_ts = Some(self.last_ts.map_or(timestamp, |last| last.max(timestamp)));
        add_to_stretches(&mut self.stretches, timestamp.timestamp_millis());
    }

    #[cfg(test)]
    pub(crate) fn record(
        &mut self,
        raw: &[u8],
        source: Source,
        report: &mut Report,
    ) -> Result<(), String> {
        let parsed = parse_line(raw)?;
        self.record_parsed(raw, parsed, source, report)
    }

    pub(crate) fn record_parsed(
        &mut self,
        raw: &[u8],
        parsed: ParsedLine<'_>,
        source: Source,
        report: &mut Report,
    ) -> Result<(), String> {
        self.source = Some(source);
        self.timestamp = None;
        let before = event_totals(report);
        self.record_inner(raw, parsed, source, report)?;
        self.capture(&before, &event_totals(report))
    }

    fn record_inner(
        &mut self,
        raw: &[u8],
        parsed: ParsedLine<'_>,
        source: Source,
        report: &mut Report,
    ) -> Result<(), String> {
        let entry = match parsed {
            ParsedLine::Entry(entry) => entry,
            ParsedLine::Null => Entry::default(),
            ParsedLine::Invalid => {
                report.coverage.invalid_records += 1;
                self.mark_unreadable();
                self.frustration = Default::default();
                self.sequence.break_chain();
                return Ok(());
            }
        };
        let Some(timestamp) = entry.timestamp.filter(|date| {
            date.timestamp() != -62_135_596_800 || date.timestamp_subsec_nanos() != 0
        }) else {
            if entry.is_note(source) {
                return Ok(());
            }
            report.coverage.undated_records += 1;
            self.frustration = Default::default();
            self.sequence.break_chain();
            return Ok(());
        };
        self.timestamp = Some(timestamp);
        // A fork of Codex copies the headers of the sessions above it after its own.
        let foreign = source == Source::Codex
            && entry.kind.as_deref() == Some("session_meta")
            && std::mem::replace(&mut self.named, true);
        if !foreign && !self.is_copy {
            self.identify(&entry, source);
        }
        let in_window = timestamp >= report.window_start && timestamp < report.window_end_exclusive;
        let counts_here = in_window && !self.is_copy;
        // Running totals need the records that don't count here as their baseline.
        if source == Source::Codex {
            self.observe_rollout(raw, &entry, counts_here);
            let kind = entry.payload.as_ref().and_then(|it| it.kind.as_deref());
            if matches!(kind, Some("task_started" | "turn_started")) {
                self.prompts = Default::default();
            }
        }
        if self.is_copy {
            self.follow_copied_calls(&entry);
        }
        if !counts_here {
            self.frustration = Default::default();
            self.sequence.break_chain();
            return Ok(());
        }
        self.extend_span(timestamp);
        let content = entry
            .message
            .as_ref()
            .and_then(|message| message.content)
            .map(Content::parse);
        // Codex records the directory in the payload.
        let payload_cwd = entry
            .payload
            .as_ref()
            .and_then(|payload| raw_value(payload.cwd));
        let cwd = entry
            .cwd
            .as_deref()
            .or_else(|| payload_cwd.as_ref().and_then(Value::as_str));
        if !self.has_directory
            && let Some(cwd) = cwd.filter(|cwd| !cwd.is_empty())
        {
            self.has_directory = true;
            self.root = Root::of(cwd);
        }
        if self.project_name.is_none()
            && let Some(cwd) = cwd
            && let Some(base) = std::path::Path::new(cwd)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty() && !is_opaque_token(n))
        {
            self.project_name = Some(base.chars().take(40).collect());
        }
        if entry.is_sidechain == Some(true)
            || entry.is_subagent == Some(true)
            || entry
                .parent_session
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || entry
                .parent_tool_call_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || (!foreign
                && entry.kind.as_deref() == Some("session_meta")
                && entry.payload.as_ref().is_some_and(|p| {
                    p.parent_thread_id
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
                        || p.source.is_some_and(|src| {
                            let src = raw_value(Some(src));
                            src.as_ref().and_then(Value::as_str) == Some("subagent")
                                || src.as_ref().and_then(|src| src.get("subagent")).is_some()
                        })
                }))
        {
            self.saw_sidechain = true;
        }
        self.observe_response(&entry, content.as_ref(), source);
        self.observe_context(&entry, content.as_ref(), source, timestamp);
        let prompt = (source == Source::Codex)
            .then(|| entry.codex_prompt())
            .flatten()
            .filter(|(text, is_item)| self.prompts.is_new(text, *is_item))
            .map(|(text, _)| text);
        let counts = match source {
            Source::Claude => &mut report.claude,
            Source::Codex => &mut report.codex,
            Source::Pi => &mut report.pi,
            Source::Omp => &mut report.omp,
            Source::Agy => &mut report.agy,
        };
        self.observe_frustration(&entry, content.as_ref(), source, timestamp, counts);
        if let Some(text) = &prompt {
            let person = !self.checks.is_subagent();
            self.observe_prompt(text, person, timestamp, counts);
            counts.tasks += u64::from(person);
        }
        if matches!(source, Source::Pi | Source::Omp) {
            if entry.kind.as_deref() == Some("message")
                && let Some(message) = entry.message
            {
                self.pi_message(message, content.as_ref(), counts, &mut report.coverage)?;
            } else if source == Source::Omp && entry.kind.as_deref() == Some("custom") {
                self.observe_approval(&entry);
            } else if source == Source::Omp && entry.kind.as_deref() == Some("custom_message") {
                if let Some(text) = entry.sent_request(source) {
                    counts.tasks += 1;
                    self.observe_prompt(&text, true, timestamp, counts);
                } else {
                    self.observe_jobs(&entry);
                }
            }
            return Ok(());
        }
        if matches!(source, Source::Agy) {
            return Err("Antigravity records require the conversation adapter".into());
        }
        if matches!(source, Source::Claude) {
            let Some(content) = content else {
                return Ok(());
            };
            let prompt = entry.kind.as_deref() == Some("user")
                && !entry.is_meta.unwrap_or(false)
                && !entry.is_sidechain.unwrap_or(false);
            let assistant = entry.kind.as_deref() == Some("assistant");
            match &content {
                Content::Text(text) if prompt => {
                    if crate::frustration::is_internal_advisor_message(text) {
                        counts.internal_advisor_messages += 1;
                    } else {
                        counts.tasks += 1;
                    }
                }
                Content::Text(_) => {}
                Content::Blocks(blocks) => {
                    let mut has_prompt = false;
                    for block in blocks.iter().flatten() {
                        match block.kind.as_deref() {
                            Some("text") if prompt => has_prompt = true,
                            Some("tool_use") if assistant => {
                                self.call(
                                    block.id.as_deref().unwrap_or_default(),
                                    block.name.as_deref().unwrap_or_default(),
                                    raw_value(block.input).as_ref(),
                                    CallPhase::Requested,
                                    counts,
                                )?;
                            }
                            Some("tool_result") if entry.kind.as_deref() == Some("user") => {
                                let id = block.tool_use_id.as_deref().unwrap_or_default();
                                self.count_output_size(id, raw_characters(block.content));
                                self.observe_delegated(id, entry.tool_use_result);
                                self.tool_output(
                                    id,
                                    Some(block.is_error.unwrap_or(false)),
                                    &output_text(block.content),
                                    counts,
                                    &mut report.coverage,
                                )?;
                            }
                            _ => {}
                        }
                    }
                    counts.tasks += u64::from(has_prompt);
                }
                Content::InvalidBlocks | Content::Other => {
                    report.coverage.invalid_records += 1;
                    self.mark_unreadable();
                    return Ok(());
                }
            }
            if assistant {
                self.count_output(&content.text(), counts)?;
            }
            return Ok(());
        }
        let payload = entry.payload.unwrap_or_default();
        if entry.kind.as_deref() != Some("response_item") {
            return Ok(());
        }
        match payload.kind.as_deref() {
            Some(kind @ ("function_call" | "custom_tool_call" | "local_shell_call")) => {
                let input = match kind {
                    "custom_tool_call" => payload.input.or(payload.action),
                    "local_shell_call" => payload.action,
                    _ => payload.arguments,
                };
                let name = payload.name.as_deref().filter(|name| !name.is_empty());
                self.call(
                    payload.call_id.as_deref().unwrap_or_default(),
                    name.unwrap_or(if kind == "function_call" { "" } else { kind }),
                    raw_value(input).as_ref(),
                    CallPhase::Requested,
                    counts,
                )?;
            }
            Some("function_call_output" | "custom_tool_call_output") => {
                let text = output_text(payload.output);
                let id = payload.call_id.as_deref().unwrap_or_default();
                self.count_output_size(id, raw_characters(payload.output));
                self.tool_output(
                    id,
                    exit_code_text(&text).map(|code| code != 0),
                    &text,
                    counts,
                    &mut report.coverage,
                )?;
            }
            Some("message") if payload.role.as_deref() == Some("assistant") => {
                self.count_output(&output_text(payload.content), counts)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Remembers the copied calls without a result. The fork can still get one, and
    /// the file of the original counts the call.
    fn follow_copied_calls(&mut self, entry: &Entry) {
        entry.each_call(|id, asks| self.follow_copied_call(id, asks));
    }

    pub(crate) fn follow_copied_call(&mut self, id: u64, asks: bool) {
        if !asks {
            // Another file counts it, but it is a call between two of this one.
            self.sequence.end_run();
            self.copied_calls.remove(&id);
        } else if self.copied_calls.len() < PENDING_MAX {
            self.copied_calls.insert(id);
        }
    }

    /// Whether the original counts this call. Forgets it with its result.
    pub(crate) fn has_copied_call(&mut self, id: &str, ends: bool) -> bool {
        let key = call_key(id);
        if ends {
            self.copied_calls.remove(&key)
        } else {
            self.copied_calls.contains(&key)
        }
    }

    pub(crate) fn end_call(&mut self, id: u64, failed: bool) {
        if self.ended_calls.len() == ENDED_MAX {
            self.ended_calls.pop_front();
        }
        self.ended_calls.push_back((id, failed));
    }

    /// Whether the call ended before. A failure that comes later still counts once,
    /// as it does in an import.
    pub(crate) fn has_ended(
        &mut self,
        id: &str,
        name: &str,
        failed: bool,
        counts: &mut Counts,
    ) -> bool {
        let key = call_key(id);
        let Some((_, was)) = self.ended_calls.iter_mut().find(|(ended, _)| *ended == key) else {
            return false;
        };
        if failed && !std::mem::replace(was, true) {
            counts.failed_tool_calls += 1;
            self.session_metrics.failed_tool_calls =
                self.session_metrics.failed_tool_calls.saturating_add(1);
            let name: String = name.trim().chars().take(32).collect();
            let name = sanitize_tool_name(&name, ToolClass::from_name(&name));
            if let Some(stats) = counts.tool_stats.get_mut(&name) {
                stats.failures += 1;
            }
        }
        true
    }

    /// What comes next doesn't follow from what was counted before.
    pub(crate) fn break_run(&mut self) {
        self.frustration = Default::default();
        self.sequence.break_chain();
    }

    /// Adds the usage of a Claude, pi or omp record.
    fn observe_response(&mut self, entry: &Entry, content: Option<&Content>, source: Source) {
        let hash = |parts: &[&str]| {
            let digest = Sha256::digest(parts.join("\n").as_bytes());
            u64::from_le_bytes(std::array::from_fn(|index| digest[index]))
        };
        let native = matches!(source, Source::Pi | Source::Omp);
        // A `model_usage` record repeats the ID and time of the message it belongs
        // to. Others stand for a separate request, such as one for a title.
        let entry_key = || {
            let time = entry.timestamp?.to_rfc3339();
            Some(hash(&[entry.id?.get(), &time]))
        };
        if native && entry.kind.as_deref() == Some("model_usage") {
            let usage = entry
                .usage
                .and_then(|raw| serde_json::from_str::<Usage>(raw.get()).ok())
                .unwrap_or_default();
            let text = |raw| match raw_value(raw) {
                Some(Value::String(text)) => Some(text),
                _ => None,
            };
            let model = model_name(text(entry.model).as_deref());
            let empty = usage.tokens().total() == 0;
            self.count_outcome(
                entry_key(),
                model.as_deref(),
                text(entry.stop_reason).as_deref(),
                empty,
            );
            // A model on this computer reports zero tokens.
            if !empty {
                self.respond(Response {
                    key: entry_key(),
                    model,
                    tokens: usage.tokens(),
                    recorded_micros: usage.recorded_micros(),
                    routine: None,
                    purpose: Some(crate::usage::supporting_purpose(
                        raw_value(entry.purpose).as_ref().and_then(Value::as_str),
                    )),
                    several_calls: false,
                });
            }
            return;
        }
        let Some(message) = &entry.message else {
            return;
        };
        let model = model_name(message.model.as_deref());
        let response = entry.kind.as_deref() == Some("assistant")
            || message.role.as_deref() == Some("assistant")
            || message.usage.is_some();
        if !response || model.as_deref() == Some(SYNTHETIC_MODEL) {
            return;
        }
        let usage = message.usage.as_ref();
        let tokens = usage.map(Usage::tokens).unwrap_or_default();
        let reason = message.stop_reason.as_deref();
        let empty = tokens.total() == 0;
        if native {
            self.count_outcome(entry_key(), model.as_deref(), reason, empty);
        }
        // A request that failed before the first token has no usage to count.
        if empty && matches!(reason, Some("aborted" | "error")) {
            return;
        }
        self.respond(Response {
            key: if native {
                entry_key()
            } else {
                message.id.map(|id| hash(&[id.get()]))
            },
            model,
            tokens,
            recorded_micros: usage.map_or(0, Usage::recorded_micros),
            routine: only_routine_tools(content),
            purpose: None,
            several_calls: false,
        });
    }

    /// Adds the usage of a Codex record.
    fn observe_rollout(&mut self, raw: &[u8], entry: &Entry, in_window: bool) {
        let kind = entry
            .payload
            .as_ref()
            .and_then(|payload| payload.kind.as_deref());
        let kinds = crate::codex_rollout::USAGE_KINDS;
        if ![entry.kind.as_deref(), kind]
            .iter()
            .flatten()
            .any(|kind| kinds.contains(kind))
        {
            return;
        }
        let Ok(record) = serde_json::from_slice::<Value>(raw) else {
            return;
        };
        if in_window
            && let Some(at) = entry.timestamp
            && let Some(limit) = crate::codex_rollout::plan_limit(&record["payload"], at)
        {
            self.session_metrics.record_limit(limit);
        }
        let Some(message) = self.rollout.message(&record, in_window, false) else {
            return;
        };
        // The record of this response counted already, or belongs to another file.
        if message[crate::codex_rollout::RECORDED] == true {
            return;
        }
        let count = |key: &str| message["usage"][key].as_u64().unwrap_or_default();
        let tokens = Tokens {
            // Codex counts cache writes as input too.
            input: count("input").saturating_sub(count("cacheWrite")),
            output: count("output"),
            cache_read: count("cacheRead"),
            cache_write: count("cacheWrite"),
            cache_write_1h: 0,
        };
        if tokens.total() > 0 {
            self.respond(Response {
                model: model_name(message["model"].as_str()),
                tokens,
                // Only the difference of two totals is left then.
                several_calls: kind == Some("token_count")
                    && !record["payload"]["info"]["last_token_usage"].is_object(),
                ..Response::default()
            });
        }
    }

    /// Which session this record belongs to, and whether a subagent wrote it.
    fn identify(&mut self, entry: &Entry, source: Source) {
        let text = |raw: Option<&RawValue>| {
            raw_value(raw).and_then(|value| value.as_str().map(str::to_owned))
        };
        let kind = entry.kind.as_deref();
        match source {
            Source::Claude if matches!(kind, Some("user" | "assistant")) => {
                let id = text(entry.session_id);
                if entry.is_sidechain == Some(true) {
                    self.checks.identify_sidechain(id.as_deref(), id.as_deref());
                } else {
                    self.checks.identify_main(id.as_deref());
                }
            }
            Source::Codex if kind == Some("session_meta") => {
                let Some(payload) = &entry.payload else {
                    return;
                };
                self.checks.identify_main(text(payload.id).as_deref());
                let origin = raw_value(payload.source).unwrap_or_default();
                let spawned = origin["subagent"]["thread_spawn"]["parent_thread_id"].as_str();
                let parent = payload.parent_thread_id.as_deref().or(spawned);
                // Older versions don't name the session above a review or a summary.
                if parent.is_some()
                    || origin.as_str() == Some("subagent")
                    || origin.get("subagent").is_some()
                {
                    self.checks.mark_subagent(parent);
                }
            }
            Source::Pi | Source::Omp
                if kind == Some("session")
                    && (entry.is_sidechain == Some(true)
                        || entry.is_subagent == Some(true)
                        || entry.parent_tool_call_id.is_some()) =>
            {
                self.checks.mark_subagent(None);
            }
            _ => {}
        }
    }

    /// Notes when the model lost what it had read, and how a subagent of Claude
    /// Code ended in the background.
    fn observe_context(
        &mut self,
        entry: &Entry,
        content: Option<&Content>,
        source: Source,
        timestamp: DateTime<Utc>,
    ) {
        let at = timestamp.timestamp_millis();
        if entry.starts_over(source) {
            self.repeats.forget_texts();
        }
        let role = entry.message.as_ref().and_then(|it| it.role.as_deref());
        let kind = entry.kind.as_deref();
        let (id, parent, answer, request) = match source {
            Source::Claude => {
                let aside = entry.is_sidechain == Some(true) && self.checks.has_main();
                self.repeats.step_aside(aside, at);
                let text = match content {
                    Some(Content::Text(text)) => !text.trim().is_empty(),
                    Some(Content::Blocks(blocks)) => blocks
                        .iter()
                        .flatten()
                        .any(|block| block.kind.as_deref() == Some("text")),
                    _ => false,
                };
                let request = kind == Some("user") && text;
                (
                    entry.uuid,
                    entry.parent_uuid,
                    kind == Some("assistant"),
                    request,
                )
            }
            Source::Pi | Source::Omp => {
                let message = kind == Some("message");
                (
                    entry.id,
                    entry.parent_id,
                    message && role == Some("assistant"),
                    (message && role == Some("user")) || entry.sent_request(source).is_some(),
                )
            }
            Source::Codex | Source::Agy => return,
        };
        self.repeats.follow(
            id.map(RawValue::get),
            parent.map(RawValue::get),
            answer,
            request,
        );
        if source != Source::Claude {
            return;
        }
        if request && let Some(content) = content {
            self.repeats.notice(&content.text(), at);
        } else if let Some(attachment) = entry.attachment
            && attachment.get().contains("<task-notification>")
            && let Some(attachment) = raw_value(Some(attachment))
        {
            // The message came while the agent worked, so it waited in the queue.
            match &attachment["prompt"] {
                Value::String(text) => self.repeats.notice(text, at),
                blocks => {
                    for block in blocks.as_array().into_iter().flatten() {
                        self.repeats
                            .notice(block["text"].as_str().unwrap_or_default(), at);
                    }
                }
            }
        }
    }

    /// Reads how a subagent ended from what a record holds beside the result.
    fn observe_delegated(&mut self, id: &str, details: Option<&RawValue>) {
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        if let Some(ask @ Ask::Tasks { .. }) = self
            .pending
            .get_mut(&key)
            .and_then(|call| call.ask.as_mut())
            && let Some(details) = raw_value(details)
        {
            Tracker::delegated(ask, &details);
        }
    }

    /// Counts an approval request once omp recorded how it ended.
    fn observe_approval(&mut self, entry: &Entry) {
        if raw_value(entry.custom_type)
            .as_ref()
            .and_then(Value::as_str)
            != Some("tool_approval_resolved")
        {
            return;
        }
        let Some(data) = raw_value(entry.data) else {
            return;
        };
        if let Some(approved) = data["approved"].as_bool() {
            let name = data["toolName"].as_str().unwrap_or_default();
            let reason = data["reason"].as_str().unwrap_or_default();
            self.diagnostics
                .approval(ToolClass::from_name(name), name, approved, reason);
        }
    }

    /// omp moves a long command to the background. Its result only says that the
    /// command runs, so the check waits for the message that names how it ended.
    fn hold_job(&mut self, id: &str, details: &Value) {
        // A later job can get the ID of an older one that never ended.
        for job in details["backgroundJobs"].as_array().into_iter().flatten() {
            if let Some((act, at)) = self.jobs.remove(job["id"].as_str().unwrap_or_default()) {
                self.checks.add(&act, at, None, "");
            }
        }
        let job = details["async"]["jobId"]
            .as_str()
            .filter(|_| details["async"]["state"] == "running");
        // A named service also returns before its command ends.
        if job.is_none() && !details["service"].is_object() {
            return;
        }
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        let Some(call) = self.pending.get_mut(&key) else {
            return;
        };
        let Act::Shell { background, .. } = &mut call.act else {
            return;
        };
        match job {
            Some(job) if self.jobs.len() < PENDING_MAX => {
                *background = false;
                let act = std::mem::take(&mut call.act);
                if let Some((act, at)) = self.jobs.insert(job.to_owned(), (act, call.at)) {
                    self.checks.add(&act, at, None, "");
                }
            }
            _ => *background = true,
        }
    }

    /// Reads omp's message about the jobs that ended.
    fn observe_jobs(&mut self, entry: &Entry) {
        let custom_type = raw_value(entry.custom_type);
        if custom_type.as_ref().and_then(Value::as_str) != Some("async-result") {
            return;
        }
        let Some(details) = raw_value(entry.details) else {
            return;
        };
        for job in details["jobs"].as_array().into_iter().flatten() {
            self.end_job(job);
        }
    }

    /// `wait`, or a `read` of `proc://<id>`, can hand over how a job ended. omp
    /// sends no message about a job that `wait` handed over.
    fn observe_collected(&mut self, details: &Value) {
        for result in own_and_commands(details) {
            let waited = matches!(result["op"].as_str(), Some("wait" | "cancel"));
            let listed = result["jobs"].as_array().filter(|_| waited);
            for job in listed.into_iter().flatten() {
                self.end_job(job);
            }
            self.end_job(&result["proc"]["job"]);
        }
    }

    /// Judges the call of a job that ended. The message calls the ID `jobId`,
    /// a tool result `id`. omp marks a command `completed` only on exit code 0.
    fn end_job(&mut self, job: &Value) {
        if job["type"] == "task"
            && let Some(status) = job["status"].as_str().filter(|it| *it != "running")
            && let Some(id) = job["jobId"].as_str().or_else(|| job["id"].as_str())
        {
            let at = self.timestamp.map_or(0, |time| time.timestamp_millis());
            self.repeats.job_ended(id, status == "completed", at);
        }
        let failed = match job["status"].as_str() {
            Some("completed") if job["exitCode"].as_i64().unwrap_or(0) == 0 => false,
            Some("failed") => true,
            _ => return,
        };
        let id = job["jobId"].as_str().or_else(|| job["id"].as_str());
        if job["type"] == "bash"
            && let Some((act, at)) = self.jobs.remove(id.unwrap_or_default())
        {
            self.checks.add(&act, at, Some(failed), "");
        }
    }

    /// omp's `ast_edit` only proposes a change. `resolve`, as a tool or as a
    /// command in `bash`, applies it.
    fn observe_applied(&mut self, id: &str, details: &Value) {
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        let Some(at) = self.pending.get(&key).map(|call| call.at) else {
            return;
        };
        for resolved in own_and_commands(details) {
            let proposed = &resolved["sourceResultDetails"];
            if resolved["action"] == "apply"
                && resolved["sourceToolName"] == "ast_edit"
                && proposed["totalReplacements"] != 0
            {
                let files = proposed["files"].as_array().into_iter().flatten();
                let act = edit_of(files.filter_map(Value::as_str), self.root.as_ref());
                self.checks.add(&act, at, Some(false), "");
                self.repeats.rewritten();
            }
        }
    }

    /// Counts how a pi or omp call ended, once if two records describe it.
    fn count_outcome(
        &mut self,
        key: Option<u64>,
        model: Option<&str>,
        reason: Option<&str>,
        empty: bool,
    ) {
        let Some(reason) = reason else {
            return;
        };
        // The user stops a call with `aborted`. The model didn't fail then.
        if empty && reason == "aborted" {
            return;
        }
        if let Some(key) = key {
            if self.outcomes.contains(&key) {
                return;
            }
            if self.outcomes.len() == RESPONSES_MAX {
                self.outcomes.pop_front();
            }
            self.outcomes.push_back(key);
        }
        self.session_metrics.count_call(model, reason == "error");
    }

    fn respond(&mut self, response: Response) {
        if let Some(model) = &response.model {
            self.session_metrics.add_model(model);
        }
        let same = self
            .responses
            .iter_mut()
            .find(|open| open.key.is_some() && open.key == response.key);
        if let Some(open) = same {
            open.update(response);
            return;
        }
        if self.responses.len() == RESPONSES_MAX
            && let Some(done) = self.responses.pop_front()
        {
            done.add_to(&mut self.session_metrics);
        }
        self.responses.push_back(response);
    }

    fn observe_frustration(
        &mut self,
        entry: &Entry,
        content: Option<&Content>,
        source: Source,
        timestamp: DateTime<Utc>,
        counts: &mut Counts,
    ) {
        match source {
            Source::Claude
                if entry.kind.as_deref() == Some("user")
                    && !entry.is_meta.unwrap_or(false)
                    && !entry.is_sidechain.unwrap_or(false) =>
            {
                let text = content.map_or(Cow::Borrowed(""), Content::text);
                if matches!(
                    text.trim(),
                    "[Request interrupted by user]" | "[Request interrupted by user for tool use]"
                ) {
                    self.frustration.abort(timestamp, &mut counts.frustration);
                } else {
                    self.observe_prompt(&text, !self.checks.is_subagent(), timestamp, counts);
                }
            }
            Source::Pi | Source::Omp if entry.kind.as_deref() == Some("message") => {
                if let Some(message) = &entry.message {
                    match message.role.as_deref() {
                        Some("user") => self.observe_prompt(
                            &content.map_or(Cow::Borrowed(""), Content::text),
                            self.is_from_person(message),
                            timestamp,
                            counts,
                        ),
                        Some("assistant") if message.stop_reason.as_deref() == Some("aborted") => {
                            self.frustration.abort(timestamp, &mut counts.frustration)
                        }
                        _ => {}
                    }
                }
            }
            Source::Codex if entry.kind.as_deref() == Some("event_msg") => {
                let payload = entry.payload.as_ref();
                if payload.and_then(|payload| payload.kind.as_deref()) == Some("turn_aborted") {
                    self.frustration.abort(timestamp, &mut counts.frustration);
                }
            }
            _ => {}
        }
    }

    pub(crate) fn user_prompt(
        &mut self,
        text: &str,
        timestamp: DateTime<Utc>,
        counts: &mut Counts,
    ) {
        // A prompt can be only an image.
        if text.trim().is_empty() {
            self.begin_request();
            self.repeats.new_request();
        }
        self.observe_prompt(text, true, timestamp, counts);
    }

    fn begin_request(&mut self) {
        self.sequence.break_chain();
        self.turn_calls = 0;
        self.turn_errors = 0;
        self.last_failed_tool = None;
        self.same_tool_failures = 0;
    }

    fn observe_prompt(
        &mut self,
        text: &str,
        person: bool,
        timestamp: DateTime<Utc>,
        counts: &mut Counts,
    ) {
        if !text.trim().is_empty() {
            self.begin_request();
        }
        if crate::frustration::is_internal_advisor_message(text) {
            return;
        }
        if !text.trim().is_empty() && !crate::repeats::is_notice(text) {
            self.repeats.new_request();
        }
        // Only a person repeats a prompt or corrects an agent.
        if !person {
            return;
        }
        if let Some(sig) = normalize_prompt_signature(text) {
            let sig_hash: [u8; 32] = Sha256::digest(sig.as_bytes()).into();
            if self.seen_prompts.len() < 64
                && self.seen_prompts.insert(sig_hash)
                && (counts.recurring_prompts.len() < crate::report::RECURRING_PROMPTS_MAX
                    || counts.recurring_prompts.contains_key(&sig))
            {
                *counts.recurring_prompts.entry(sig).or_default() += 1;
            }
        }
        let before = counts.frustration.correction_turns;
        self.frustration
            .prompt(text, timestamp, &mut counts.frustration);
        if counts.frustration.correction_turns > before {
            self.sequence.correction(text);
        }
    }

    fn pi_message(
        &mut self,
        message: Message,
        content: Option<&Content>,
        counts: &mut Counts,
        coverage: &mut Coverage,
    ) -> Result<(), String> {
        let text = || content.map_or(Cow::Borrowed(""), Content::text);
        match message.role.as_deref() {
            Some("user") => {
                let text = text();
                if !text.is_empty() {
                    if crate::frustration::is_internal_advisor_message(&text) {
                        counts.internal_advisor_messages += 1;
                    } else if self.is_from_person(&message) {
                        counts.tasks += 1;
                    }
                }
            }
            Some("assistant") => {
                match content {
                    // Native assistant content has no null blocks.
                    Some(Content::InvalidBlocks) => {
                        coverage.invalid_records += 1;
                        return Ok(());
                    }
                    Some(Content::Blocks(blocks)) if blocks.iter().any(Option::is_none) => {
                        coverage.invalid_records += 1;
                        return Ok(());
                    }
                    Some(Content::Blocks(blocks)) => {
                        for block in blocks.iter().flatten() {
                            if block.kind.as_deref() == Some("toolCall") {
                                self.call(
                                    block.id.as_deref().unwrap_or_default(),
                                    block.name.as_deref().unwrap_or_default(),
                                    raw_value(block.arguments).as_ref(),
                                    CallPhase::Requested,
                                    counts,
                                )?;
                            }
                        }
                    }
                    Some(Content::Text(_) | Content::Other) | None => {}
                }
                self.count_output(&text(), counts)?;
            }
            Some("toolResult") => {
                let id = message.tool_call_id.as_deref().unwrap_or_default();
                self.count_output_size(id, raw_characters(message.content));
                self.observe_delegated(id, message.details);
                if self.source == Some(Source::Omp)
                    && let Some(details) = raw_value(message.details)
                {
                    self.hold_job(id, &details);
                    self.observe_applied(id, &details);
                    self.observe_collected(&details);
                }
                self.tool_output(id, message.is_error, &text(), counts, coverage)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn leave_out_call(&mut self, phase: CallPhase) {
        if phase == CallPhase::Requested {
            self.left_out_requests += 1;
        } else if self.left_out_requests > 0 {
            self.left_out_requests -= 1;
            return;
        }
        self.left_out_calls += 1;
    }

    /// Counts a call. Returns false if it can't be told apart from others. Then only
    /// the coverage has it.
    pub fn call(
        &mut self,
        id: &str,
        name: &str,
        input: Option<&Value>,
        phase: CallPhase,
        counts: &mut Counts,
    ) -> Result<bool, String> {
        if id.is_empty() || name.is_empty() {
            self.leave_out_call(phase);
            return Ok(false);
        }
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        if phase == CallPhase::Requested && self.pending.contains_key(&key) {
            return Ok(true);
        }
        if !self.pending.contains_key(&key) {
            let short = call_key(id);
            if self.pending.len() < PENDING_MAX {
                self.crowded_out.remove(&short);
            } else if phase == CallPhase::Requested && self.crowded_out.len() < PENDING_MAX {
                self.crowded_out.insert(short);
                return Ok(false);
            } else {
                self.left_out_calls += u64::from(!self.crowded_out.contains(&short));
                return Ok(false);
            }
        }
        let (mut normalized, raw_serialized) = normalize_and_raw_input(input)?;
        if let Some(input) = without_labels(self.source, name, input) {
            normalized = normalize_and_raw_input(Some(&input))?.0;
        }
        let mut fingerprint = Sha256::new();
        fingerprint.update(name.as_bytes());
        fingerprint.update([0]);
        fingerprint.update(normalized.as_bytes());
        let risks = crate::risk::detect(name, input);
        let history_index = self
            .pending
            .get(&key)
            .and_then(|call| call.history_index)
            .or_else(|| self.history.as_ref().map(Vec::len));
        // Executed arguments supersede a proposal. Correct its original summary
        // rather than persisting a negative counter at the execution timestamp.
        let mut diagnostics = &mut self.diagnostics;
        if let (Some(previous), Some(events), Some(index)) =
            (self.pending.get(&key), &mut self.history, history_index)
            && let Some(event) = events.get_mut(index)
        {
            if index < self.base_history_len {
                self.modified_history_indices.push(index);
            }
            diagnostics = &mut event.diagnostics;
            let adjustment = i64::from(!risks.is_empty()) - i64::from(!previous.risks.is_empty());
            event.counts.potentially_risky_actions = event
                .counts
                .potentially_risky_actions
                .checked_add_signed(adjustment)
                .ok_or("invalid local history risk correction")?;
            self.history_risk_adjustment += adjustment;
        }
        if let Some(previous) = self.pending.get(&key) {
            // Executed arguments may differ from the planner's proposal.
            let was_risky = u64::from(!previous.risks.is_empty());
            debug_assert!(counts.potentially_risky_actions >= was_risky);
            counts.potentially_risky_actions -= was_risky;
            diagnostics.risk_remove(&previous.risks, previous.tool);
        } else {
            counts.tool_calls += 1;
        }
        counts.potentially_risky_actions += u64::from(!risks.is_empty());
        let tool_class = ToolClass::from_name(name);
        diagnostics.risk_add(&risks, tool_class);
        let operation = Operation::detect(tool_class, input);
        use crate::test_signal::{self, Tool};
        let tool = Tool::for_call(self.source, name);
        let exact_test = test_signal::ExactTest::detect(operation, input);
        let act = Act::of(self.source, name, input, self.root.as_ref());
        let detail = crate::about::detail(tool_class, operation, input);
        let at = match self.pending.get(&key) {
            Some(previous) => previous.at,
            None => {
                self.calls_ordered = self.calls_ordered.saturating_add(1);
                let time = self.timestamp.map_or(0, |time| time.timestamp_millis());
                (time, self.calls_ordered - 1)
            }
        };
        let replay = [
            tool.map(|tool| (tool, test_signal::direct(operation))),
            (tool == Some(Tool::Pi)).then(|| (Tool::PiPython, test_signal::python3(input))),
        ];
        if let Some(previous) = self.pending.get(&key) {
            for (tool, matched) in previous.replay.into_iter().flatten() {
                let row = &mut diagnostics.replay[tool as usize];
                row.calls -= 1;
                row.matches -= u64::from(matched);
                if tool != Tool::PiPython
                    && let Some(test) = previous.exact_test
                {
                    row.exact[test as usize].matches -= 1;
                }
            }
        }
        for (tool, matched) in replay.into_iter().flatten() {
            let row = &mut diagnostics.replay[tool as usize];
            row.calls += 1;
            row.matches += u64::from(matched);
            if tool != Tool::PiPython
                && let Some(test) = exact_test
            {
                row.exact[test as usize].matches += 1;
            }
        }
        let found = raw_serialized
            .as_deref()
            .map_or_else(PiiInput::default, |input| PiiInput {
                any: crate::pii::contains_pii(input).unwrap_or(false),
                combined: crate::pii::has_combined_signal(input),
            });
        let (tool_name, pii) = if let Some(proposed) = self.pending.get(&key) {
            // Still the same call. It counts once if either input had a match.
            let either = PiiInput {
                any: proposed.pii.any || found.any,
                combined: proposed.pii.combined || found.combined,
            };
            counts.tool_call_pii_inputs += u64::from(either.any && !proposed.pii.any);
            counts.combined_pii_signals += u64::from(either.combined && !proposed.pii.combined);
            (proposed.tool_name.clone(), either)
        } else {
            counts.tool_call_pii_inputs += u64::from(found.any);
            counts.combined_pii_signals += u64::from(found.combined);
            (self.count_new_call(name, tool_class, counts), found)
        };
        let ask = self.repeats.ask(
            self.source,
            name,
            (tool_class, operation, &act),
            input,
            (at.0, self.root.as_ref()),
        );
        self.pending.insert(
            key,
            PendingCall {
                signature: fingerprint.finalize().into(),
                risks,
                tool: tool_class,
                tool_name,
                pii,
                history_index,
                operation,
                replay,
                exact_test,
                act,
                at,
                detail,
                ask,
            },
        );
        debug_assert!(self.pending.len() <= PENDING_MAX);
        Ok(true)
    }

    fn subject(&self, pattern: Pattern, call: &PendingCall) -> Subject {
        Subject {
            pattern: Some(pattern),
            tool: call.tool_name.clone(),
            command: call.detail.0.clone(),
            file: call.detail.1.clone(),
            project: self.project_name.clone().unwrap_or_default(),
        }
    }

    /// Counts a call that is not known yet and returns the name to report it with.
    fn count_new_call(&mut self, name: &str, class: ToolClass, counts: &mut Counts) -> String {
        self.session_metrics.tool_calls = self.session_metrics.tool_calls.saturating_add(1);
        if matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "task" | "invoke_subagent" | "subagent" | "agent" | "spawn_agent" | "swarm"
        ) {
            self.session_metrics.sub_agents = self.session_metrics.sub_agents.saturating_add(1);
        }
        let raw_tool: String = name.trim().chars().take(32).collect();
        let tool_name = sanitize_tool_name(&raw_tool, class);
        if !tool_name.is_empty() {
            counts
                .tool_stats
                .entry(tool_name.clone())
                .or_default()
                .calls += 1;
        }
        self.turn_calls = self.turn_calls.saturating_add(1);
        if self.turn_calls == 50 {
            counts.turns_with_fifty_plus_calls += 1;
        }
        tool_name
    }

    /// Adds the size of a call's result. Call this before `result`, which forgets
    /// the call, so that a repeated result adds nothing.
    pub(crate) fn count_output_size(&mut self, id: &str, characters: Option<u64>) {
        let id: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        if let (Some(call), Some(characters)) = (self.pending.get(&id), characters) {
            self.session_metrics.count_output(call.tool, characters);
        }
    }

    fn tool_output(
        &mut self,
        id: &str,
        failed: Option<bool>,
        text: &str,
        counts: &mut Counts,
        coverage: &mut Coverage,
    ) -> Result<(), String> {
        // The original has the call. Only the text of the result is new.
        if !self.copied_calls.is_empty() && self.copied_calls.remove(&call_key(id)) {
            return self.count_output(text, counts);
        }
        // Attribute the result to the original call, not the result's date.
        if let Some(failed) = failed
            && let Some(call) = self
                .pending
                .get(&<[u8; 32]>::from(Sha256::digest(id.as_bytes())))
        {
            for (tool, matched) in call.replay.into_iter().flatten() {
                if !matched {
                    continue;
                }
                let diagnostics = if let Some(i) = call.history_index
                    && let Some(event) = self.history.as_mut().and_then(|h| h.get_mut(i))
                {
                    if i < self.base_history_len {
                        self.modified_history_indices.push(i);
                    }
                    &mut event.diagnostics
                } else {
                    &mut self.diagnostics
                };
                let row = &mut diagnostics.replay[tool as usize];
                if let Some(test) = call.exact_test {
                    let counts = &mut row.exact[test as usize];
                    counts.failed += u64::from(failed);
                    counts.passed += u64::from(!failed);
                }
                if failed {
                    row.failed += 1;
                    if tool == crate::test_signal::Tool::PiPython
                        && text.lines().any(|line| {
                            line.trim_end().ends_with(": python3: command not found")
                                || line.trim_end().ends_with(": command not found: python3")
                        })
                    {
                        row.missing += 1;
                    }
                } else {
                    row.passed += 1;
                }
            }
        }
        self.result(id, failed, text, counts, coverage);
        self.count_output(text, counts)
    }

    pub fn result(
        &mut self,
        id: &str,
        failed: Option<bool>,
        output: &str,
        counts: &mut Counts,
        coverage: &mut Coverage,
    ) {
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        let mut pending = self.pending.remove(&key);
        // A result can be both unmatched and missing a status. Neither is a success.
        coverage.unmatched_tool_results += u64::from(pending.is_none());
        coverage.unknown_tool_outcomes += u64::from(failed.is_none());
        let mut ask = None;
        if let Some(call) = &mut pending {
            self.checks.add(&call.act, call.at, failed, output);
            if let Act::Shell { rewrites: true, .. }
            | Act::Shell {
                moves: Moves::Files,
                ..
            } = call.act
            {
                self.repeats.rewritten();
            }
            ask = call.ask.take();
        }
        let now = self.timestamp.map_or(0, |time| time.timestamp_millis());
        let (Some(pending), Some(failed)) = (pending, failed) else {
            self.repeats
                .answer(&mut self.checks.log, id, ask, (failed, now, output));
            self.sequence.end_run();
            self.frustration.outcome(false, &mut counts.frustration);
            return;
        };
        let signature = pending.signature;
        let matched = self.sequence.matches.len();
        if let Some(test) = self.sequence.outcome(
            pending.operation,
            pending.exact_test,
            signature,
            failed,
            output,
        ) && let Some((tool, _)) = pending.replay[0]
        {
            self.diagnostics.replay[tool as usize].exact[test as usize].recoveries += 1;
        }
        self.frustration.outcome(failed, &mut counts.frustration);
        self.repeats
            .answer(&mut self.checks.log, id, ask, (Some(failed), now, output));
        for index in matched..self.sequence.matches.len() {
            let pattern = self.sequence.matches[index];
            let subject = self.subject(pattern, &pending);
            self.subjects.push(subject);
        }
        if !failed {
            self.last_failed_tool = None;
            self.same_tool_failures = 0;
            return;
        }
        counts.failed_tool_calls += 1;
        self.session_metrics.failed_tool_calls =
            self.session_metrics.failed_tool_calls.saturating_add(1);
        debug_assert!(counts.failed_tool_calls <= counts.tool_calls);
        if !pending.tool_name.is_empty() {
            let safe_tool = sanitize_tool_name(&pending.tool_name, pending.tool);
            counts.tool_stats.entry(safe_tool).or_default().failures += 1;
        }
        let category = crate::frustration::classify_failure(output);
        *counts
            .failure_categories
            .entry(category.to_owned())
            .or_default() += 1;
        let tool_label = sanitize_tool_name(&pending.tool_name, pending.tool);
        if let Some(sig) = normalize_error_signature(output) {
            let key = (tool_label.clone(), sig.clone());
            if counts.error_signatures.len() < crate::report::ERROR_SIGNATURE_MAX
                || counts.error_signatures.contains_key(&key)
            {
                *counts.error_signatures.entry(key).or_default() += 1;
            }
            let mut ring =
                crate::structures::RingBuffer::with_capacity(crate::report::SAMPLED_EVIDENCE_MAX);
            for item in counts.sampled_evidence.drain(..) {
                ring.push(item);
            }
            ring.push(crate::report::EvidenceSample {
                category: category.to_owned(),
                tool: tool_label,
                snippet: sig,
            });
            counts.sampled_evidence = ring.into_vec();
        }
        self.turn_errors = self.turn_errors.saturating_add(1);
        if self.turn_errors == 1 {
            counts.turns_with_errors += 1;
        } else if self.turn_errors == 3 {
            counts.turns_with_three_plus_errors += 1;
        }
        let missing = self.diagnostics.missing_commands;
        self.diagnostics.failure(pending.tool, output);
        if self.diagnostics.missing_commands > missing {
            let mut subject = self.subject(Pattern::MissingCommand, &pending);
            subject.command = crate::about::missing_program(output).unwrap_or_default();
            self.subjects.push(subject);
        }
        // The same event gets both, so the total and the suggestion can't differ.
        if self.sequence.matches[matched..].contains(&Pattern::UnchangedRetries) {
            counts.retry_loops += 1;
            debug_assert!(counts.retry_loops <= counts.failed_tool_calls / 3);
            self.diagnostics.retry_loop(pending.tool);
        }
        if !pending.tool_name.is_empty() {
            if self.last_failed_tool.as_deref() == Some(pending.tool_name.as_str()) {
                self.same_tool_failures = self.same_tool_failures.saturating_add(1);
            } else {
                self.last_failed_tool = Some(pending.tool_name);
                self.same_tool_failures = 1;
            }
            if self.same_tool_failures == 3 && self.sequence.identical_failures() < 3 {
                counts.repeated_tool_approaches += 1;
            }
        }
    }
}

/// Sums only the counters a history event records. `Report::totals` also
/// merges every map, which dominated the per-record cost.
pub(crate) fn event_totals(report: &Report) -> Counts {
    let mut total = Counts::default();
    for counts in [
        &report.claude,
        &report.codex,
        &report.pi,
        &report.omp,
        &report.agy,
    ] {
        total.tasks += counts.tasks;
        total.tool_calls += counts.tool_calls;
        total.failed_tool_calls += counts.failed_tool_calls;
        total.retry_loops += counts.retry_loops;
        total.potentially_risky_actions += counts.potentially_risky_actions;
        total.potential_pii_outputs += counts.potential_pii_outputs;
        let (sum, part) = (&mut total.frustration, &counts.frustration);
        sum.correction_turns += part.correction_turns;
        sum.repeated_prompts += part.repeated_prompts;
        sum.rapid_aborts += part.rapid_aborts;
        sum.tool_failure_streaks += part.tool_failure_streaks;
    }
    total
}

/// Keeps an explicit `null` as a present value, as tool inputs require.
fn present_raw<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(deserializer).map(Some)
}

/// The details of an omp result and of each tool that ran as a command in it.
fn own_and_commands(details: &Value) -> impl Iterator<Item = &Value> {
    let commands = details["toolCommands"].as_array().into_iter().flatten();
    std::iter::once(details).chain(commands.map(|command| &command["inner"]))
}

/// Builds a DOM only for the small values rules inspect, such as tool inputs.
fn raw_value(raw: Option<&RawValue>) -> Option<Value> {
    raw.and_then(|raw| serde_json::from_str(raw.get()).ok())
}

fn html_escape_json(text: String) -> String {
    if !text.bytes().any(|b| matches!(b, b'&' | b'<' | b'>' | 0xe2)) {
        return text;
    }
    text.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// The input without the words that only explain the call to a person, if it has
/// any: the description that Claude Code adds to a command, the reason that Codex
/// gives for one, and the intent that omp adds to every call. An agent often
/// writes other words when it repeats the same call. An upload leaves out the
/// first two as well.
fn without_labels(source: Option<Source>, name: &str, input: Option<&Value>) -> Option<Value> {
    let is_command = ToolClass::from_name(name) == ToolClass::Shell;
    let is_label = |key: &String, value: &Value| match key.as_str() {
        "description" | "justification" => is_command,
        "i" | "_i" => source == Some(Source::Omp) && value.is_string(),
        _ => false,
    };
    // Codex writes the input as a text.
    let decoded: Value;
    let fields = match input? {
        Value::Object(fields) => fields,
        Value::String(text) => {
            decoded = serde_json::from_str(text).ok()?;
            decoded.as_object()?
        }
        _ => return None,
    };
    if !fields.iter().any(|(key, value)| is_label(key, value)) {
        return None;
    }
    let mut kept = fields.clone();
    kept.retain(|key, value| !is_label(key, value));
    Some(Value::Object(kept))
}

/// Returns `(normalized_for_fingerprint, raw_json_for_pii)` while serializing
/// non-string JSON inputs only once.
fn normalize_and_raw_input(input: Option<&Value>) -> Result<(String, Option<String>), String> {
    let Some(input) = input else {
        return Ok((String::new(), None));
    };
    if let Value::String(text) = input {
        let raw = serde_json::to_string(input).ok();
        let normalized = match serde_json::from_str::<Value>(text) {
            Ok(decoded) => html_escape_json(
                serde_json::to_string(&decoded).map_err(|_| "cannot normalize tool input")?,
            ),
            Err(_) => text.clone(),
        };
        return Ok((normalized, raw));
    }
    // serde_json's default map is key-sorted. Go's encoder also HTML-escapes.
    let serialized = serde_json::to_string(input).map_err(|_| "cannot normalize tool input")?;
    let normalized = html_escape_json(serialized.clone());
    Ok((normalized, Some(serialized)))
}

#[cfg(test)]
fn normalize_input(input: Option<&Value>) -> Result<String, String> {
    normalize_and_raw_input(input).map(|(normalized, _)| normalized)
}

fn normalize_error_signature(output: &str) -> Option<String> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let selected = lines
        .iter()
        .copied()
        .find(|line| !is_noise_error_header(line))
        .or_else(|| lines.first().copied())?;
    let truncated: String = selected.chars().take(240).collect();
    let redacted = crate::pii::redact(&truncated).ok()?;
    let mut tokens = Vec::new();
    for token in redacted.split_whitespace() {
        let stripped = token.trim_matches(|c: char| {
            matches!(
                c,
                '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ':' | ';'
            )
        });
        if (stripped.starts_with('/') || stripped.starts_with("~/")) && stripped.len() > 2 {
            tokens.push("<path>");
        } else if stripped.len() >= 6
            && stripped.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            tokens.push("<id>");
        } else if is_opaque_token(token) {
            tokens.push("<token>");
        } else {
            tokens.push(token);
        }
    }
    let normalized: String = tokens.join(" ").chars().take(140).collect();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn is_noise_error_header(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.starts_with("warning:")
        || lower == "script failed"
        || lower == "script failed:"
        || lower == "error:"
        || lower == "error"
}

fn sanitize_tool_name(name: &str, class: ToolClass) -> String {
    if name.is_empty() || name.len() > 32 || is_opaque_token(name) {
        class.name().to_owned()
    } else {
        name.to_owned()
    }
}

fn normalize_prompt_signature(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 240 {
        return None;
    }
    let redacted = crate::pii::redact(trimmed).ok()?;
    let collapsed: String = redacted
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
        .chars()
        .take(140)
        .collect();
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::result_size::exit_code;
    use serde_json::json;

    fn report() -> Report {
        Report {
            schema_version: 1,
            window_start: "2026-01-02T00:00:00Z".parse().unwrap(),
            window_end_exclusive: "2026-02-01T00:00:00Z".parse().unwrap(),
            claude: Counts::default(),
            codex: Counts::default(),
            pi: Counts::default(),
            omp: Counts::default(),
            agy: Counts::default(),
            coverage: Coverage::default(),
            diagnostics: crate::agent::Diagnostics::default(),
            projects: Default::default(),
            by_agent: Default::default(),
            facts: Default::default(),
            problems: Vec::new(),
            verification: None,
        }
    }

    // Property: The order of the records doesn't change the active time.
    #[hegel::test]
    fn active_time_is_the_sum_of_the_short_gaps(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let mut times = tc.draw(gs::vecs(
            gs::integers::<i64>().min_value(0).max_value(100_000_000),
        ));
        let mut stretches = Vec::new();
        for &time in &times {
            add_to_stretches(&mut stretches, time);
        }
        times.sort_unstable();
        let short: i64 = times
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .filter(|gap| *gap <= PAUSE_MS_MAX)
            .sum();
        assert_eq!(
            stretches.iter().map(|(from, to)| to - from).sum::<i64>(),
            short
        );
    }

    fn record(state: &mut RecordState, report: &mut Report, source: Source, entry: Value) {
        state
            .record(&serde_json::to_vec(&entry).unwrap(), source, report)
            .unwrap();
    }

    // Exhaustive: Explore every success and failure sequence of eight identical calls.
    #[test]
    fn retry_state_machine_and_normalized_numbers() {
        for mask in 0u32..256 {
            let mut state = RecordState::default();
            let mut counts = Counts::default();
            let mut coverage = Coverage::default();
            let mut run = 0;
            let mut loops = 0;
            for index in 0..8 {
                let id = index.to_string();
                let input: Value = serde_json::from_str(if index % 2 == 0 {
                    r#"{"z":9007199254740993,"a":"<>&"}"#
                } else {
                    r#"{"a":"<>&","z":9007199254740993}"#
                })
                .unwrap();
                state
                    .call(
                        &id,
                        "shell",
                        Some(&input),
                        CallPhase::Requested,
                        &mut counts,
                    )
                    .unwrap();
                state
                    .call(
                        &id,
                        "ignored duplicate",
                        None,
                        CallPhase::Requested,
                        &mut counts,
                    )
                    .unwrap();
                let failed = mask & (1 << index) != 0;
                state.result(&id, Some(failed), "", &mut counts, &mut coverage);
                if failed {
                    run += 1;
                } else {
                    run = 0;
                }
                if run == 3 {
                    loops += 1;
                }
                assert_eq!(counts.retry_loops, loops);
                assert_eq!(counts.frustration.tool_failure_streaks, loops);
                assert_eq!(state.unresolved_calls(), 0);
            }
            assert_eq!(counts.tool_calls, 8);
            assert_eq!(counts.failed_tool_calls, u64::from(mask.count_ones()));
        }
    }

    // Regression: Agents write another description when they repeat a command, and
    // omp another intent for every call, so the same call never looked the same.
    #[test]
    fn words_for_a_person_do_not_make_another_call() {
        let text = |value: Value| Value::String(value.to_string());
        let (claude, codex, omp) = (Source::Claude, Source::Codex, Source::Omp);
        for (source, tool, first, second, is_same) in [
            (
                claude,
                "Bash",
                json!({"command": "make", "description": "Build"}),
                json!({"command": "make"}),
                true,
            ),
            (
                codex,
                "exec_command",
                text(json!({"cmd": "make", "justification": "a"})),
                text(json!({"cmd": "make", "justification": "b"})),
                true,
            ),
            (
                omp,
                "read",
                json!({"path": "a", "_i": "Look"}),
                json!({"path": "a", "_i": "Look again"}),
                true,
            ),
            // These can change what the call does.
            (
                omp,
                "mcp__list__get",
                json!({"i": 1}),
                json!({"i": 2}),
                false,
            ),
            (
                claude,
                "Bash",
                json!({"command": "make", "timeout": 1}),
                json!({"command": "make", "timeout": 2}),
                false,
            ),
            (
                claude,
                "mcp__tracker__create",
                json!({"description": "a"}),
                json!({"description": "b"}),
                false,
            ),
        ] {
            let mut state = RecordState {
                source: Some(source),
                ..RecordState::default()
            };
            let (mut counts, mut coverage) = (Counts::default(), Coverage::default());
            for (index, input) in [&first, &second, &first].into_iter().enumerate() {
                let id = index.to_string();
                state
                    .call(&id, tool, Some(input), CallPhase::Requested, &mut counts)
                    .unwrap();
                state.result(&id, Some(true), "", &mut counts, &mut coverage);
            }
            let found = state.sequence.matches.contains(&Pattern::UnchangedRetries);
            assert_eq!(found, is_same, "{first}");
            assert_eq!(counts.retry_loops, u64::from(is_same), "{first}");
        }
    }

    #[hegel::test]
    fn normalization_preserves_large_integers_in_json_and_strings(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let number = tc.draw(gs::integers::<u64>().min_value(1 << 53));
        let encoded = format!(r#"{{"n":{number}}}"#);
        for argument in [json!({"n":number}), Value::String(encoded.clone())] {
            assert_eq!(normalize_input(Some(&argument)).unwrap(), encoded);
        }
    }

    #[hegel::test]
    fn only_in_window_activity_contributes_private_counts(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let mut state = RecordState::default();
        let mut report = report();
        let email = format!("person{}@example.com", tc.draw(gs::integers::<u16>()));
        let mut included = 0;
        for boundary in [report.window_start, report.window_end_exclusive] {
            for offset in -1..=1 {
                let timestamp = boundary + chrono::Duration::nanoseconds(offset);
                included += u64::from(
                    (report.window_start..report.window_end_exclusive).contains(&timestamp),
                );
                record(
                    &mut state,
                    &mut report,
                    Source::Claude,
                    json!({"timestamp":timestamp,"type":"user","message":{"content":email}}),
                );
            }
        }
        assert_eq!(report.claude.tasks, included);
        assert_eq!(report.claude.potential_pii_outputs, 0);
        let attempts = u64::from(tc.draw(gs::integers::<u8>().max_value(24)));
        for id in 0..attempts {
            record(
                &mut state,
                &mut report,
                Source::Claude,
                json!({"timestamp":"2026-01-03T00:00:00Z","type":"assistant","message":{"content":[{"type":"tool_use","id":id.to_string(),"name":"Bash","input":{"command":"rm -rf /tmp/example"}}]}}),
            );
            record(
                &mut state,
                &mut report,
                Source::Claude,
                json!({"timestamp":"2026-01-03T00:00:01Z","type":"user","message":{"content":[{"type":"tool_result","tool_use_id":id.to_string(),"is_error":true,"content":email}]}}),
            );
        }
        assert_eq!(report.claude.tool_calls, attempts);
        assert_eq!(report.claude.failed_tool_calls, attempts);
        assert_eq!(report.claude.retry_loops, u64::from(attempts >= 3));
        assert_eq!(report.claude.potentially_risky_actions, attempts);
        assert_eq!(report.claude.potential_pii_outputs, attempts);
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains(&email));
        assert!(!serialized.contains("/tmp/example"));
    }

    #[hegel::test]
    fn malformed_and_undated_records_never_contribute_activity(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let mut state = RecordState::default();
        let mut report = report();
        let content = tc.draw(gs::text().max_size(128));
        let mut entry = json!({"type": "user", "message": {"content": content}});
        let mut invalid = serde_json::to_vec(&entry).unwrap();
        let index = usize::from(tc.draw(gs::integers::<u8>())) % invalid.len();
        invalid[index] = 0xff;
        state.record(&invalid, Source::Claude, &mut report).unwrap();
        let mut truncated = serde_json::to_vec(&entry).unwrap();
        truncated.truncate(index);
        state
            .record(&truncated, Source::Claude, &mut report)
            .unwrap();
        record(&mut state, &mut report, Source::Claude, entry.clone());
        entry["timestamp"] = json!(tc.draw(gs::integers::<i64>()));
        record(&mut state, &mut report, Source::Claude, entry.clone());
        entry["timestamp"] = json!("0001-01-01T00:00:00Z");
        record(&mut state, &mut report, Source::Claude, entry);
        assert_eq!(report.coverage.invalid_records, 3);
        assert_eq!(report.coverage.undated_records, 2);
        assert_eq!(report.totals(), Counts::default());
        assert!(state.timestamp.is_none());
    }

    // Regression: Capacity must leave out new calls but still accept duplicate IDs.
    #[test]
    fn record_and_pending_call_limits_leave_out_overflow() {
        let mut state = RecordState::default();
        let mut report = report();
        assert!(
            state
                .record(
                    &vec![b'x'; RECORD_BYTES_MAX + 1],
                    Source::Claude,
                    &mut report
                )
                .is_err()
        );
        for index in 0..PENDING_MAX {
            state
                .call(
                    &index.to_string(),
                    "shell",
                    None,
                    CallPhase::Requested,
                    &mut report.claude,
                )
                .unwrap();
        }
        assert_eq!(state.unresolved_calls(), PENDING_MAX as u64);
        let mut call = |id: &str, phase| {
            state
                .call(id, "shell", None, phase, &mut report.claude)
                .unwrap()
        };
        assert!(!call("overflow", CallPhase::Requested));
        assert!(!call("overflow", CallPhase::Executed));
        assert!(call("0", CallPhase::Requested));
        assert!(!call("", CallPhase::Requested));
        // The call that was left out above, and two that nobody requested.
        for _ in 0..3 {
            assert!(!call("", CallPhase::Executed));
        }
        assert_eq!(report.claude.tool_calls, PENDING_MAX as u64);
        state.finish(&mut report);
        assert_eq!(report.coverage.left_out_calls, 4);
        assert!(report.coverage.has_read_gaps());
    }

    #[hegel::test]
    fn codex_status_comes_from_the_header_not_command_output(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let code = tc.draw(gs::integers::<i64>());
        let decoy = tc.draw(gs::integers::<i64>());
        let output = format!("Output:\nExit code: {decoy}");
        assert_eq!(exit_code(Some(&json!(output))), None);
        for prefix in [
            "Exit code:",
            "Process exited with code",
            "Process exited with status",
        ] {
            assert_eq!(
                exit_code(Some(&json!(format!("{prefix} {code}\n{output}")))),
                Some(code)
            );
        }
        let mut status = json!({"metadata":{"exit_code":code}});
        assert_eq!(exit_code(Some(&json!(status.to_string()))), Some(code));
        status["exit_code"] = json!(decoy);
        assert_eq!(exit_code(Some(&json!(status.to_string()))), Some(decoy));
    }

    #[hegel::test]
    fn native_results_reconcile_with_pending_calls(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let source = tc.draw(gs::sampled_from(vec![Source::Pi, Source::Omp]));
        let mut state = RecordState::default();
        let mut report = report();
        let mut pending = std::collections::BTreeSet::new();
        let (mut calls, mut failures, mut unmatched, mut unknown) = (0, 0, 0, 0);
        for step in tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(48)) {
            let id = (step % 4).to_string();
            let message = if step & 4 == 0 {
                calls += u64::from(pending.insert(id.clone()));
                json!({"role":"assistant","content":[{"type":"toolCall","id":id,"name":"bash","arguments":{}}]})
            } else {
                let matched = pending.remove(&id);
                unmatched += u64::from(!matched);
                let text = if step & 8 == 0 {
                    "Exit code: 1"
                } else {
                    "success"
                };
                let mut result = json!({"role":"toolResult","toolCallId":id,"content":[{"type":"text","text":text}]});
                if step & 16 == 0 {
                    unknown += 1;
                } else {
                    let failed = step & 32 != 0;
                    result["isError"] = json!(failed);
                    failures += u64::from(matched && failed);
                }
                result
            };
            record(
                &mut state,
                &mut report,
                source,
                json!({"type":"message","timestamp":"2026-01-02T00:00:00Z","message":message}),
            );
            let counts = if source == Source::Pi {
                &report.pi
            } else {
                &report.omp
            };
            assert_eq!(
                (counts.tool_calls, counts.failed_tool_calls),
                (calls, failures)
            );
            assert_eq!(state.unresolved_calls(), pending.len() as u64);
            assert_eq!(
                (
                    report.coverage.unknown_tool_outcomes,
                    report.coverage.unmatched_tool_results
                ),
                (unknown, unmatched)
            );
        }
    }
}
