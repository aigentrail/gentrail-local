use std::collections::HashMap;
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::fix::{Diagnostics, RiskPattern, ToolClass};
use crate::report::{Counts, Coverage, Report, Source};

use crate::scan::RECORD_BYTES_MAX;
const PENDING_MAX: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallPhase {
    Requested,
    Executed,
}

struct PendingCall {
    signature: [u8; 32],
    risk: Option<RiskPattern>,
    tool: ToolClass,
    tool_name: String,
    history_index: Option<usize>,
    operation: crate::analysis::Operation,
    replay: [Option<(crate::test_rule::Tool, bool)>; 2],
    exact_test: Option<crate::test_rule::ExactTest>,
}

pub(crate) struct ScanDetector {
    pub client: crate::presidio::Client,
    pub window: std::ops::Range<DateTime<Utc>>,
    pub partial: std::rc::Rc<std::cell::Cell<bool>>,
}

#[derive(Default)]
pub(crate) struct RecordState {
    pub(crate) detector: Option<ScanDetector>,
    pub(crate) history: Option<Vec<crate::history::Event>>,
    source: Option<Source>,
    timestamp: Option<DateTime<Utc>>,
    history_risk_adjustment: i64,
    pending: HashMap<[u8; 32], PendingCall>,
    previous: [u8; 32],
    failures: u32,
    turn_calls: u32,
    turn_errors: u32,
    last_failed_tool: Option<String>,
    same_tool_failures: u32,
    diagnostics: Diagnostics,
    frustration: crate::frustration::SessionSignals,
    sequence: crate::analysis::Sequence,
    seen_prompts: std::collections::BTreeSet<String>,
    project_name: Option<String>,
    first_ts: Option<DateTime<Utc>>,
    last_ts: Option<DateTime<Utc>>,
    saw_sidechain: bool,
    session_metrics: crate::report::ProjectMetrics,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Block {
    #[serde(rename = "type")]
    kind: Option<String>,
    id: Option<String>,
    name: Option<String>,
    #[serde(deserialize_with = "present_value")]
    input: Option<Value>,
    tool_use_id: Option<String>,
    arguments: Option<Value>,
    is_error: Option<bool>,
    content: Option<Value>,
    text: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct UsageCost {
    total: Option<f64>,
}

fn is_frontier_model(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    lower.contains("opus")
        || lower.contains("o1")
        || lower.contains("o3-pro")
        || lower.contains("gpt-5-pro")
        || lower.contains("ultra")
}

fn is_routine_read_only_turn(content: &Option<Value>) -> bool {
    let Some(items) = content.as_ref().and_then(Value::as_array) else {
        return false;
    };
    let mut saw_tool = false;
    for item in items {
        let Some(kind) = item.get("type").and_then(Value::as_str) else {
            continue;
        };
        if kind != "tool_use" && kind != "toolCall" {
            continue;
        }
        saw_tool = true;
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let routine = matches!(
            name.as_str(),
            "read" | "read_file" | "glob" | "grep" | "find" | "search" | "ls" | "list_dir"
        );
        if !routine {
            return false;
        }
    }
    saw_tool
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Usage {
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
    cost: Option<UsageCost>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Message {
    content: Option<Value>,
    role: Option<String>,
    model: Option<String>,
    usage: Option<Usage>,
    #[serde(rename = "toolCallId")]
    tool_call_id: Option<String>,
    #[serde(rename = "isError")]
    is_error: Option<bool>,
    #[serde(rename = "stopReason")]
    stop_reason: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Payload {
    #[serde(rename = "type")]
    kind: Option<String>,
    role: Option<String>,
    name: Option<String>,
    call_id: Option<String>,
    #[serde(deserialize_with = "present_value")]
    arguments: Option<Value>,
    #[serde(deserialize_with = "present_value")]
    input: Option<Value>,
    #[serde(deserialize_with = "present_value")]
    action: Option<Value>,
    output: Option<Value>,
    content: Option<Value>,
    message: Option<String>,
    source: Option<Value>,
    parent_thread_id: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    #[serde(rename = "type")]
    kind: Option<String>,
    timestamp: Option<DateTime<Utc>>,
    cwd: Option<String>,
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
        alias = "parent_session_id"
    )]
    parent_session: Option<String>,
    #[serde(rename = "parentToolCallId", alias = "parent_tool_call_id")]
    parent_tool_call_id: Option<String>,
    message: Option<Message>,
    payload: Option<Payload>,
}

impl RecordState {
    pub(crate) fn count_output(&self, text: &str, counts: &mut Counts) -> Result<(), String> {
        // A local match already accounts for this output. Never send it twice.
        let mut detected = crate::pii::contains_pii(text)?;
        if !detected
            && !text.trim().is_empty()
            && let Some(detector) = &self.detector
        {
            if !self
                .timestamp
                .is_some_and(|time| detector.window.contains(&time))
            {
                detector.partial.set(true);
                return Ok(());
            }
            detected = !detector
                .client
                .detect(text)
                .map_err(|error| format!("Presidio scan incomplete: {error}"))?
                .is_empty();
        }
        counts.potential_pii_outputs += u64::from(detected);
        Ok(())
    }

    /// Stream-scan an arbitrarily large output payload for PII in fixed windows
    /// without allocating the full text in RAM.
    pub(crate) fn count_output_reader(
        &self,
        reader: &mut impl std::io::Read,
        presidio_preview: Option<&str>,
        counts: &mut Counts,
    ) -> Result<(), String> {
        let mut detected = crate::pii::contains_pii_reader(reader)?;
        if !detected
            && let Some(detector) = &self.detector
            && let Some(text) = presidio_preview
            && !text.trim().is_empty()
        {
            if !self
                .timestamp
                .is_some_and(|time| detector.window.contains(&time))
            {
                detector.partial.set(true);
                return Ok(());
            }
            detected = !detector
                .client
                .detect(text)
                .map_err(|error| format!("Presidio scan incomplete: {error}"))?
                .is_empty();
        }
        counts.potential_pii_outputs += u64::from(detected);
        Ok(())
    }

    pub(crate) fn mark_subagent(&mut self) {
        self.saw_sidechain = true;
    }

    pub(crate) fn finish(mut self, report: &mut Report) {
        report.coverage.unresolved_tool_calls += self.unresolved_calls();
        report.diagnostics.merge(self.diagnostics);
        if self.session_metrics.tool_calls > 0
            || self.session_metrics.input_tokens > 0
            || self.session_metrics.output_tokens > 0
        {
            self.session_metrics.sessions = 1;
            if self.saw_sidechain {
                self.session_metrics.sub_agents = self.session_metrics.sub_agents.max(1);
            }
            if let (Some(first), Some(last)) = (self.first_ts, self.last_ts) {
                let elapsed = (last - first).num_milliseconds().max(0) as u64;
                // Cap single-session wall span at 24h so resumed week-old logs don't skew totals.
                self.session_metrics.duration_ms = elapsed.min(86_400_000);
            }
            let name = self.project_name.unwrap_or_else(|| "other".to_owned());
            report
                .projects
                .entry(name)
                .or_default()
                .merge(&self.session_metrics);
        }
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
            let mut event = crate::history::Event::delta(timestamp, &before, after);
            event.diagnostics = std::mem::take(&mut self.diagnostics);
            event.patterns = std::mem::take(&mut self.sequence.matches);
            self.history_risk_adjustment = 0;
            if event.counts != Counts::default() || !event.patterns.is_empty() {
                if events.len() == crate::history::EVENTS_MAX {
                    return Err("local history event limit exceeded".into());
                }
                events.push(event);
            }
        } else {
            self.sequence.matches.clear();
        }
        Ok(())
    }

    pub(crate) fn set_timestamp(&mut self, timestamp: DateTime<Utc>) {
        self.timestamp = Some(timestamp);
    }

    pub(crate) fn record(
        &mut self,
        raw: &[u8],
        source: Source,
        report: &mut Report,
    ) -> Result<(), String> {
        self.source = Some(source);
        self.timestamp = None;
        let before = report.totals();
        self.record_inner(raw, source, report)?;
        self.capture(&before, &report.totals())
    }

    fn record_inner(
        &mut self,
        raw: &[u8],
        source: Source,
        report: &mut Report,
    ) -> Result<(), String> {
        if raw.len() > RECORD_BYTES_MAX {
            return Err("local record size limit exceeded".into());
        }
        // serde_json otherwise replaces malformed UTF-8 inside JSON strings.
        let entry = std::str::from_utf8(raw)
            .ok()
            .and_then(|text| serde_json::from_str::<Option<Entry>>(text).ok())
            .map(Option::unwrap_or_default);
        let Some(entry) = entry else {
            report.coverage.invalid_records += 1;
            self.frustration = Default::default();
            self.sequence.break_chain();
            return Ok(());
        };
        let Some(timestamp) = entry.timestamp.filter(|date| {
            date.timestamp() != -62_135_596_800 || date.timestamp_subsec_nanos() != 0
        }) else {
            report.coverage.undated_records += 1;
            self.frustration = Default::default();
            self.sequence.break_chain();
            return Ok(());
        };
        self.timestamp = Some(timestamp);
        if timestamp < report.window_start || timestamp >= report.window_end_exclusive {
            self.frustration = Default::default();
            self.sequence.break_chain();
            return Ok(());
        }
        if self.first_ts.is_none_or(|t| timestamp < t) {
            self.first_ts = Some(timestamp);
        }
        if self.last_ts.is_none_or(|t| timestamp > t) {
            self.last_ts = Some(timestamp);
        }
        if self.project_name.is_none()
            && let Some(cwd) = entry.cwd.as_deref()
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
            || (entry.kind.as_deref() == Some("session_meta")
                && entry.payload.as_ref().is_some_and(|p| {
                    p.parent_thread_id
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
                        || p.source.as_ref().is_some_and(|src| {
                            src.as_str() == Some("subagent") || src.get("subagent").is_some()
                        })
                }))
        {
            self.saw_sidechain = true;
        }
        if let Some(msg) = &entry.message {
            if let Some(model) = msg
                .model
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                && self.session_metrics.models.len() < 8
            {
                self.session_metrics
                    .models
                    .insert(model.chars().take(48).collect());
            }
            if let Some(usage) = &msg.usage {
                let input = usage.input.or(usage.input_tokens).unwrap_or(0);
                let output = usage.output.or(usage.output_tokens).unwrap_or(0);
                let cache = usage
                    .cache_read
                    .or(usage.cache_read_input_tokens)
                    .unwrap_or(0);
                let cache_write = usage
                    .cache_write
                    .or(usage.cache_creation_input_tokens)
                    .unwrap_or(0);
                self.session_metrics.input_tokens =
                    self.session_metrics.input_tokens.saturating_add(input);
                self.session_metrics.output_tokens =
                    self.session_metrics.output_tokens.saturating_add(output);
                self.session_metrics.cache_read_tokens =
                    self.session_metrics.cache_read_tokens.saturating_add(cache);
                self.session_metrics.cache_write_tokens = self
                    .session_metrics
                    .cache_write_tokens
                    .saturating_add(cache_write);
                let micros = usage
                    .cost
                    .as_ref()
                    .and_then(|c| c.total)
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .map(|usd| (usd * 1_000_000.0).round() as u64)
                    .unwrap_or_else(|| {
                        crate::model_prices::estimate_cost_micros(
                            msg.model.as_deref(),
                            input,
                            output,
                            cache,
                            cache_write,
                        )
                    });
                self.session_metrics.estimated_cost_micros = self
                    .session_metrics
                    .estimated_cost_micros
                    .saturating_add(micros);
                if let Some(model) = msg.model.as_deref()
                    && is_frontier_model(model)
                    && is_routine_read_only_turn(&msg.content)
                {
                    self.session_metrics.frontier_routine_turns = self
                        .session_metrics
                        .frontier_routine_turns
                        .saturating_add(1);
                    self.session_metrics.frontier_routine_cost_micros = self
                        .session_metrics
                        .frontier_routine_cost_micros
                        .saturating_add(micros);
                }
            }
        }
        let counts = match source {
            Source::Claude => &mut report.claude,
            Source::Codex => &mut report.codex,
            Source::Pi => &mut report.pi,
            Source::Omp => &mut report.omp,
            Source::Agy => &mut report.agy,
        };
        self.observe_frustration(&entry, source, timestamp, counts);
        if matches!(source, Source::Pi | Source::Omp) {
            if entry.kind.as_deref() == Some("message")
                && let Some(message) = entry.message
            {
                self.pi_message(message, counts, &mut report.coverage)?;
            }
            return Ok(());
        }
        if matches!(source, Source::Agy) {
            return Err("Antigravity records require the conversation adapter".into());
        }
        if matches!(source, Source::Claude) {
            let Some(content) = entry.message.and_then(|message| message.content) else {
                return Ok(());
            };
            let prompt = entry.kind.as_deref() == Some("user")
                && !entry.is_meta.unwrap_or(false)
                && !entry.is_sidechain.unwrap_or(false);
            if content.is_string() {
                if prompt {
                    let text = content.as_str().unwrap_or_default();
                    if crate::frustration::is_internal_advisor_message(text) {
                        counts.internal_advisor_messages += 1;
                    } else {
                        counts.tasks += 1;
                    }
                }
                if entry.kind.as_deref() == Some("assistant") {
                    self.count_output(&output_text(Some(&content)), counts)?;
                }
                return Ok(());
            }
            let Ok(blocks) = serde_json::from_value::<Vec<Option<Block>>>(content.clone()) else {
                report.coverage.invalid_records += 1;
                return Ok(());
            };
            let mut has_prompt = false;
            for block in blocks.into_iter().flatten() {
                match block.kind.as_deref() {
                    Some("text") if prompt => has_prompt = true,
                    Some("tool_use") if entry.kind.as_deref() == Some("assistant") => {
                        self.call(
                            block.id.as_deref().unwrap_or_default(),
                            block.name.as_deref().unwrap_or_default(),
                            block.input.as_ref(),
                            CallPhase::Requested,
                            counts,
                        )?;
                    }
                    Some("tool_result") if entry.kind.as_deref() == Some("user") => {
                        self.tool_output(
                            block.tool_use_id.as_deref().unwrap_or_default(),
                            Some(block.is_error.unwrap_or(false)),
                            block.content.as_ref(),
                            counts,
                            &mut report.coverage,
                        )?;
                    }
                    _ => {}
                }
            }
            if has_prompt {
                counts.tasks += 1;
            }
            if entry.kind.as_deref() == Some("assistant") {
                self.count_output(&output_text(Some(&content)), counts)?;
            }
            return Ok(());
        }
        let payload = entry.payload.unwrap_or_default();
        if entry.kind.as_deref() == Some("event_msg")
            && payload.kind.as_deref() == Some("user_message")
        {
            counts.tasks += 1;
            return Ok(());
        }
        if entry.kind.as_deref() != Some("response_item") {
            return Ok(());
        }
        match payload.kind.as_deref() {
            Some(kind @ ("function_call" | "custom_tool_call" | "local_shell_call")) => {
                let input = match kind {
                    "custom_tool_call" => payload.input.as_ref().or(payload.action.as_ref()),
                    "local_shell_call" => payload.action.as_ref(),
                    _ => payload.arguments.as_ref(),
                };
                let name = payload.name.as_deref().filter(|name| !name.is_empty());
                self.call(
                    payload.call_id.as_deref().unwrap_or_default(),
                    name.unwrap_or(if kind == "function_call" { "" } else { kind }),
                    input,
                    CallPhase::Requested,
                    counts,
                )?;
            }
            Some("function_call_output" | "custom_tool_call_output") => {
                self.tool_output(
                    payload.call_id.as_deref().unwrap_or_default(),
                    exit_code(payload.output.as_ref()).map(|code| code != 0),
                    payload.output.as_ref(),
                    counts,
                    &mut report.coverage,
                )?;
            }
            Some("message") if payload.role.as_deref() == Some("assistant") => {
                self.count_output(&output_text(payload.content.as_ref()), counts)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn observe_frustration(
        &mut self,
        entry: &Entry,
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
                let text = output_text(
                    entry
                        .message
                        .as_ref()
                        .and_then(|message| message.content.as_ref()),
                );
                if matches!(
                    text.trim(),
                    "[Request interrupted by user]" | "[Request interrupted by user for tool use]"
                ) {
                    self.frustration.abort(timestamp, &mut counts.frustration);
                } else {
                    self.observe_prompt(&text, timestamp, counts);
                }
            }
            Source::Pi | Source::Omp if entry.kind.as_deref() == Some("message") => {
                if let Some(message) = &entry.message {
                    match message.role.as_deref() {
                        Some("user") => self.observe_prompt(
                            &output_text(message.content.as_ref()),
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
                if let Some(payload) = &entry.payload {
                    match payload.kind.as_deref() {
                        Some("user_message") => self.observe_prompt(
                            payload.message.as_deref().unwrap_or_default(),
                            timestamp,
                            counts,
                        ),
                        Some("turn_aborted") => {
                            self.frustration.abort(timestamp, &mut counts.frustration)
                        }
                        _ => {}
                    }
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
        self.observe_prompt(text, timestamp, counts);
    }

    fn observe_prompt(&mut self, text: &str, timestamp: DateTime<Utc>, counts: &mut Counts) {
        if !text.trim().is_empty() {
            self.sequence.break_chain();
            self.turn_calls = 0;
            self.turn_errors = 0;
            self.last_failed_tool = None;
            self.same_tool_failures = 0;
        }
        if crate::frustration::is_internal_advisor_message(text) {
            return;
        }
        if let Some(sig) = normalize_prompt_signature(text)
            && self.seen_prompts.len() < 64
            && self.seen_prompts.insert(sig.clone())
            && (counts.recurring_prompts.len() < crate::report::RECURRING_PROMPTS_MAX
                || counts.recurring_prompts.contains_key(&sig))
        {
            *counts.recurring_prompts.entry(sig).or_default() += 1;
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
        counts: &mut Counts,
        coverage: &mut Coverage,
    ) -> Result<(), String> {
        match message.role.as_deref() {
            Some("user") => {
                let text = output_text(message.content.as_ref());
                if !text.is_empty() {
                    if crate::frustration::is_internal_advisor_message(&text) {
                        counts.internal_advisor_messages += 1;
                    } else {
                        counts.tasks += 1;
                    }
                }
            }
            Some("assistant") => {
                if let Some(Value::Array(content)) = &message.content {
                    let blocks: Vec<Block> =
                        match serde_json::from_value(Value::Array(content.clone())) {
                            Ok(blocks) => blocks,
                            Err(_) => {
                                coverage.invalid_records += 1;
                                return Ok(());
                            }
                        };
                    for block in blocks {
                        if block.kind.as_deref() == Some("toolCall") {
                            self.call(
                                block.id.as_deref().unwrap_or_default(),
                                block.name.as_deref().unwrap_or_default(),
                                block.arguments.as_ref(),
                                CallPhase::Requested,
                                counts,
                            )?;
                        }
                    }
                }
                self.count_output(&output_text(message.content.as_ref()), counts)?;
            }
            Some("toolResult") => {
                self.tool_output(
                    message.tool_call_id.as_deref().unwrap_or_default(),
                    message.is_error,
                    message.content.as_ref(),
                    counts,
                    coverage,
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn call(
        &mut self,
        id: &str,
        name: &str,
        input: Option<&Value>,
        phase: CallPhase,
        counts: &mut Counts,
    ) -> Result<(), String> {
        if id.is_empty() || name.is_empty() {
            return Err("missing tool identity".into());
        }
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        if phase == CallPhase::Requested && self.pending.contains_key(&key) {
            return Ok(());
        }
        if !self.pending.contains_key(&key) && self.pending.len() >= PENDING_MAX {
            return Err("too many unresolved tool calls".into());
        }
        let normalized = normalize_input(input)?;
        let mut fingerprint = Sha256::new();
        fingerprint.update(name.as_bytes());
        fingerprint.update([0]);
        fingerprint.update(normalized.as_bytes());
        let risk = RiskPattern::detect(&normalized);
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
            diagnostics = &mut event.diagnostics;
            let adjustment = i64::from(risk.is_some()) - i64::from(previous.risk.is_some());
            event.counts.potentially_risky_actions = event
                .counts
                .potentially_risky_actions
                .checked_add_signed(adjustment)
                .ok_or("invalid local history risk correction")?;
            self.history_risk_adjustment += adjustment;
        }
        if let Some(previous) = self.pending.get(&key) {
            // Executed arguments may differ from the planner's proposal.
            debug_assert!(counts.potentially_risky_actions >= u64::from(previous.risk.is_some()));
            counts.potentially_risky_actions -= u64::from(previous.risk.is_some());
            diagnostics.risk_remove(previous.risk);
        } else {
            counts.tool_calls += 1;
        }
        counts.potentially_risky_actions += u64::from(risk.is_some());
        diagnostics.risk_add(risk);
        let operation = crate::analysis::Operation::detect(ToolClass::from_name(name), input);
        use crate::test_rule::{self, Tool};
        let tool = Tool::for_call(self.source, name);
        let exact_test = test_rule::ExactTest::detect(operation, input);
        let replay = [
            tool.map(|tool| (tool, test_rule::direct(operation))),
            (tool == Some(Tool::Pi)).then(|| (Tool::PiPython, test_rule::python3(input))),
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
        if let Some(val) = input
            && let Ok(serialized) = serde_json::to_string(val)
        {
            if crate::pii::contains_pii(&serialized).unwrap_or(false) {
                counts.tool_call_pii_inputs += 1;
            }
            if crate::pii::has_combined_signal(&serialized) {
                counts.combined_pii_signals += 1;
            }
        }
        self.session_metrics.tool_calls = self.session_metrics.tool_calls.saturating_add(1);
        if matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "task" | "invoke_subagent" | "subagent" | "agent" | "spawn_agent" | "swarm"
        ) {
            self.session_metrics.sub_agents = self.session_metrics.sub_agents.saturating_add(1);
        }
        let raw_tool: String = name.trim().chars().take(32).collect();
        let tool_name = sanitize_tool_name(&raw_tool, crate::fix::ToolClass::from_name(name));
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
        self.pending.insert(
            key,
            PendingCall {
                signature: fingerprint.finalize().into(),
                risk,
                tool: ToolClass::from_name(name),
                tool_name,
                history_index,
                operation,
                replay,
                exact_test,
            },
        );
        debug_assert!(self.pending.len() <= PENDING_MAX);
        Ok(())
    }

    fn tool_output(
        &mut self,
        id: &str,
        failed: Option<bool>,
        raw: Option<&Value>,
        counts: &mut Counts,
        coverage: &mut Coverage,
    ) -> Result<(), String> {
        let text = output_text(raw);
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
                let diagnostics = call
                    .history_index
                    .and_then(|i| self.history.as_mut()?.get_mut(i))
                    .map_or(&mut self.diagnostics, |event| &mut event.diagnostics);
                let row = &mut diagnostics.replay[tool as usize];
                if let Some(test) = call.exact_test {
                    let counts = &mut row.exact[test as usize];
                    counts.failed += u64::from(failed);
                    counts.passed += u64::from(!failed);
                }
                if failed {
                    row.failed += 1;
                    if tool == crate::test_rule::Tool::PiPython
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
        self.result(id, failed, &text, counts, coverage);
        self.count_output(&text, counts)
    }

    pub(crate) fn result(
        &mut self,
        id: &str,
        failed: Option<bool>,
        output: &str,
        counts: &mut Counts,
        coverage: &mut Coverage,
    ) {
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        let pending = self.pending.remove(&key);
        // A result can be both unmatched and missing a status. Neither is a success.
        coverage.unmatched_tool_results += u64::from(pending.is_none());
        coverage.unknown_tool_outcomes += u64::from(failed.is_none());
        let (Some(pending), Some(failed)) = (pending, failed) else {
            self.sequence.break_chain();
            self.frustration.outcome(false, &mut counts.frustration);
            self.failures = 0;
            return;
        };
        let signature = pending.signature;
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
        if !failed {
            self.failures = 0;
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
            let key = (tool_label.clone(), sig);
            if counts.error_signatures.len() < crate::report::ERROR_SIGNATURE_MAX
                || counts.error_signatures.contains_key(&key)
            {
                *counts.error_signatures.entry(key).or_default() += 1;
            }
        }
        if let Some(snippet) = normalize_error_signature(output) {
            let mut ring =
                crate::structures::RingBuffer::with_capacity(crate::report::SAMPLED_EVIDENCE_MAX);
            for item in counts.sampled_evidence.drain(..) {
                ring.push(item);
            }
            ring.push(crate::report::EvidenceSample {
                category: category.to_owned(),
                tool: tool_label,
                snippet,
            });
            counts.sampled_evidence = ring.into_vec();
        }
        self.turn_errors = self.turn_errors.saturating_add(1);
        if self.turn_errors == 1 {
            counts.turns_with_errors += 1;
        } else if self.turn_errors == 3 {
            counts.turns_with_three_plus_errors += 1;
        }
        self.diagnostics.failure(pending.tool, output);
        if self.failures == 0 || signature != self.previous {
            self.failures = 0;
        }
        self.previous = signature;
        // Saturation prevents a very long run from wrapping and counting again.
        self.failures = self.failures.saturating_add(1);
        if self.failures == 3 {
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
            if self.same_tool_failures == 3 && self.failures < 3 {
                counts.repeated_tool_approaches += 1;
            }
        }
    }
}

#[expect(clippy::expect_used, reason = "static regex")]
static EXIT_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m-u)^(?:Process exited with code|Process exited with status|Exit code:)[ \t]*(-?[0-9]+)[ \t\r]*$")
        .expect("static exit status pattern")
});

fn present_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

fn normalize_input(input: Option<&Value>) -> Result<String, String> {
    let Some(input) = input else {
        return Ok(String::new());
    };
    let decoded;
    let value = if let Value::String(text) = input {
        match serde_json::from_str::<Value>(text) {
            Ok(value) => {
                decoded = value;
                &decoded
            }
            Err(_) => return Ok(text.clone()),
        }
    } else {
        input
    };
    // serde_json's default map is key-sorted. Go's encoder also HTML-escapes.
    serde_json::to_string(value)
        .map(|text| {
            text.replace('&', "\\u0026")
                .replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029")
        })
        .map_err(|_| "cannot normalize tool input".into())
}

fn output_text(raw: Option<&Value>) -> String {
    match raw {
        Some(Value::String(text)) => text.clone(),
        Some(value @ Value::Array(_)) => {
            let Ok(blocks) = serde_json::from_value::<Vec<Option<Block>>>(value.clone()) else {
                return String::new();
            };
            let mut text = String::new();
            for block in blocks.into_iter().flatten() {
                if matches!(block.kind.as_deref(), Some("text" | "output_text")) {
                    text.push_str(block.text.as_deref().unwrap_or_default());
                    text.push('\n');
                }
            }
            text
        }
        _ => String::new(),
    }
}

pub(crate) fn exit_code(raw: Option<&Value>) -> Option<i64> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct ExitStatus {
        exit_code: Option<i64>,
        metadata: Option<Metadata>,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Metadata {
        exit_code: Option<i64>,
    }
    let text = output_text(raw);
    if let Ok(status) = serde_json::from_str::<Option<ExitStatus>>(&text)
        && let Some(code) = status.and_then(|status| {
            status
                .exit_code
                .or(status.metadata.and_then(|metadata| metadata.exit_code))
        })
    {
        return Some(code);
    }
    // Never infer status from a command printing an exit-code lookalike.
    let header = text
        .split_once("Output:")
        .map_or(text.as_str(), |(header, _)| header);
    EXIT_CODE.captures(header)?[1].parse().ok()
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

fn sanitize_tool_name(name: &str, class: crate::fix::ToolClass) -> String {
    if name.is_empty() || name.len() > 32 || is_opaque_token(name) {
        class.name().to_owned()
    } else {
        name.to_owned()
    }
}

fn is_opaque_token(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
    if trimmed.len() < 16 {
        return false;
    }
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
    let has_sep = trimmed.bytes().any(|b| b == b'-' || b == b'_');
    has_alpha && (has_digit || has_sep)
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
            diagnostics: crate::fix::Diagnostics::default(),
            projects: Default::default(),
        }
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

    // Regression: Capacity must reject new calls but still accept duplicate IDs.
    #[test]
    fn record_and_pending_call_limits_reject_overflow() {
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
        assert!(
            state
                .call(
                    "overflow",
                    "shell",
                    None,
                    CallPhase::Requested,
                    &mut report.claude
                )
                .is_err()
        );
        state
            .call("0", "shell", None, CallPhase::Requested, &mut report.claude)
            .unwrap();
        assert!(
            state
                .call("", "shell", None, CallPhase::Requested, &mut report.claude)
                .is_err()
        );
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
