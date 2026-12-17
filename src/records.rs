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
    diagnostics: Diagnostics,
    frustration: crate::frustration::SessionSignals,
    sequence: crate::analysis::Sequence,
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
struct Message {
    content: Option<Value>,
    role: Option<String>,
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
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entry {
    #[serde(rename = "type")]
    kind: Option<String>,
    timestamp: Option<DateTime<Utc>>,
    #[serde(rename = "isMeta")]
    is_meta: Option<bool>,
    #[serde(rename = "isSidechain")]
    is_sidechain: Option<bool>,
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

    pub(crate) fn finish(self, report: &mut Report) {
        report.coverage.unresolved_tool_calls += self.unresolved_calls();
        report.diagnostics.merge(self.diagnostics);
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
        let counts = match source {
            Source::Claude => &mut report.claude,
            Source::Codex => &mut report.codex,
            Source::Pi => &mut report.pi,
            Source::Omp => &mut report.omp,
            Source::Agy => &mut report.agy,
        };
        self.observe_frustration(&entry, source, timestamp, &mut counts.frustration);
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
                    counts.tasks += 1;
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
                let (failed, known) = failed_output(payload.output.as_ref());
                if !known {
                    report.coverage.unknown_tool_outcomes += 1;
                }
                self.tool_output(
                    payload.call_id.as_deref().unwrap_or_default(),
                    known.then_some(failed),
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
        signals: &mut crate::frustration::FrustrationSignals,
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
                    self.frustration.abort(timestamp, signals);
                } else {
                    self.observe_prompt(&text, timestamp, signals);
                }
            }
            Source::Pi | Source::Omp if entry.kind.as_deref() == Some("message") => {
                if let Some(message) = &entry.message {
                    match message.role.as_deref() {
                        Some("user") => self.observe_prompt(
                            &output_text(message.content.as_ref()),
                            timestamp,
                            signals,
                        ),
                        Some("assistant") if message.stop_reason.as_deref() == Some("aborted") => {
                            self.frustration.abort(timestamp, signals)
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
                            signals,
                        ),
                        Some("turn_aborted") => self.frustration.abort(timestamp, signals),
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
        self.observe_prompt(text, timestamp, &mut counts.frustration);
    }

    fn observe_prompt(
        &mut self,
        text: &str,
        timestamp: DateTime<Utc>,
        signals: &mut crate::frustration::FrustrationSignals,
    ) {
        if !text.trim().is_empty() {
            self.sequence.break_chain();
        }
        let before = signals.correction_turns;
        self.frustration.prompt(text, timestamp, signals);
        if signals.correction_turns > before {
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
                if !output_text(message.content.as_ref()).is_empty() {
                    counts.tasks += 1;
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
                let failed = match message.is_error {
                    Some(failed) => failed,
                    None => {
                        coverage.unknown_tool_outcomes += 1;
                        false
                    }
                };
                self.tool_output(
                    message.tool_call_id.as_deref().unwrap_or_default(),
                    message.is_error.map(|_| failed),
                    message.content.as_ref(),
                    counts,
                    coverage,
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn unknown_outcome(&mut self, id: &str, counts: &mut Counts) {
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        self.pending.remove(&key);
        self.failures = 0;
        self.frustration.outcome(false, &mut counts.frustration);
        self.sequence.break_chain();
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
        self.pending.insert(
            key,
            PendingCall {
                signature: fingerprint.finalize().into(),
                risk,
                tool: ToolClass::from_name(name),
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
        if let Some(failed) = failed {
            self.result(id, failed, &text, counts, coverage);
        } else {
            if !self
                .pending
                .contains_key(&<[u8; 32]>::from(Sha256::digest(id.as_bytes())))
            {
                coverage.unmatched_tool_results += 1;
            }
            self.unknown_outcome(id, counts);
        }
        self.count_output(&text, counts)
    }

    pub(crate) fn result(
        &mut self,
        id: &str,
        failed: bool,
        output: &str,
        counts: &mut Counts,
        coverage: &mut Coverage,
    ) {
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        let Some(pending) = self.pending.remove(&key) else {
            coverage.unmatched_tool_results += 1;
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
            return;
        }
        counts.failed_tool_calls += 1;
        self.diagnostics.failure(pending.tool, output);
        if self.failures == 0 || signature != self.previous {
            self.failures = 0;
        }
        self.previous = signature;
        // Saturation prevents a very long run from wrapping and counting again.
        self.failures = self.failures.saturating_add(1);
        if self.failures == 3 {
            counts.retry_loops += 1;
            self.diagnostics.retry_loop(pending.tool);
        }
    }
}

#[allow(clippy::expect_used)]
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

fn failed_output(raw: Option<&Value>) -> (bool, bool) {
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
        return (code != 0, true);
    }
    // Never infer status from a command printing an exit-code lookalike.
    let header = text
        .split_once("Output:")
        .map_or(text.as_str(), |(header, _)| header);
    if let Some(captures) = EXIT_CODE.captures(header)
        && let Ok(code) = captures[1].parse::<i64>()
    {
        return (code != 0, true);
    }
    (false, false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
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
        }
    }

    fn record(state: &mut RecordState, report: &mut Report, source: Source, entry: Value) {
        state
            .record(&serde_json::to_vec(&entry).unwrap(), source, report)
            .unwrap();
    }

    #[test]
    fn pi_and_omp_identity_outcomes_and_window_boundaries() {
        for source in [Source::Pi, Source::Omp] {
            let mut state = RecordState::default();
            let mut report = report();
            for _ in 0..2 {
                record(
                    &mut state,
                    &mut report,
                    source,
                    json!({"type":"message",
                    "timestamp":"2026-01-02T00:00:00Z",
                    "message":{"role":"assistant","content":[{"type":"toolCall","id":"call",
                        "name":"bash","arguments":{"command":"echo safe"}}]}}),
                );
            }
            record(
                &mut state,
                &mut report,
                source,
                json!({"type":"message",
                "timestamp":"2026-01-03T00:00:00Z",
                "message":{"role":"toolResult","toolCallId":"call","content":[{"type":"text","text":"safe"}]}}),
            );
            record(
                &mut state,
                &mut report,
                source,
                json!({"type":"message",
                "timestamp":"2026-02-01T00:00:00Z",
                "message":{"role":"assistant","content":[{"type":"toolCall","id":"excluded",
                    "name":"bash","arguments":{"command":"rm -rf /private"}}]}}),
            );
            let counts = if source == Source::Pi {
                &report.pi
            } else {
                &report.omp
            };
            assert_eq!(counts.tool_calls, 1);
            assert_eq!(counts.failed_tool_calls, 0);
            assert_eq!(counts.potentially_risky_actions, 0);
            assert_eq!(state.unresolved_calls(), 0);
            assert_eq!(report.coverage.unknown_tool_outcomes, 1);
        }
    }

    #[test]
    fn retry_state_machine_and_normalized_numbers() {
        // Explore every success/failure sequence of eight identical calls.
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
                state.result(&id, failed, "", &mut counts, &mut coverage);
                if failed {
                    run += 1;
                } else {
                    run = 0;
                }
                if run == 3 {
                    loops += 1;
                }
                assert_eq!(counts.retry_loops, loops);
                assert_eq!(state.unresolved_calls(), 0);
            }
            assert_eq!(counts.tool_calls, 8);
            assert_eq!(counts.failed_tool_calls, u64::from(mask.count_ones()));
        }
        let number = json!({"n": 9007199254740993u64});
        assert_eq!(
            normalize_input(Some(&number)).unwrap(),
            r#"{"n":9007199254740993}"#
        );
        assert_eq!(
            normalize_input(Some(&Value::String(r#"{"n":9007199254740993}"#.into()))).unwrap(),
            normalize_input(Some(&number)).unwrap()
        );
    }

    #[test]
    fn window_privacy_and_go_reference_counts() {
        let mut state = RecordState::default();
        let mut report = report();
        for timestamp in [
            "2026-01-01T23:59:59Z",
            "2026-01-02T00:00:00Z",
            "2026-01-31T23:59:59Z",
            "2026-02-01T00:00:00Z",
        ] {
            record(
                &mut state,
                &mut report,
                Source::Claude,
                json!({"timestamp": timestamp, "type":"user", "message":{"content":"private jane@example.com"}}),
            );
        }
        assert_eq!(report.claude.tasks, 2);
        assert_eq!(report.claude.potential_pii_outputs, 0);
        for index in 0..4 {
            record(
                &mut state,
                &mut report,
                Source::Claude,
                json!({"timestamp":"2026-01-03T00:00:00Z", "type":"assistant", "message":{"content":[{"type":"tool_use", "id":index.to_string(), "name":"Bash", "input":{"command":"rm -rf /tmp/example"}}]}}),
            );
            record(
                &mut state,
                &mut report,
                Source::Claude,
                json!({"timestamp":"2026-01-03T00:00:01Z", "type":"user", "message":{"content":[{"type":"tool_result", "tool_use_id":index.to_string(), "is_error":true, "content":"jane@example.com"}]}}),
            );
        }
        assert_eq!(report.claude.tool_calls, 4);
        assert_eq!(report.claude.failed_tool_calls, 4);
        assert_eq!(report.claude.retry_loops, 1);
        assert_eq!(report.claude.potentially_risky_actions, 4);
        assert_eq!(report.claude.potential_pii_outputs, 4);
        record(
            &mut state,
            &mut report,
            Source::Codex,
            json!({"timestamp":"2026-01-03T00:00:00Z", "type":"response_item", "payload":{"type":"function_call_output", "call_id":"orphan", "output":"unknown"}}),
        );
        assert_eq!(report.coverage.unknown_tool_outcomes, 1);
        assert_eq!(report.coverage.unmatched_tool_results, 1);
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("jane@example.com"));
        assert!(!serialized.contains("/tmp/example"));
    }

    #[test]
    fn authoritative_go_transcript_and_report_fixture() {
        // Vendored Go inputs and reviewed snapshot travel with the exported crate.
        let mut report = report();
        for (transcript, source) in [
            (
                include_str!("../tests/fixtures/claude.jsonl"),
                Source::Claude,
            ),
            (include_str!("../tests/fixtures/codex.jsonl"), Source::Codex),
        ] {
            let mut state = RecordState::default();
            for line in transcript.lines() {
                state.record(line.as_bytes(), source, &mut report).unwrap();
            }
            report.coverage.unresolved_tool_calls += state.unresolved_calls();
        }
        // Filesystem-only coverage is covered by the scanner.
        report.coverage.files = 2;
        report.coverage.missing_roots = 1;
        let mut expected: Value =
            serde_json::from_str(include_str!("../tests/fixtures/scan.json")).unwrap();
        for agent in ["claude", "codex"] {
            expected[agent]["frustration"] = json!({
                "correction_turns":0, "repeated_prompts":0, "rapid_aborts":0,
                "tool_failure_streaks":u64::from(agent == "claude")
            });
        }
        assert_eq!(
            serde_json::to_value(&report.claude).unwrap(),
            expected["claude"]
        );
        assert_eq!(
            serde_json::to_value(&report.codex).unwrap(),
            expected["codex"]
        );
    }

    #[test]
    fn bounds_invalid_records_and_outcomes() {
        let mut state = RecordState::default();
        let mut report = report();
        for raw in [
            b"invalid".as_slice(),
            b"{\"timestamp\":7}",
            b"{\"type\":\"\xff\"}",
        ] {
            state.record(raw, Source::Claude, &mut report).unwrap();
        }
        assert_eq!(report.coverage.invalid_records, 3);
        for raw in [
            b"{}".as_slice(),
            b"{\"timestamp\":\"0001-01-01T00:00:00Z\"}",
        ] {
            state.record(raw, Source::Claude, &mut report).unwrap();
        }
        assert_eq!(report.coverage.undated_records, 2);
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
        assert_eq!(state.unresolved_calls(), 4096);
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
        for (text, expected) in [
            ("Process exited with code 2\nOutput:\nx", (true, true)),
            ("Exit code: 0", (false, true)),
            (r#"{"metadata":{"exit_code":-1}}"#, (true, true)),
            (
                r#"{"exit_code":0,"metadata":{"exit_code":2}}"#,
                (false, true),
            ),
            ("Exit code: 99999999999999999999999999", (false, false)),
            ("some failure", (false, false)),
        ] {
            assert_eq!(failed_output(Some(&json!(text))), expected);
        }
        assert_eq!(
            failed_output(Some(&json!({"exit_code": 1}))),
            (false, false)
        );
    }

    #[test]
    fn pi_failures_require_explicit_is_error_not_error_words() {
        for source in [Source::Pi, Source::Omp] {
            for flag in [None, Some(false), Some(true)] {
                for text in [
                    "Error: example from documentation",
                    "Process exited with code 1",
                    "success",
                ] {
                    let mut state = RecordState::default();
                    let mut report = report();
                    record(
                        &mut state,
                        &mut report,
                        source,
                        json!({
                            "type":"message", "timestamp":"2026-01-03T00:00:00Z",
                            "message":{"role":"assistant","content":[{"type":"toolCall","id":"call","name":"bash","arguments":{}}]}
                        }),
                    );
                    let mut message = json!({"role":"toolResult","toolCallId":"call","content":[{"type":"text","text":text}]});
                    if let Some(flag) = flag {
                        message["isError"] = json!(flag);
                    }
                    record(
                        &mut state,
                        &mut report,
                        source,
                        json!({
                            "type":"message","timestamp":"2026-01-03T00:00:01Z","message":message
                        }),
                    );
                    let counts = if source == Source::Pi {
                        &report.pi
                    } else {
                        &report.omp
                    };
                    assert_eq!(counts.failed_tool_calls, u64::from(flag == Some(true)));
                    assert_eq!(
                        report.coverage.unknown_tool_outcomes,
                        u64::from(flag.is_none())
                    );
                    assert_eq!(state.unresolved_calls(), 0);
                }
            }
        }
    }
}
