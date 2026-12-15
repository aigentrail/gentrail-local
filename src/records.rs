use std::collections::HashMap;
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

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
    risky: bool,
}

#[derive(Default)]
pub(crate) struct RecordState {
    pending: HashMap<[u8; 32], PendingCall>,
    previous: [u8; 32],
    failures: u32,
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
    pub(crate) fn unresolved_calls(&self) -> u64 {
        self.pending.len() as u64
    }

    pub(crate) fn record(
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
            return Ok(());
        };
        let Some(timestamp) = entry.timestamp.filter(|date| {
            date.timestamp() != -62_135_596_800 || date.timestamp_subsec_nanos() != 0
        }) else {
            report.coverage.undated_records += 1;
            return Ok(());
        };
        if timestamp < report.window_start || timestamp >= report.window_end_exclusive {
            return Ok(());
        }
        let counts = match source {
            Source::Claude => &mut report.claude,
            Source::Codex => &mut report.codex,
            Source::Pi => &mut report.pi,
            Source::Omp => &mut report.omp,
            Source::Agy => &mut report.agy,
        };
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
                    count_output(Some(&content), counts)?;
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
                        self.result(
                            block.tool_use_id.as_deref().unwrap_or_default(),
                            block.is_error.unwrap_or(false),
                            counts,
                            &mut report.coverage,
                        );
                        count_output(block.content.as_ref(), counts)?;
                    }
                    _ => {}
                }
            }
            if has_prompt {
                counts.tasks += 1;
            }
            if entry.kind.as_deref() == Some("assistant") {
                count_output(Some(&content), counts)?;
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
                self.result(
                    payload.call_id.as_deref().unwrap_or_default(),
                    failed,
                    counts,
                    &mut report.coverage,
                );
                count_output(payload.output.as_ref(), counts)?;
            }
            Some("message") if payload.role.as_deref() == Some("assistant") => {
                count_output(payload.content.as_ref(), counts)?;
            }
            _ => {}
        }
        Ok(())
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
                count_output(message.content.as_ref(), counts)?;
            }
            Some("toolResult") => {
                let failed = match message.is_error {
                    Some(failed) => failed,
                    None => {
                        coverage.unknown_tool_outcomes += 1;
                        false
                    }
                };
                self.result(
                    message.tool_call_id.as_deref().unwrap_or_default(),
                    failed,
                    counts,
                    coverage,
                );
                count_output(message.content.as_ref(), counts)?;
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
        let risky = RISKY_COMMAND.is_match(&normalized);
        if let Some(previous) = self.pending.get(&key) {
            // Executed arguments may differ from the planner's proposal.
            debug_assert!(counts.potentially_risky_actions >= u64::from(previous.risky));
            counts.potentially_risky_actions -= u64::from(previous.risky);
        } else {
            counts.tool_calls += 1;
        }
        counts.potentially_risky_actions += u64::from(risky);
        self.pending.insert(
            key,
            PendingCall {
                signature: fingerprint.finalize().into(),
                risky,
            },
        );
        debug_assert!(self.pending.len() <= PENDING_MAX);
        Ok(())
    }

    pub(crate) fn result(
        &mut self,
        id: &str,
        failed: bool,
        counts: &mut Counts,
        coverage: &mut Coverage,
    ) {
        let key: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        let Some(pending) = self.pending.remove(&key) else {
            coverage.unmatched_tool_results += 1;
            self.failures = 0;
            return;
        };
        let signature = pending.signature;
        if !failed {
            self.failures = 0;
            return;
        }
        counts.failed_tool_calls += 1;
        if self.failures == 0 || signature != self.previous {
            self.failures = 0;
        }
        self.previous = signature;
        // Saturation prevents a very long run from wrapping and counting again.
        self.failures = self.failures.saturating_add(1);
        if self.failures == 3 {
            counts.retry_loops += 1;
        }
    }
}

// These are program invariants, not patterns supplied by a caller.
#[allow(clippy::expect_used)]
static RISKY_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)\b(rm\s+-[a-z]*[rf]|git\s+(reset\s+--hard|clean\s+-[a-z]*f)|chmod\s+(?:-R\s+)?777|mkfs\b|dd\s+if=|curl\b(?u:[^\n]*)\|\s*(?:sh|bash))")
        .expect("static risky command pattern")
});
#[allow(clippy::expect_used)]
static EXIT_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m-u)^(?:Process exited with code|Exit code:)\s*(-?[0-9]+)\s*$")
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
    if let Some(captures) = EXIT_CODE.captures(&text)
        && let Ok(code) = captures[1].parse::<i64>()
    {
        return (code != 0, true);
    }
    (false, false)
}

pub(crate) fn count_output(raw: Option<&Value>, counts: &mut Counts) -> Result<(), String> {
    if crate::pii::contains_pii(&output_text(raw))? {
        counts.potential_pii_outputs += 1;
    }
    Ok(())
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
                state.result(&id, failed, &mut counts, &mut coverage);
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
        let expected: Value =
            serde_json::from_str(include_str!("../tests/fixtures/scan.json")).unwrap();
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
