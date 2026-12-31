//! Pure adapters for complete native Antigravity Step records, not chat envelopes.
use crate::agy_proto as proto;

use chrono::{DateTime, Utc};
use prost::Message;
use serde::Deserialize;
use serde_json::Value;

use crate::agy_proto_stream::{
    BlobSliceReader, BlobSource, ByteRange, StreamBody, StreamCommandOutput, StreamRunCommand,
    StreamStep, StreamToolCall, decode_step_stream, read_range_exact_bytes, read_range_prefix_utf8,
};
use crate::agy_usage::{Generations, UsageRow, step_ns, stream_timestamp};
use crate::pii::RECORD_BYTES_MAX;
use crate::records::{CallPhase, RecordState};
use crate::report::{Counts, Report};
use crate::risk::SentKinds;
use proto::{Body, Step};
use std::io::Read as _;

#[cfg(test)]
pub(crate) fn record_proto(
    raw: &[u8],
    state: &mut RecordState,
    report: &mut Report,
) -> Result<(), String> {
    check_size(raw)?;
    match decode_step_stream(raw, true) {
        Ok(step) => record_stream_step(raw, step, state, report),
        Err(_) => {
            report.coverage.invalid_records += 1;
            Ok(())
        }
    }
}

pub(crate) fn record_json(
    raw: &[u8],
    state: &mut RecordState,
    report: &mut Report,
) -> Result<(), String> {
    check_size(raw)?;
    // Keep serde_json's default recursion bound and reject lossy UTF-8 decoding.
    let Some(step) = decode_step_json(raw) else {
        report.coverage.invalid_records += 1;
        return Ok(());
    };
    let wire = step.encode_to_vec();
    match decode_step_stream(wire.as_slice(), true) {
        Ok(step) => record_stream_step(wire.as_slice(), step, state, report),
        Err(_) => {
            report.coverage.invalid_records += 1;
            Ok(())
        }
    }
}

fn check_size(raw: &[u8]) -> Result<(), String> {
    if raw.len() > RECORD_BYTES_MAX {
        return Err("Antigravity record size limit exceeded".into());
    }
    Ok(())
}

/// Process a streamed protobuf `Step` directly from a `BlobSource` without
/// allocating large outputs, prompts, or unknown fields in RAM.
pub(crate) fn record_stream_step<S: BlobSource + ?Sized>(
    source: &S,
    step: StreamStep,
    state: &mut RecordState,
    report: &mut Report,
) -> Result<(), String> {
    let before = crate::records::event_totals(report);
    record_stream_inner(source, step, state, report)?;
    state.capture(&before, &crate::records::event_totals(report))
}

fn stream_command_output(output: Option<&StreamCommandOutput>) -> Option<ByteRange> {
    output.and_then(|output| {
        if !output.full.is_empty() {
            Some(output.full)
        } else if !output.truncated.is_empty() {
            Some(output.truncated)
        } else {
            None
        }
    })
}

/// The texts that make up a command's whole output. `None` if its size is unknown:
/// nothing was recorded, or a cut-off copy was. Then the history doesn't say how
/// much is missing or which copy the model got.
///
/// `outputs` are the whole and the cut-off text of the combined output, its
/// snapshot, stdout and stderr. `streams` are stdout and stderr in older steps.
fn whole_output(
    outputs: [Option<(ByteRange, ByteRange)>; 4],
    streams: [ByteRange; 2],
) -> Option<Vec<ByteRange>> {
    if outputs.iter().flatten().any(|(_, cut)| !cut.is_empty()) {
        return None;
    }
    let whole = |output: Option<(ByteRange, ByteRange)>| {
        output
            .map(|(whole, _)| whole)
            .filter(|text| !text.is_empty())
    };
    let [combined, snapshot, stdout, stderr] = outputs;
    if let Some(text) = whole(combined).or_else(|| whole(snapshot)) {
        return Some(vec![text]);
    }
    let [older_stdout, older_stderr] = streams;
    let mut texts = vec![
        whole(stdout).unwrap_or(older_stdout),
        whole(stderr).unwrap_or(older_stderr),
    ];
    texts.retain(|text| !text.is_empty());
    (!texts.is_empty() || outputs.iter().any(Option::is_some)).then_some(texts)
}

fn stream_command_characters<S: BlobSource + ?Sized>(
    source: &S,
    body: &StreamRunCommand,
) -> Option<u64> {
    let copies = |output: &Option<StreamCommandOutput>| {
        output
            .as_ref()
            .map(|output| (output.full, output.truncated))
    };
    let texts = whole_output(
        [
            copies(&body.combined_output),
            copies(&body.combined_output_snapshot),
            copies(&body.stdout_output),
            copies(&body.stderr_output),
        ],
        [body.stdout, body.stderr],
    )?;
    stream_characters(source, texts)
}

/// Counts the characters of UTF-8 text without holding it in memory.
fn stream_characters<S: BlobSource + ?Sized>(source: &S, texts: Vec<ByteRange>) -> Option<u64> {
    let mut buffer = [0_u8; 8192];
    let mut characters = 0;
    for text in texts {
        let mut reader = BlobSliceReader::new(source, text);
        loop {
            let read = reader.read(&mut buffer).ok()?;
            if read == 0 {
                break;
            }
            let starts = buffer[..read].iter().filter(|byte| **byte & 0xC0 != 0x80);
            characters += starts.count() as u64;
        }
    }
    Some(characters)
}

fn count_stream_range<S: BlobSource + ?Sized>(
    source: &S,
    range: ByteRange,
    state: &mut RecordState,
    counts: &mut Counts,
    invalid: &mut u64,
) -> Result<(), String> {
    let presidio_preview = if state.detector.is_some() && !range.is_empty() {
        read_range_prefix_utf8(source, range, crate::pii::TEXT_BYTES_MAX).ok()
    } else {
        None
    };
    let mut reader = BlobSliceReader::new(source, range);
    let readable = state.count_output_reader(&mut reader, presidio_preview.as_deref(), counts)?;
    *invalid += u64::from(!readable);
    Ok(())
}

/// Counts a call. Returns whether the totals have it. A call with arguments that
/// can't be read counts, and `invalid` too.
fn record_stream_call<S: BlobSource + ?Sized>(
    source: &S,
    call: &StreamToolCall,
    state: &mut RecordState,
    counts: &mut Counts,
    invalid: &mut u64,
    phase: CallPhase,
) -> Result<bool, String> {
    let mut readable = !call.has_invalid_json;
    let input = if call.arguments_range.is_empty() || !readable {
        None
    } else if call.arguments_range.len() <= RECORD_BYTES_MAX as u64 {
        let input = read_range_exact_bytes(source, call.arguments_range)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        readable = input.is_some();
        input
    } else {
        // Stream-parse massive tool argument JSON (> 16 MiB) skipping content keys.
        Some(crate::pii::sanitize_tool_args_from_reader(
            "agy",
            BlobSliceReader::new(source, call.arguments_range),
        ))
    };
    if !readable {
        *invalid += 1;
        // The arguments of the proposal say more than none.
        if state.is_open(&call.id) {
            return Ok(true);
        }
    }
    state.call(&call.id, &call.name, input.as_ref(), phase, counts)
}

fn record_stream_inner<S: BlobSource + ?Sized>(
    source: &S,
    step: StreamStep,
    state: &mut RecordState,
    report: &mut Report,
) -> Result<(), String> {
    let Some(created) = step
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.created_at.as_ref())
    else {
        report.coverage.undated_records += 1;
        return Ok(());
    };
    let Some(timestamp) = stream_timestamp(created) else {
        report.coverage.invalid_records += 1;
        return Ok(());
    };
    state.set_timestamp(timestamp);
    if state.is_copy {
        for (call, asks) in stream_calls(&step) {
            state.follow_copied_call(call, asks);
            if !asks {
                state.end_call(call, stream_outcome(&step) == Some(true));
            }
        }
        state.break_run();
        return Ok(());
    }
    if !report.covers(timestamp) {
        return Ok(());
    }
    state.extend_span(timestamp);
    let metadata_call = step.metadata.as_ref().and_then(|metadata| {
        metadata
            .modified_tool_call
            .as_ref()
            .or(metadata.tool_call.as_ref())
    });
    let outcome = stream_outcome(&step);
    let counts = &mut report.agy;
    let invalid = &mut report.coverage.invalid_records;
    match (step.kind, step.body) {
        // The main agent writes the input of a subagent.
        (14, StreamBody::UserInput(body)) if !state.is_agy_subagent() => {
            if !body.is_empty() {
                counts.tasks += 1;
                // Prompt signatures keep at most 140 chars after redaction; 16 KiB is ample.
                const PROMPT_PREVIEW_MAX: usize = 16 * 1024;
                let text = if !body.query.is_empty() {
                    read_range_prefix_utf8(source, body.query, PROMPT_PREVIEW_MAX)
                        .unwrap_or_default()
                } else if !body.user_response.is_empty() {
                    read_range_prefix_utf8(source, body.user_response, PROMPT_PREVIEW_MAX)
                        .unwrap_or_default()
                } else {
                    let mut joined = String::new();
                    for item in body.text_items {
                        if joined.len() >= PROMPT_PREVIEW_MAX {
                            break;
                        }
                        if !joined.is_empty() {
                            joined.push('\n');
                        }
                        let rem = PROMPT_PREVIEW_MAX.saturating_sub(joined.len());
                        if let Ok(chunk) = read_range_prefix_utf8(source, item, rem) {
                            joined.push_str(&chunk);
                        }
                    }
                    joined
                };
                state.user_prompt(&text, timestamp, counts);
            }
        }
        (15, StreamBody::PlannerResponse(body)) => {
            let text_range = if body.modified_response.is_empty() {
                body.response
            } else {
                body.modified_response
            };
            if text_range.is_empty() && body.has_steps {
                report.coverage.unsupported_records += 1;
            }
            count_stream_range(source, text_range, state, counts, invalid)?;
            for call in &body.tool_calls {
                if state.has_ended(&call.id, &call.name, false, counts) {
                    continue;
                }
                record_stream_call(source, call, state, counts, invalid, CallPhase::Requested)?;
            }
        }
        (kind, body) => {
            let nested_call = match &body {
                StreamBody::McpTool(body) => body.tool_call.as_ref(),
                _ => None,
            };
            let call = metadata_call.or(nested_call);
            // The same step again.
            if let Some(call) = call
                && state.has_ended(&call.id, &call.name, outcome == Some(true), counts)
            {
                return Ok(());
            }
            let mut counted = false;
            // If the original has the call, only its result is new.
            if let Some(call) = call {
                let ends = ends_call(step.status);
                if !state.has_copied_call(&call.id, ends) {
                    let phase = CallPhase::Executed;
                    counted = record_stream_call(source, call, state, counts, invalid, phase)?;
                } else if ends {
                    let key = crate::records::call_key(&call.id);
                    state.end_call(key, outcome == Some(true));
                }
            }
            let mut failure_range = ByteRange::EMPTY;
            let supported = match (kind, &body) {
                (21, StreamBody::RunCommand(body)) => {
                    let combined = stream_command_output(body.combined_output.as_ref())
                        .or_else(|| stream_command_output(body.combined_output_snapshot.as_ref()));
                    if let Some(range) = combined {
                        failure_range = range;
                        count_stream_range(source, range, state, counts, invalid)?;
                    } else {
                        let stdout = stream_command_output(body.stdout_output.as_ref())
                            .unwrap_or(body.stdout);
                        let stderr = stream_command_output(body.stderr_output.as_ref())
                            .unwrap_or(body.stderr);
                        failure_range = stderr;
                        let presidio_preview = if state.detector.is_some()
                            && (!stdout.is_empty() || !stderr.is_empty())
                        {
                            let a = read_range_prefix_utf8(
                                source,
                                stdout,
                                crate::pii::TEXT_BYTES_MAX / 2,
                            )
                            .unwrap_or_default();
                            let b = read_range_prefix_utf8(
                                source,
                                stderr,
                                crate::pii::TEXT_BYTES_MAX / 2,
                            )
                            .unwrap_or_default();
                            Some(format!("{a}\n{b}"))
                        } else {
                            None
                        };
                        let mut chained = BlobSliceReader::new(source, stdout)
                            .chain(b"\n".as_slice())
                            .chain(BlobSliceReader::new(source, stderr));
                        let preview = presidio_preview.as_deref();
                        let readable = state.count_output_reader(&mut chained, preview, counts)?;
                        *invalid += u64::from(!readable);
                    }
                    true
                }
                (38, StreamBody::McpTool(body)) => {
                    if let Some(range) = body.result_string {
                        count_stream_range(source, range, state, counts, invalid)?;
                        true
                    } else {
                        false
                    }
                }
                (132, StreamBody::Generic(body)) => {
                    if let Some(range) = body.result.filter(|r| !r.is_empty()) {
                        count_stream_range(source, range, state, counts, invalid)?;
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if !supported || call.is_none() {
                report.coverage.unsupported_records += 1;
            }
            if let Some(call) = call.filter(|_| counted) {
                if !ends_call(step.status) {
                    return Ok(());
                }
                let failure_output = if outcome == Some(true) && !failure_range.is_empty() {
                    // Error signatures pick the first non-noise line (<= 240 chars).
                    read_range_prefix_utf8(source, failure_range, 64 * 1024).unwrap_or_default()
                } else {
                    String::new()
                };
                let characters = outcome.and_then(|_| stream_body_characters(source, &body));
                state.count_output_size(&call.id, characters);
                state.result(
                    &call.id,
                    outcome,
                    &failure_output,
                    counts,
                    &mut report.coverage,
                );
                let key = crate::records::call_key(&call.id);
                state.end_call(key, outcome == Some(true));
            }
        }
    }
    Ok(())
}

/// Whether the call of a step failed. `None` if it didn't end or never ran.
fn stream_outcome(step: &StreamStep) -> Option<bool> {
    let (rejected, bad) = match &step.body {
        StreamBody::RunCommand(body) => (
            body.user_rejected,
            body.timed_out || body.exit_code.is_some_and(|code| code != 0),
        ),
        StreamBody::McpTool(body) => (body.user_rejected, false),
        _ => (false, false),
    };
    match step.status {
        3 | 7 if !rejected => Some(bad || step.status == 7),
        _ => None,
    }
}

/// Whether a step with this status is the last one of its call.
fn ends_call(status: i32) -> bool {
    matches!(status, 3..=7 | 12)
}

/// The keys of the calls in a step, and whether the step only asks for them.
fn stream_calls(step: &StreamStep) -> Vec<(u64, bool)> {
    let metadata = step.metadata.as_ref();
    let executed = || {
        let nested = match &step.body {
            StreamBody::McpTool(body) => body.tool_call.as_ref(),
            _ => None,
        };
        metadata
            .and_then(|m| m.modified_tool_call.as_ref().or(m.tool_call.as_ref()))
            .or(nested)
    };
    let (calls, asks): (Vec<&StreamToolCall>, bool) = match &step.body {
        StreamBody::PlannerResponse(body) if step.kind == 15 => {
            (body.tool_calls.iter().collect(), true)
        }
        _ => (executed().into_iter().collect(), !ends_call(step.status)),
    };
    calls
        .into_iter()
        .filter(|call| !call.id.is_empty())
        .map(|call| (crate::records::call_key(&call.id), asks))
        .collect()
}

/// What tells whether two conversations have the same step.
pub(crate) struct StepIdentity {
    pub(crate) kind: i32,
    pub(crate) at: DateTime<Utc>,
    pub(crate) calls: Vec<(u64, bool)>,
}

impl StepIdentity {
    /// `None` for a step without a time, which the scan leaves out.
    pub(crate) fn of(step: &StreamStep) -> Option<Self> {
        let created = step.metadata.as_ref()?.created_at.as_ref()?;
        Some(Self {
            kind: step.kind,
            at: stream_timestamp(created)?,
            calls: stream_calls(step),
        })
    }
}

fn stream_body_characters<S: BlobSource + ?Sized>(source: &S, body: &StreamBody) -> Option<u64> {
    match body {
        StreamBody::RunCommand(cmd) => stream_command_characters(source, cmd),
        StreamBody::McpTool(mcp) => stream_characters(source, vec![mcp.result_string?]),
        StreamBody::Generic(generic) => stream_characters(source, vec![generic.result?]),
        _ => None,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonStep {
    #[serde(rename = "type")]
    kind: Value,
    #[serde(default)]
    status: Value,
    metadata: Option<JsonMetadata>,
    #[serde(flatten)]
    body: serde_json::Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonMetadata {
    #[serde(alias = "created_at")]
    created_at: Option<DateTime<Utc>>,
    #[serde(alias = "tool_call")]
    tool_call: Option<proto::ToolCall>,
    #[serde(alias = "modified_tool_call")]
    modified_tool_call: Option<proto::ToolCall>,
}

impl JsonStep {
    fn into_proto(mut self) -> Result<Step, ()> {
        let kind = enum_number(&self.kind, false)?;
        let status = enum_number(&self.status, true)?;
        let mut body = None;
        for (name, original, number) in [
            ("userInput", "user_input", 14),
            ("plannerResponse", "planner_response", 15),
            ("runCommand", "run_command", 21),
            ("mcpTool", "mcp_tool", 38),
            ("generic", "generic", 132),
        ] {
            let camel = self.body.remove(name);
            let snake = if original == name {
                None
            } else {
                self.body.remove(original)
            };
            if camel.is_some() && snake.is_some() {
                return Err(());
            }
            if let Some(value) = camel.or(snake).filter(|value| !value.is_null()) {
                if body.is_some() || kind != number {
                    return Err(());
                }
                body = Some(match number {
                    14 => Body::UserInput(serde_json::from_value(value).map_err(|_| ())?),
                    15 => Body::PlannerResponse(serde_json::from_value(value).map_err(|_| ())?),
                    21 => Body::RunCommand(serde_json::from_value(value).map_err(|_| ())?),
                    38 => Body::McpTool(serde_json::from_value(value).map_err(|_| ())?),
                    132 => Body::Generic(serde_json::from_value(value).map_err(|_| ())?),
                    _ => return Err(()),
                });
            }
        }
        Ok(Step {
            kind,
            status,
            body,
            metadata: self.metadata.map(|metadata| proto::Metadata {
                created_at: metadata.created_at.map(|time| proto::Timestamp {
                    seconds: time.timestamp(),
                    nanos: time.timestamp_subsec_nanos() as i32,
                }),
                tool_call: metadata.tool_call,
                generation_id: String::new(),
                modified_tool_call: metadata.modified_tool_call,
            }),
        })
    }
}

fn enum_number(value: &Value, status: bool) -> Result<i32, ()> {
    if value.is_null() {
        return Ok(0);
    }
    if let Some(number) = value.as_i64() {
        return i32::try_from(number).map_err(|_| ());
    }
    let text = value.as_str().ok_or(())?;
    if let Ok(number) = text.parse::<i32>() {
        return Ok(number);
    }
    let variants: &[(&str, i32)] = if status {
        &[
            ("UNSPECIFIED", 0),
            ("PENDING", 1),
            ("RUNNING", 2),
            ("DONE", 3),
            ("INVALID", 4),
            ("CLEARED", 5),
            ("CANCELED", 6),
            ("ERROR", 7),
            ("GENERATING", 8),
            ("WAITING", 9),
            ("QUEUED", 11),
            ("INTERRUPTED", 12),
        ]
    } else {
        &[
            ("UNSPECIFIED", 0),
            ("USER_INPUT", 14),
            ("PLANNER_RESPONSE", 15),
            ("RUN_COMMAND", 21),
            ("COMMAND_STATUS", 28),
            ("MCP_TOOL", 38),
            ("NOTIFY_USER", 82),
            ("SYSTEM_MESSAGE", 101),
            ("AGENCY_TOOL_CALL", 103),
            ("SHELL_EXEC", 112),
            ("GENERIC", 132),
        ]
    };
    let prefix = if status {
        "CORTEX_STEP_STATUS_"
    } else {
        "CORTEX_STEP_TYPE_"
    };
    let name = text.strip_prefix(prefix).unwrap_or(text);
    variants
        .iter()
        .find_map(|(variant, number)| (*variant == name).then_some(*number))
        .ok_or(())
}

#[derive(Clone, Debug)]
pub struct AgyImportToolCall {
    pub call_id: String,
    pub tool_name: String,
    /// Already sanitized (or `{}` when `--strip-args` / dry-run) so large
    /// unsanitized tool contents are never retained in memory across a session.
    pub args: Value,
    /// Kinds of risky commands in the whole arguments. `None` if nothing
    /// checked them.
    pub risks: Option<SentKinds>,
    /// `None` until a step reports a terminal result. Planned, running and
    /// rejected calls must not look like successful executions.
    pub failed: Option<bool>,
    /// Characters of the output. `None` if the size is unknown.
    pub characters: Option<u64>,
    pub at_ns: u64,
}

#[derive(Clone, Debug)]
pub struct AgyImportUsage {
    pub record_key: String,
    pub model: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub at_ns: u64,
    /// Position of the user prompt that led to this model call.
    pub prompt: Option<usize>,
}

#[derive(Clone, Debug, Default)]
pub struct AgyExtractedSession {
    pub session_id: String,
    pub cascade_id: Option<String>,
    pub has_parent_refs: bool,
    pub tool_calls: Vec<AgyImportToolCall>,
    pub usage_records: Vec<AgyImportUsage>,
    /// Reading stopped early. Import what was read, but never checkpoint it.
    pub incomplete: bool,
}

pub(crate) fn decode_step_json(raw: &[u8]) -> Option<Step> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|text| serde_json::from_str::<JsonStep>(text).ok())
        .and_then(|step| step.into_proto().ok())
}

#[cfg(test)]
pub(crate) fn decode_gen_metadata_row(
    raw: &[u8],
) -> Option<(String, crate::agy_proto_stream::AgyModelUsage)> {
    use crate::agy_proto_stream::AgyModelUsage;
    let row = proto::GenMetadataRow::decode(raw).ok()?;
    let resp = row.response?;
    let model = resp.model.trim().to_owned();
    let usage = resp.usage?;
    let input_tokens = usage.input_tokens.max(0);
    let output_tokens = usage.output_tokens.max(0);
    let cache_read_tokens = usage.cache_read_tokens.max(0);
    let total = input_tokens
        .checked_add(output_tokens)
        .and_then(|n| n.checked_add(cache_read_tokens))?;
    if model.is_empty() || total == 0 {
        return None;
    }
    Some((
        row.generation_id,
        AgyModelUsage {
            model,
            input_tokens,
            output_tokens,
            cache_read_tokens,
        },
    ))
}

fn sanitize_stream_tool_args<S: BlobSource + ?Sized>(
    source: &S,
    call: &StreamToolCall,
    parse_args: bool,
    client_name: &str,
) -> Value {
    if !parse_args || call.arguments_range.is_empty() || call.has_invalid_json {
        return serde_json::json!({});
    }
    crate::pii::sanitize_tool_args_from_reader(
        client_name,
        BlobSliceReader::new(source, call.arguments_range),
    )
}

fn stream_tool_risks<S: BlobSource + ?Sized>(
    source: &S,
    call: &StreamToolCall,
    parse_args: bool,
) -> Option<SentKinds> {
    if !parse_args || call.arguments_range.is_empty() || call.has_invalid_json {
        return None;
    }
    SentKinds::from_reader(
        &call.name,
        BlobSliceReader::new(source, call.arguments_range),
    )
}

/// Streaming per-session extractor for Antigravity history import. Processes
/// one `Step` at a time without buffering `Vec<Step>` or raw tool arguments.
pub struct AgyImportAccumulator {
    fallback_ns: u64,
    parse_args: bool,
    client_name: &'static str,
    call_order: Vec<String>,
    calls_by_id: std::collections::BTreeMap<String, AgyImportToolCall>,
    generations: Generations,
    prompt: Option<usize>,
    step_index: usize,
}

impl AgyImportAccumulator {
    pub fn new(fallback_ns: u64, parse_args: bool, client_name: &'static str) -> Self {
        Self {
            fallback_ns,
            parse_args,
            client_name,
            call_order: Vec::new(),
            calls_by_id: std::collections::BTreeMap::new(),
            generations: Generations::default(),
            prompt: None,
            step_index: 0,
        }
    }

    fn upsert_executed_call(&mut self, entry: AgyImportToolCall) {
        if let Some(existing) = self.calls_by_id.get_mut(&entry.call_id) {
            // The executed step has the actual arguments. Keep the first
            // timestamp, so a later import of the same call matches, and
            // never let a repeated step erase a recorded failure.
            *existing = AgyImportToolCall {
                at_ns: existing.at_ns,
                failed: existing.failed.max(entry.failed),
                characters: entry.characters.or(existing.characters),
                ..entry
            };
        } else {
            self.call_order.push(entry.call_id.clone());
            self.calls_by_id.insert(entry.call_id.clone(), entry);
        }
    }

    pub(crate) fn push_stream_step<S: BlobSource + ?Sized>(
        &mut self,
        source: &S,
        step: StreamStep,
    ) {
        let index = self.step_index;
        self.step_index += 1;
        let at_ns = step_ns(&step).unwrap_or(self.fallback_ns);
        if step.kind == 14 && matches!(step.body, StreamBody::UserInput(_)) {
            self.prompt = Some(index);
        }
        self.generations.add(&step, false, self.prompt);
        let metadata_call = step
            .metadata
            .as_ref()
            .and_then(|m| m.modified_tool_call.as_ref().or(m.tool_call.as_ref()));

        match (step.kind, &step.body) {
            (15, StreamBody::PlannerResponse(planner)) => {
                for call in &planner.tool_calls {
                    if call.id.is_empty()
                        || call.name.is_empty()
                        || self.calls_by_id.contains_key(&call.id)
                    {
                        continue;
                    }
                    let args =
                        sanitize_stream_tool_args(source, call, self.parse_args, self.client_name);
                    self.call_order.push(call.id.clone());
                    self.calls_by_id.insert(
                        call.id.clone(),
                        AgyImportToolCall {
                            call_id: call.id.clone(),
                            tool_name: call.name.clone(),
                            args,
                            risks: stream_tool_risks(source, call, self.parse_args),
                            failed: None,
                            characters: None,
                            at_ns,
                        },
                    );
                }
            }
            (_, body) => {
                let nested_call = match body {
                    StreamBody::McpTool(mcp) => mcp.tool_call.as_ref(),
                    _ => None,
                };
                let Some(call) = metadata_call.or(nested_call) else {
                    return;
                };
                if call.id.is_empty() || call.name.is_empty() {
                    return;
                }
                let mut failed = step.status == 7;
                let mut rejected = false;
                if let StreamBody::RunCommand(cmd) = body {
                    rejected = cmd.user_rejected;
                    failed |= cmd.exit_code.is_some_and(|code| code != 0) || cmd.timed_out;
                } else if let StreamBody::McpTool(mcp) = body {
                    rejected = mcp.user_rejected;
                }
                let outcome = (!rejected && matches!(step.status, 3 | 7)).then_some(failed);
                let characters = outcome.and_then(|_| stream_body_characters(source, body));
                let args =
                    sanitize_stream_tool_args(source, call, self.parse_args, self.client_name);
                self.upsert_executed_call(AgyImportToolCall {
                    call_id: call.id.clone(),
                    tool_name: call.name.clone(),
                    args,
                    risks: stream_tool_risks(source, call, self.parse_args),
                    failed: outcome,
                    characters,
                    at_ns,
                });
            }
        }
    }

    pub fn push_json_line(&mut self, raw: &[u8]) {
        let Some(step) = decode_step_json(raw) else {
            return;
        };
        let wire = step.encode_to_vec();
        if let Ok(stream_step) = decode_step_stream(wire.as_slice(), false) {
            self.push_stream_step(wire.as_slice(), stream_step);
        }
    }

    pub fn finish_without_usage(self) -> (Vec<AgyImportToolCall>, Vec<AgyImportUsage>) {
        self.finish(Vec::new())
    }

    pub(crate) fn finish(
        mut self,
        gen_rows: Vec<UsageRow>,
    ) -> (Vec<AgyImportToolCall>, Vec<AgyImportUsage>) {
        let mut tool_calls = Vec::with_capacity(self.call_order.len());
        for id in self.call_order {
            if let Some(tc) = self.calls_by_id.remove(&id) {
                tool_calls.push(tc);
            }
        }
        let mut usage_records = Vec::with_capacity(gen_rows.len());
        for row in gen_rows {
            let (row_idx, gen_id, usage) = (row.place, row.generation_id, row.usage);
            let generation = self.generations.get(&gen_id).unwrap_or_default();
            let record_key = if !gen_id.is_empty() {
                format!("gen:{gen_id}#{row_idx}")
            } else {
                format!("gen#{row_idx}")
            };
            usage_records.push(AgyImportUsage {
                record_key,
                model: usage.model,
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                cache_read_tokens: usage.cache_read_tokens,
                at_ns: generation.at.unwrap_or(self.fallback_ns),
                prompt: generation.prompt,
            });
        }
        (tool_calls, usage_records)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::report::Coverage;

    fn report() -> Report {
        Report {
            schema_version: 1,
            window_start: "2026-05-01T00:00:00Z".parse().unwrap(),
            window_end_exclusive: "2026-05-31T00:00:00Z".parse().unwrap(),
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

    // Integration: Compare the native JSON fixture with the protobuf decoder.
    #[test]
    fn agy_native_fixture_and_wire_agree() {
        let mut json_report = report();
        let mut wire_report = report();
        let mut json_state = RecordState::default();
        let mut wire_state = RecordState::default();
        for line in include_str!("../../../tests/fixtures/agy.jsonl").lines() {
            record_json(line.as_bytes(), &mut json_state, &mut json_report).unwrap();
            let step = serde_json::from_str::<JsonStep>(line)
                .unwrap()
                .into_proto()
                .unwrap();
            let mut bytes = step.encode_to_vec();
            bytes.extend_from_slice(&[0xc0, 0x0c, 0x01]);
            record_proto(&bytes, &mut wire_state, &mut wire_report).unwrap();
        }
        let mut snake_report = report();
        let mut snake_state = RecordState::default();
        for line in include_str!("../../../tests/fixtures/agy_snake.jsonl").lines() {
            record_json(line.as_bytes(), &mut snake_state, &mut snake_report).unwrap();
        }
        assert_eq!(json_report, snake_report);
        assert_eq!(json_report, wire_report);
        assert_eq!(json_report.agy.tasks, 1);
        assert_eq!(json_report.agy.tool_calls, 3);
        assert_eq!(json_report.agy.failed_tool_calls, 1);
        assert_eq!(json_report.agy.potential_pii_outputs, 1);
        assert_eq!(json_state.unresolved_calls(), 0);
        assert_eq!(json_report.coverage, Coverage::default());
        let oversized = vec![0; RECORD_BYTES_MAX + 1];
        assert!(record_proto(&oversized, &mut wire_state, &mut wire_report).is_err());
        assert!(record_json(&oversized, &mut json_state, &mut json_report).is_err());
        assert_eq!(json_report, wire_report);
    }

    #[hegel::test]
    fn invalid_or_unsupported_steps_never_contribute_activity(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let kind = tc.draw(gs::integers::<i32>().min_value(1000));
        let private = tc.draw(gs::text().max_size(64));
        let mut report = report();
        let mut state = RecordState::default();
        record_proto(&[0xff], &mut state, &mut report).unwrap();
        record_json(
            br#"{"type":14,"metadata":{"createdAt":"bad"}}"#,
            &mut state,
            &mut report,
        )
        .unwrap();
        record_json(
            br#"{"type":14,"userInput":{"query":"synthetic"}}"#,
            &mut state,
            &mut report,
        )
        .unwrap();
        let metadata = serde_json::json!({"createdAt": "2026-05-02T00:00:00Z"});
        for line in [
            serde_json::json!({"type": kind, "metadata":metadata, "unknown":{"text":private}}),
            serde_json::json!({
                "type":15, "metadata":metadata,
                "plannerResponse":{"steps":[{"text":private}],"thinking":private}
            }),
        ] {
            record_json(&serde_json::to_vec(&line).unwrap(), &mut state, &mut report).unwrap();
        }
        assert_eq!(report.coverage.invalid_records, 2);
        assert_eq!(report.coverage.undated_records, 1);
        assert_eq!(report.coverage.unsupported_records, 2);
        assert_eq!(report.agy, Counts::default());
        let depth = usize::from(tc.draw(gs::integers::<u8>().min_value(129)));
        let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        record_json(nested.as_bytes(), &mut state, &mut report).unwrap();
        assert_eq!(report.coverage.invalid_records, 3);
    }

    #[hegel::test]
    fn executed_arguments_replace_plans_and_output_counts_once(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let mut report = report();
        let mut state = RecordState::default();
        let call = |risky: bool| {
            let command = if risky {
                "rm -rf /synthetic"
            } else {
                "echo safe"
            };
            serde_json::json!({
                "id": "modified", "name": "bash",
                "argumentsJson": serde_json::json!({"command":command}).to_string()
            })
        };
        let planned = tc.draw(gs::booleans());
        let executed = tc.draw(gs::booleans());
        let email = || {
            if tc.draw(gs::booleans()) {
                "user@example.com"
            } else {
                ""
            }
        };
        let stdout = email();
        let stderr = email();
        let timestamp = "2026-05-02T00:00:00Z";
        for line in [
            serde_json::json!({
                "type":15, "metadata":{"createdAt":timestamp},
                "plannerResponse":{"toolCalls":[call(planned)]}
            }),
            serde_json::json!({
                "type":21, "status":7,
                "metadata":{"createdAt":timestamp, "modifiedToolCall":call(executed)},
                "runCommand":{"stdout":stdout, "stderr":stderr, "exitCode":1}
            }),
        ] {
            record_json(&serde_json::to_vec(&line).unwrap(), &mut state, &mut report).unwrap();
        }
        assert_eq!(report.agy.tool_calls, 1);
        assert_eq!(report.agy.potentially_risky_actions, u64::from(executed));
        assert_eq!(report.agy.failed_tool_calls, 1);
        assert_eq!(
            report.agy.potential_pii_outputs,
            u64::from(!stdout.is_empty() || !stderr.is_empty())
        );
        assert_eq!(state.unresolved_calls(), 0);
    }

    /// A field of a message in the wire format, with a short value.
    fn field(number: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![number << 3 | 2, u8::try_from(value.len()).unwrap()];
        bytes.extend_from_slice(value);
        bytes
    }

    /// A step on the second day of the window. `input` is what a person sent.
    fn user_step(input: &[u8]) -> Vec<u8> {
        let day = "2026-05-02T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let mut bytes = Step {
            kind: 14,
            status: 3,
            metadata: Some(proto::Metadata {
                created_at: Some(proto::Timestamp {
                    seconds: day.timestamp(),
                    nanos: 0,
                }),
                ..Default::default()
            }),
            body: None,
        }
        .encode_to_vec();
        bytes.extend_from_slice(&[0x9a, 0x01, u8::try_from(input.len()).unwrap()]);
        bytes.extend_from_slice(input);
        bytes
    }

    // Exhaustive: Each kind of input alone, none, an unknown field, and all together.
    #[test]
    fn a_prompt_can_be_only_an_image_or_a_mention() {
        let image = field(9, &field(1, b"image/png"));
        let mention = field(3, &field(2, &field(1, b"file")));
        let text = field(3, &field(1, b"synthetic"));
        for (input, tasks) in [
            (Vec::new(), 0),
            // An item without anything in it.
            (field(3, b""), 0),
            // A field that has another meaning.
            (field(10, b"model"), 0),
            (image.clone(), 1),
            ([image.clone(), image.clone()].concat(), 1),
            (mention.clone(), 1),
            (text.clone(), 1),
            ([text, mention, image].concat(), 1),
        ] {
            let mut state = RecordState::default();
            let mut report = report();
            record_proto(&user_step(&input), &mut state, &mut report).unwrap();
            assert_eq!(report.agy.tasks, tasks, "{input:?}");
            assert_eq!(report.coverage, Coverage::default());
        }
    }

    // Regression: The JSON form has no images, so the comparison of both forms misses this.
    #[test]
    fn an_image_starts_a_request_like_text() {
        let image = field(9, &field(1, b"image/png"));
        let text = field(3, &field(1, b"synthetic"));
        for (between, turns) in [(None, 1), (Some(image), 0), (Some(text), 0)] {
            let mut state = RecordState::default();
            let mut report = report();
            for call in 0..3 {
                if let Some(input) = between.as_ref().filter(|_| call == 2) {
                    record_proto(&user_step(input), &mut state, &mut report).unwrap();
                }
                let line = serde_json::json!({
                    "type":21,"status":7,
                    "metadata":{"createdAt":"2026-05-02T00:00:00Z","toolCall":{
                        "id":format!("call-{call}"),"name":"bash","argumentsJson":"{\"command\":\"make\"}"}},
                    "runCommand":{"exitCode":1,"stdout":"synthetic failure"}
                });
                let line = serde_json::to_vec(&line).unwrap();
                record_json(&line, &mut state, &mut report).unwrap();
            }
            assert_eq!(report.agy.failed_tool_calls, 3);
            assert_eq!(report.agy.turns_with_three_plus_errors, turns);
        }
    }

    #[hegel::test]
    fn wire_timestamp_presence_is_distinct_from_epoch(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let mut report = report();
        let mut state = RecordState::default();
        let mut step = Step {
            kind: 14,
            body: Some(Body::UserInput(proto::UserInput {
                query: "synthetic".into(),
                ..Default::default()
            })),
            metadata: Some(proto::Metadata::default()),
            ..Default::default()
        };
        record_proto(&step.encode_to_vec(), &mut state, &mut report).unwrap();
        assert_eq!(report.coverage.undated_records, 1);
        let offset = tc.draw(gs::integers::<i32>());
        for seconds in [0, report.window_start.timestamp() + i64::from(offset)] {
            step.metadata.as_mut().unwrap().created_at =
                Some(proto::Timestamp { seconds, nanos: 0 });
            record_proto(&step.encode_to_vec(), &mut state, &mut report).unwrap();
            assert_eq!(report.coverage.undated_records, 1);
            let window = report.window_start.timestamp()..report.window_end_exclusive.timestamp();
            assert_eq!(report.agy.tasks, u64::from(window.contains(&seconds)));
        }
    }

    #[hegel::test]
    fn only_executed_errors_count_as_antigravity_failures(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let status = tc.draw(gs::sampled_from(vec![2, 3, 4, 5, 6, 7, 12]));
        let rejected = tc.draw(gs::booleans());
        let timed_out = tc.draw(gs::booleans());
        let exit_code = tc.draw(gs::integers::<i32>());
        let executed = !rejected && matches!(status, 3 | 7);
        let expected = u64::from(executed && (status == 7 || timed_out || exit_code != 0));
        let line = serde_json::json!({
            "type":21,"status":status,
            "metadata":{"createdAt":"2026-05-02T00:00:00Z","toolCall":{"id":"call","name":"bash","argumentsJson":"{}"}},
            "runCommand":{"exitCode":exit_code,"userRejected":rejected,"timedOut":timed_out,"stdout":"Error messages in documentation are not a failed command"}
        });
        let raw = serde_json::to_vec(&line).unwrap();
        let step: JsonStep = serde_json::from_slice(&raw).unwrap();
        let proto = step.into_proto().unwrap().encode_to_vec();
        for (bytes, protobuf) in [(&raw, false), (&proto, true)] {
            let mut state = RecordState::default();
            let mut report = report();
            if protobuf {
                record_proto(bytes, &mut state, &mut report).unwrap();
            } else {
                record_json(bytes, &mut state, &mut report).unwrap();
            }
            assert_eq!(report.agy.tool_calls, 1);
            assert_eq!(report.agy.failed_tool_calls, expected);
            assert_eq!(state.unresolved_calls(), u64::from(status == 2));
            assert_eq!(
                report.coverage.unknown_tool_outcomes,
                u64::from(!executed && status != 2)
            );
        }
    }
}
