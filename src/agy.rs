//! Pure adapters for complete native Antigravity Step records, not chat envelopes.
use crate::agy_proto as proto;

use chrono::{DateTime, Utc};
use prost::Message;
use serde::Deserialize;
use serde_json::Value;

use crate::records::{CallPhase, RecordState};
use crate::report::{Counts, Report};
use proto::{Body, Step};

use crate::scan::RECORD_BYTES_MAX;

pub(crate) fn record_proto(
    raw: &[u8],
    state: &mut RecordState,
    report: &mut Report,
) -> Result<(), String> {
    check_size(raw)?;
    // prost's default recursion limit remains enabled.
    match Step::decode(raw) {
        Ok(step) => record(step, state, report),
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
    let step = std::str::from_utf8(raw)
        .ok()
        .and_then(|text| serde_json::from_str::<JsonStep>(text).ok())
        .and_then(|step| step.into_proto().ok());
    match step {
        Some(step) => record(step, state, report),
        None => {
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

fn record(step: Step, state: &mut RecordState, report: &mut Report) -> Result<(), String> {
    let before = report.totals();
    record_inner(step, state, report)?;
    state.capture(&before, &report.totals())
}

fn record_inner(step: Step, state: &mut RecordState, report: &mut Report) -> Result<(), String> {
    let Some(created) = step
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.created_at.as_ref())
    else {
        report.coverage.undated_records += 1;
        return Ok(());
    };
    let timestamp = u32::try_from(created.nanos)
        .ok()
        .filter(|nanos| *nanos < 1_000_000_000)
        .and_then(|nanos| DateTime::<Utc>::from_timestamp(created.seconds, nanos));
    let Some(timestamp) = timestamp else {
        report.coverage.invalid_records += 1;
        return Ok(());
    };
    state.set_timestamp(timestamp);
    if timestamp < report.window_start || timestamp >= report.window_end_exclusive {
        return Ok(());
    }
    let metadata_call = step.metadata.as_ref().and_then(|metadata| {
        metadata
            .modified_tool_call
            .as_ref()
            .or(metadata.tool_call.as_ref())
    });
    let counts = &mut report.agy;
    match (step.kind, step.body) {
        (14, Some(Body::UserInput(body))) => {
            // Query wins, then userResponse, then text items. Count a prompt once.
            if !body.query.is_empty() || !body.user_response.is_empty()
                || body.items.iter().any(|item| matches!(&item.body, Some(proto::TextBody::Text(text)) if !text.is_empty())) {
                counts.tasks += 1;
                let text = if !body.query.is_empty() { body.query.clone() }
                    else if !body.user_response.is_empty() { body.user_response.clone() }
                    else { body.items.iter().filter_map(|item| match &item.body {
                        Some(proto::TextBody::Text(text)) => Some(text.as_str()), _ => None
                    }).collect::<Vec<_>>().join("\n") };
                state.user_prompt(&text, timestamp, counts);
            }
        }
        (15, Some(Body::PlannerResponse(body))) => {
            let text = if body.modified_response.is_empty() {
                body.response
            } else {
                body.modified_response
            };
            if text.is_empty() && !body.steps.is_empty() {
                report.coverage.unsupported_records += 1;
            }
            state.count_output(&text, counts)?;
            for call in &body.tool_calls {
                record_call(call, state, counts, CallPhase::Requested)?;
            }
        }
        (kind, body) => {
            let nested_call = match &body {
                Some(Body::McpTool(body)) => body.tool_call.as_ref(),
                _ => None,
            };
            let call = metadata_call.or(nested_call);
            if let Some(call) = call {
                record_call(call, state, counts, CallPhase::Executed)?;
            }
            let mut failed = step.status == 7;
            let mut rejected = false;
            let mut failure_output = "";
            let supported = match (kind, body.as_ref()) {
                (21, Some(Body::RunCommand(body))) => {
                    rejected = body.user_rejected;
                    failed |= body.exit_code.is_some_and(|code| code != 0) || body.timed_out;
                    let combined = command_output(body.combined_output.as_ref())
                        .or_else(|| command_output(body.combined_output_snapshot.as_ref()));
                    if let Some(text) = combined {
                        failure_output = text;
                        state.count_output(text, counts)?;
                    } else {
                        let stdout =
                            command_output(body.stdout_output.as_ref()).unwrap_or(&body.stdout);
                        let stderr =
                            command_output(body.stderr_output.as_ref()).unwrap_or(&body.stderr);
                        failure_output = stderr;
                        state.count_output(&format!("{stdout}\n{stderr}"), counts)?;
                    }
                    true
                }
                (38, Some(Body::McpTool(body))) => {
                    rejected = body.user_rejected;
                    if let Some(text) = &body.result_string {
                        state.count_output(text, counts)?;
                        true
                    } else {
                        false
                    }
                }
                (132, Some(Body::Generic(body))) => {
                    if let Some(result) = body
                        .result
                        .as_ref()
                        .filter(|result| !result.result.is_empty())
                    {
                        state.count_output(&result.result, counts)?;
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
            if let Some(call) = call {
                let outcome = match step.status {
                    3 | 7 if !rejected => Some(failed),
                    3..=7 | 12 => None,
                    _ => return Ok(()),
                };
                state.result(
                    &call.id,
                    outcome,
                    failure_output,
                    counts,
                    &mut report.coverage,
                );
            }
        }
    }
    Ok(())
}

fn command_output(output: Option<&proto::CommandOutput>) -> Option<&str> {
    output.and_then(|output| {
        if !output.full.is_empty() {
            Some(output.full.as_str())
        } else if !output.truncated.is_empty() {
            Some(output.truncated.as_str())
        } else {
            None
        }
    })
}

fn record_call(
    call: &proto::ToolCall,
    state: &mut RecordState,
    counts: &mut Counts,
    phase: CallPhase,
) -> Result<(), String> {
    // Empty IDs cannot safely correlate independent calls.
    if call.id.is_empty() || call.name.is_empty() {
        return Err("Antigravity tool call lacks identity".into());
    }
    if !call.invalid_json_str.is_empty() || !call.invalid_json_err.is_empty() {
        return Err("invalid Antigravity tool arguments".into());
    }
    let input = if call.arguments_json.is_empty() {
        None
    } else {
        Some(
            serde_json::from_str::<Value>(&call.arguments_json)
                .map_err(|_| "invalid Antigravity tool arguments".to_owned())?,
        )
    };
    state.call(&call.id, &call.name, input.as_ref(), phase, counts)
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
pub(crate) struct AgyModelUsage {
    pub model: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
}

#[derive(Clone, Debug)]
pub(crate) struct AgyImportToolCall {
    pub call_id: String,
    pub tool_name: String,
    pub raw_args: Value,
    /// `None` until a step reports a terminal result. Planned, running and
    /// rejected calls must not look like successful executions.
    pub failed: Option<bool>,
    pub at_ns: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct AgyImportUsage {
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
pub(crate) struct AgyExtractedSession {
    pub session_id: String,
    pub tool_calls: Vec<AgyImportToolCall>,
    pub usage_records: Vec<AgyImportUsage>,
    /// Reading stopped early. Import what was read, but never checkpoint it.
    pub incomplete: bool,
}

pub(crate) fn decode_step_proto(raw: &[u8]) -> Option<Step> {
    if raw.len() > RECORD_BYTES_MAX {
        return None;
    }
    Step::decode(raw).ok()
}

pub(crate) fn decode_step_json(raw: &[u8]) -> Option<Step> {
    if raw.len() > RECORD_BYTES_MAX {
        return None;
    }
    std::str::from_utf8(raw)
        .ok()
        .and_then(|text| serde_json::from_str::<JsonStep>(text).ok())
        .and_then(|step| step.into_proto().ok())
}

pub(crate) fn decode_gen_metadata_row(raw: &[u8]) -> Option<(String, AgyModelUsage)> {
    if raw.len() > RECORD_BYTES_MAX {
        return None;
    }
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

fn step_timestamp_ns(step: &Step, fallback_ns: u64) -> u64 {
    step.metadata
        .as_ref()
        .and_then(|m| m.created_at.as_ref())
        .and_then(|ts| {
            let nanos = u32::try_from(ts.nanos)
                .ok()
                .filter(|n| *n < 1_000_000_000)?;
            let dt = DateTime::<Utc>::from_timestamp(ts.seconds, nanos)?;
            dt.timestamp_nanos_opt()
                .filter(|&n| n > 0)
                .map(|n| n as u64)
        })
        .unwrap_or(fallback_ns)
}

fn parse_agy_tool_args(call: &proto::ToolCall, parse_args: bool) -> Value {
    if !parse_args
        || call.arguments_json.is_empty()
        || !call.invalid_json_str.is_empty()
        || !call.invalid_json_err.is_empty()
    {
        return serde_json::json!({});
    }
    serde_json::from_str::<Value>(&call.arguments_json).unwrap_or_else(|_| serde_json::json!({}))
}

pub(crate) fn extract_steps_for_import(
    steps: impl IntoIterator<Item = Step>,
    fallback_ns: u64,
    gen_rows: &[(usize, String, AgyModelUsage)],
    parse_args: bool,
) -> (Vec<AgyImportToolCall>, Vec<AgyImportUsage>) {
    use std::collections::BTreeMap;

    let mut call_order: Vec<String> = Vec::new();
    let mut calls_by_id: BTreeMap<String, AgyImportToolCall> = BTreeMap::new();
    let mut generations: BTreeMap<String, (u64, Option<usize>)> = BTreeMap::new();
    let mut prompt = None;

    for (index, step) in steps.into_iter().enumerate() {
        let at_ns = step_timestamp_ns(&step, fallback_ns);
        if step.kind == 14 && matches!(step.body, Some(Body::UserInput(_))) {
            prompt = Some(index);
        }
        if let Some(md) = &step.metadata
            && !md.generation_id.is_empty()
        {
            generations
                .entry(md.generation_id.clone())
                .or_insert((at_ns, prompt));
        }

        let metadata_call = step
            .metadata
            .as_ref()
            .and_then(|m| m.modified_tool_call.as_ref().or(m.tool_call.as_ref()));

        match (step.kind, &step.body) {
            (15, Some(Body::PlannerResponse(body))) => {
                for call in &body.tool_calls {
                    if call.id.is_empty() || call.name.is_empty() {
                        continue;
                    }
                    if calls_by_id.contains_key(&call.id) {
                        continue;
                    }
                    call_order.push(call.id.clone());
                    calls_by_id.insert(
                        call.id.clone(),
                        AgyImportToolCall {
                            call_id: call.id.clone(),
                            tool_name: call.name.clone(),
                            raw_args: parse_agy_tool_args(call, parse_args),
                            failed: None,
                            at_ns,
                        },
                    );
                }
            }
            (_, body) => {
                let nested_call = match body {
                    Some(Body::McpTool(mcp)) => mcp.tool_call.as_ref(),
                    _ => None,
                };
                let Some(call) = metadata_call.or(nested_call) else {
                    continue;
                };
                if call.id.is_empty() || call.name.is_empty() {
                    continue;
                }
                let mut failed = step.status == 7;
                let mut rejected = false;
                if let Some(Body::RunCommand(cmd)) = body {
                    rejected = cmd.user_rejected;
                    failed |= cmd.exit_code.is_some_and(|code| code != 0) || cmd.timed_out;
                } else if let Some(Body::McpTool(mcp)) = body {
                    rejected = mcp.user_rejected;
                }
                let outcome = (!rejected && matches!(step.status, 3 | 7)).then_some(failed);
                let entry = AgyImportToolCall {
                    call_id: call.id.clone(),
                    tool_name: call.name.clone(),
                    raw_args: parse_agy_tool_args(call, parse_args),
                    failed: outcome,
                    at_ns,
                };
                if let Some(existing) = calls_by_id.get_mut(&call.id) {
                    // The executed step has the actual arguments. Keep the first
                    // timestamp, so a later import of the same call matches, and
                    // never let a repeated step erase a recorded failure.
                    *existing = AgyImportToolCall {
                        at_ns: existing.at_ns,
                        failed: existing.failed.max(outcome),
                        ..entry
                    };
                } else {
                    call_order.push(call.id.clone());
                    calls_by_id.insert(call.id.clone(), entry);
                }
            }
        }
    }

    let mut tool_calls = Vec::with_capacity(call_order.len());
    for id in call_order {
        if let Some(tc) = calls_by_id.remove(&id) {
            tool_calls.push(tc);
        }
    }

    let mut usage_records = Vec::with_capacity(gen_rows.len());
    for (row_idx, gen_id, usage) in gen_rows {
        let (at_ns, prompt) = generations
            .get(gen_id)
            .copied()
            .unwrap_or((fallback_ns, None));
        let record_key = if !gen_id.is_empty() {
            format!("gen:{gen_id}#{row_idx}")
        } else {
            format!("gen#{row_idx}")
        };
        usage_records.push(AgyImportUsage {
            record_key,
            model: usage.model.clone(),
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_read_tokens: usage.cache_read_tokens,
            at_ns,
            prompt,
        });
    }

    (tool_calls, usage_records)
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
            diagnostics: crate::fix::Diagnostics::default(),
            projects: Default::default(),
        }
    }

    // Integration: Compare the native JSON fixture with the protobuf decoder.
    #[test]
    fn agy_native_fixture_and_wire_agree() {
        let mut json_report = report();
        let mut wire_report = report();
        let mut json_state = RecordState::default();
        let mut wire_state = RecordState::default();
        for line in include_str!("../tests/fixtures/agy.jsonl").lines() {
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
        for line in include_str!("../tests/fixtures/agy_snake.jsonl").lines() {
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
