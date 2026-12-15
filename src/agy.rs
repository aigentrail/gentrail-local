//! Pure adapters for complete native Antigravity Step records, not chat envelopes.
use crate::agy_proto as proto;

use chrono::{DateTime, Utc};
use prost::Message;
use serde::Deserialize;
use serde_json::Value;

use crate::records::{CallPhase, RecordState, count_output};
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
            output(&text, counts)?;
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
                        output(text, counts)?;
                    } else {
                        let stdout =
                            command_output(body.stdout_output.as_ref()).unwrap_or(&body.stdout);
                        let stderr =
                            command_output(body.stderr_output.as_ref()).unwrap_or(&body.stderr);
                        failure_output = stderr;
                        output(&format!("{stdout}\n{stderr}"), counts)?;
                    }
                    true
                }
                (38, Some(Body::McpTool(body))) => {
                    rejected = body.user_rejected;
                    if let Some(text) = &body.result_string {
                        output(text, counts)?;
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
                        output(&result.result, counts)?;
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
                if matches!(step.status, 3 | 4 | 7) {
                    // Invalid proposals and declined actions did not fail during execution.
                    let unknown = step.status == 4 || rejected;
                    report.coverage.unknown_tool_outcomes += u64::from(unknown);
                    state.result(
                        &call.id,
                        failed && !unknown,
                        failure_output,
                        counts,
                        &mut report.coverage,
                    );
                } else if matches!(step.status, 5 | 6 | 12) {
                    report.coverage.unknown_tool_outcomes += 1;
                    state.unknown_outcome(&call.id, counts);
                }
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

fn output(text: &str, counts: &mut Counts) -> Result<(), String> {
    count_output(Some(&Value::String(text.to_owned())), counts)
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
        }
    }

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
    }

    #[test]
    fn agy_malformed_unsupported_and_undated() {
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
        for line in [
            r#"{"type":999,"metadata":{"createdAt":"2026-05-02T00:00:00Z"},"unknown":{"text":"private@example.com"}}"#,
            r#"{"type":15,"metadata":{"createdAt":"2026-05-02T00:00:00Z"},"plannerResponse":{"steps":[{"text":"private@example.com"}],"thinking":"private@example.com"}}"#,
        ] {
            record_json(line.as_bytes(), &mut state, &mut report).unwrap();
        }
        assert_eq!(report.coverage.invalid_records, 2);
        assert_eq!(report.coverage.undated_records, 1);
        assert_eq!(report.coverage.unsupported_records, 2);
        assert_eq!(report.agy, Counts::default());
        assert!(record_proto(&vec![0; RECORD_BYTES_MAX + 1], &mut state, &mut report).is_err());
        let nested = format!("{}0{}", "[".repeat(150), "]".repeat(150));
        record_json(nested.as_bytes(), &mut state, &mut report).unwrap();
        assert_eq!(report.coverage.invalid_records, 3);
    }

    #[test]
    fn agy_execution_revises_planned_arguments_and_combines_output() {
        let mut report = report();
        let mut state = RecordState::default();
        for line in [
            r#"{"type":15,"metadata":{"createdAt":"2026-05-02T00:00:00Z"},"plannerResponse":{"toolCalls":[{"id":"modified","name":"bash","argumentsJson":"{\"command\":\"echo safe\"}"}]}}"#,
            r#"{"type":21,"status":7,"metadata":{"createdAt":"2026-05-02T00:00:01Z","modifiedToolCall":{"id":"modified","name":"bash","argumentsJson":"{\"command\":\"rm -rf /synthetic\"}"}},"runCommand":{"stdout":"first@example.com","stderr":"second@example.com","exitCode":1}}"#,
        ] {
            record_json(line.as_bytes(), &mut state, &mut report).unwrap();
        }
        assert_eq!(report.agy.tool_calls, 1);
        assert_eq!(report.agy.potentially_risky_actions, 1);
        assert_eq!(report.agy.failed_tool_calls, 1);
        assert_eq!(report.agy.potential_pii_outputs, 1);
        assert_eq!(state.unresolved_calls(), 0);
    }

    #[test]
    fn agy_status_and_timestamp_presence() {
        let mut report = report();
        let mut state = RecordState::default();
        for status in [3, 4, 5, 6, 7, 12, 2] {
            let line = format!(
                r#"{{"type":21,"status":{status},"metadata":{{"createdAt":"2026-05-02T00:00:00Z","toolCall":{{"id":"call-{status}","name":"synthetic","argumentsJson":"{{}}"}}}},"runCommand":{{"exitCode":0}}}}"#
            );
            record_json(line.as_bytes(), &mut state, &mut report).unwrap();
        }
        assert_eq!(report.agy.failed_tool_calls, 1);
        assert_eq!(report.coverage.unknown_tool_outcomes, 4);
        assert_eq!(state.unresolved_calls(), 1);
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
        step.metadata.as_mut().unwrap().created_at = Some(proto::Timestamp::default());
        record_proto(&step.encode_to_vec(), &mut state, &mut report).unwrap();
        assert_eq!(report.coverage.undated_records, 1);
        assert_eq!(report.agy.tasks, 0);
    }

    #[test]
    fn only_executed_errors_count_as_antigravity_failures() {
        for (status, rejected, exit_code, timed_out, expected) in [
            (3, false, 0, false, 0),
            (4, false, 0, false, 0),
            (6, false, 0, false, 0),
            (12, false, 0, false, 0),
            (7, true, 0, false, 0),
            (3, true, 1, false, 0),
            (7, false, 0, false, 1),
            (3, false, 1, false, 1),
            (3, false, 0, true, 1),
        ] {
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
                assert_eq!(
                    report.agy.failed_tool_calls, expected,
                    "status={status}, rejected={rejected}, code={exit_code}, timeout={timed_out}"
                );
            }
        }
    }
}
