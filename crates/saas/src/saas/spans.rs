//! Typed OTLP span builders for tool observations and model usage records,
//! plus timestamp and session-reference normalization helpers.

use super::{hex_id, otlp_proto};
use serde_json::Value;
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn parse_timestamp_ns(val: &Value, msg: Option<&Value>, fallback_ns: u64) -> u64 {
    val.get("timestamp")
        .or_else(|| msg.and_then(|m| m.get("timestamp")))
        .map_or(fallback_ns, |raw| timestamp_value_ns(raw, fallback_ns))
}

pub(super) fn timestamp_value_ns(v: &Value, fallback_ns: u64) -> u64 {
    if let Some(s) = v.as_str()
        && let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s)
        && let Some(ns) = dt.timestamp_nanos_opt()
        && ns > 0
    {
        return ns as u64;
    }
    // Session writers use seconds, milliseconds, microseconds or
    // nanoseconds. A microsecond timestamp mistaken for ns lands in 1970.
    if let Some(epoch) = v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()) {
        let scale = match epoch {
            100_000_000_000_000_000.. => 1,
            100_000_000_000_000.. => 1_000,
            100_000_000_000.. => 1_000_000,
            1_000_000_000.. => 1_000_000_000,
            _ => return fallback_ns,
        };
        return epoch.saturating_mul(scale);
    }
    fallback_ns
}

pub(super) fn timestamp_ns(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
        .unwrap_or(0)
}

pub(super) fn clean_session_ref(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    // Some hosts record a parent transcript path; keep only the session stem so
    // local filesystem paths never cross the telemetry boundary.
    let id = if trimmed.contains('/') || trimmed.contains('\\') {
        Path::new(trimmed)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .trim()
    } else {
        trimmed
    };
    if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
        return None;
    }
    Some(id.to_owned())
}

// Tool request and result records can be separated by a sync boundary.
// A missing result does not establish success or failure.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum ToolOutcome {
    #[default]
    Unknown,
    Succeeded,
    Failed,
}

impl ToolOutcome {
    fn result(failed: bool) -> Self {
        if failed {
            Self::Failed
        } else {
            Self::Succeeded
        }
    }

    fn status(self) -> (&'static str, u8, &'static str) {
        match self {
            Self::Unknown => ("unknown", 0, "No tool result was recorded."),
            Self::Succeeded => ("ok", 1, "Tool produced a result."),
            Self::Failed => ("error", 2, "Tool reported a failure."),
        }
    }
}

/// What the history or a hook says about the result of a call.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ToolResult {
    pub(super) outcome: ToolOutcome,
    /// Characters of text, or `None` if the size is unknown.
    pub(super) characters: Option<u64>,
}

impl ToolResult {
    pub(super) fn new(failed: bool, characters: Option<u64>) -> Self {
        Self {
            outcome: ToolOutcome::result(failed),
            characters,
        }
    }

    /// Duplicate result notifications must not erase a recorded failure or size.
    pub(super) fn add(&mut self, other: Self) {
        self.outcome = self.outcome.max(other.outcome);
        self.characters = other.characters.or(self.characters);
    }
}

// Stable across the live result hook and later imports of the same call.
// This identifies an observation only. It conveys no policy authorization.
pub(super) fn tool_observation_trace_id(
    agent_id: &str,
    client_name: &str,
    session_id: &str,
    call_id: &str,
) -> String {
    let trace_key =
        format!("execution\0{client_name}\0history-import\0{agent_id}\0{session_id}\0{call_id}");
    hex_id(&trace_key, 16)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SubagentMeta {
    pub is_subagent: bool,
    /// Reviews a session on its own. Nobody delegated work to it.
    pub is_advisor: bool,
    pub parent_session_id: Option<String>,
    pub child_session_id: Option<String>,
    pub parent_tool_call_id: Option<String>,
}

impl SubagentMeta {
    pub(crate) fn extra_attrs(&self) -> Vec<otlp_proto::KeyValue> {
        let mut attrs = Vec::new();
        if self.is_subagent {
            attrs.push(otlp_proto::kv_str("gentrail.subagent", "true"));
        }
        if self.is_advisor {
            attrs.push(otlp_proto::kv_str("gentrail.advisor", "true"));
        }
        if let Some(parent) = self
            .parent_session_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            attrs.push(otlp_proto::kv_str("gentrail.parent_session_id", parent));
        }
        if let Some(child) = self
            .child_session_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            attrs.push(otlp_proto::kv_str("gentrail.child_session_id", child));
        }
        if let Some(call) = self
            .parent_tool_call_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            attrs.push(otlp_proto::kv_str("gentrail.parent_tool_call_id", call));
        }
        attrs
    }

    /// Trace IDs always use the session that wrote the record. The server
    /// keeps one row per ID, so an ID that followed the parent would count a
    /// call twice once a release learns who that parent is.
    fn writer<'a>(&'a self, session_id: &'a str) -> &'a str {
        self.child_session_id.as_deref().unwrap_or(session_id)
    }
}

/// Build the parent `invoke_agent` + child `execute_tool` / `TOOL` OTLP span
/// pair matching `product/cli/internal/guard/observation.go` and
/// `product/ingestion/lambda-authproxy/extract.go`.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_tool_observation_spans(
    agent_id: &str,
    client_name: &str,
    session_id: &str,
    call_id: &str,
    tool_name: &str,
    sanitized_args: &Value,
    risk_kinds: Option<String>,
    result: ToolResult,
    at_ns: u64,
    subagent: &SubagentMeta,
) -> [otlp_proto::Span; 2] {
    use otlp_proto::{Span, Status, hex_encode, id_bytes, kv_int, kv_str};
    let writer = subagent.writer(session_id);
    let trace_key =
        format!("execution\0{client_name}\0history-import\0{agent_id}\0{writer}\0{call_id}");
    let trace_id = id_bytes(&trace_key, 16);
    let trace_hex = hex_encode(&trace_id);
    let extra_attrs = subagent.extra_attrs();
    let root_span_id = id_bytes(&format!("{trace_hex}:Tool observation"), 8);
    let tool_span_id = id_bytes(&format!("{trace_hex}\0tool"), 8);
    let (status_str, status_code, output_text) = result.outcome.status();
    let args_json = serde_json::to_string(sanitized_args).unwrap_or_else(|_| "{}".to_owned());

    let mut root_attrs = vec![
        kv_str("aigentrail.evidence.kind", "execution"),
        kv_str("gen_ai.operation.name", "invoke_agent"),
        kv_str("aigentrail.agent.id", agent_id),
        kv_str("gen_ai.agent.id", agent_id),
        kv_str("agent.name", agent_id),
        kv_str("gen_ai.agent.name", agent_id),
        kv_str("gen_ai.tool.call.id", call_id),
        kv_str("session.id", session_id),
        kv_str("source", client_name),
        kv_str("input.value", format!("Observed tool: {tool_name}")),
        kv_str("output.value", output_text),
        kv_str("aigentrail.invocation.status", status_str),
        kv_int("aigentrail.tool.count", 1),
    ];
    root_attrs.extend(extra_attrs.iter().cloned());

    let mut tool_attrs = vec![
        kv_str("openinference.span.kind", "TOOL"),
        kv_str("gen_ai.operation.name", "execute_tool"),
        kv_str("tool.name", tool_name),
        kv_str("gen_ai.tool.name", tool_name),
        kv_str("aigentrail.agent.id", agent_id),
        kv_str("agent.name", agent_id),
        kv_str("session.id", session_id),
        kv_str("gen_ai.tool.call.id", call_id),
        kv_str("input.value", args_json),
        kv_str("output.value", output_text),
    ];
    // Leave an unknown size out, because zero would claim an empty result.
    let characters = result.characters.and_then(|size| i64::try_from(size).ok());
    tool_attrs.extend(characters.map(|size| kv_int("gentrail.tool.result.characters", size)));
    // Without a check there is no answer, and "none" would claim one.
    tool_attrs.extend(risk_kinds.map(|kinds| kv_str("gentrail.tool.risk_kinds", kinds)));
    tool_attrs.extend(extra_attrs);

    let status = Some(Status {
        message: String::new(),
        code: i32::from(status_code),
    });
    let root = Span {
        trace_id: trace_id.clone(),
        span_id: root_span_id.clone(),
        parent_span_id: Vec::new(),
        name: "Tool observation".to_owned(),
        kind: 1,
        start_time_unix_nano: at_ns,
        end_time_unix_nano: at_ns,
        status: status.clone(),
        attributes: root_attrs,
    };
    let tool = Span {
        trace_id,
        span_id: tool_span_id,
        parent_span_id: root_span_id,
        name: tool_name.to_owned(),
        kind: 1,
        start_time_unix_nano: at_ns,
        end_time_unix_nano: at_ns,
        status,
        attributes: tool_attrs,
    };
    [root, tool]
}

/// Token counts of one model call. `None` is a count that the agent didn't
/// record. A report leaves it out, because zero would claim to know it.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct TokenCounts {
    pub(super) input: Option<i64>,
    pub(super) output: Option<i64>,
    pub(super) cache_read: Option<i64>,
    pub(super) cache_write_5m: Option<i64>,
    pub(super) cache_write_1h: Option<i64>,
}

impl TokenCounts {
    /// The recorded counts together, or `None` when they are too large to add.
    pub(super) fn total(self) -> Option<i64> {
        [
            self.input,
            self.output,
            self.cache_read,
            self.cache_write_5m,
            self.cache_write_1h,
        ]
        .into_iter()
        .flatten()
        .try_fold(0i64, i64::checked_add)
    }
}

/// Who started the request that a model call answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Requester {
    Person,
    /// The main agent gave the work to a subagent.
    Agent,
    /// The agent went to work before anybody asked for something.
    Nobody,
}

impl Requester {
    const fn name(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Agent => "agent",
            Self::Nobody => "nobody",
        }
    }
}

/// Build a model usage record span matching `product/cli/internal/guard/usage.go`
/// and `product/ingestion/lambda-authproxy/extract.go` (`gentrail.usage.record = "true"`).
///
/// The ID has `id_model` in it, which is almost always `model`. Codex can name another
/// model for a response than for its turn, and releases up to 0.8.16 knew only the latter.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_usage_record_span(
    agent_id: &str,
    client_name: &str,
    session_id: &str,
    record_key: &str,
    turn_id: &str,
    requested_by: Option<Requester>,
    id_model: &str,
    model: &str,
    tokens: TokenCounts,
    at_ns: u64,
    subagent: &SubagentMeta,
    project: Option<otlp_proto::KeyValue>,
) -> otlp_proto::Span {
    use otlp_proto::{Span, hex_encode, id_bytes, kv_int, kv_str};
    let total = tokens.total().unwrap_or(i64::MAX);
    let cache_write = match (tokens.cache_write_5m, tokens.cache_write_1h) {
        (Some(short), Some(long)) => Some(short.saturating_add(long)),
        (short, long) => short.or(long),
    };
    let writer = subagent.writer(session_id);
    let trace_key = format!(
        "usage\0{client_name}\0history-import\0{agent_id}\0{writer}\0{record_key}\0{id_model}"
    );
    let trace_id = id_bytes(&trace_key, 16);
    let span_id = usage_span_id_bytes(&hex_encode(&trace_id));
    let mut attrs = vec![
        kv_str("aigentrail.evidence.kind", "execution"),
        kv_str("gen_ai.operation.name", "invoke_agent"),
        kv_str("aigentrail.agent.id", agent_id),
        kv_str("gen_ai.agent.id", agent_id),
        kv_str("agent.name", agent_id),
        kv_str("gen_ai.agent.name", agent_id),
        kv_str("session.id", session_id),
        kv_str("source", client_name),
        kv_str("input.value", format!("Model usage: {model}")),
        kv_str("output.value", format!("1 model call, {total} tokens")),
        kv_str("aigentrail.invocation.status", "ok"),
        kv_str("gentrail.usage.record", "true"),
        kv_str("gentrail.usage.turn_id", turn_id),
        kv_str("gen_ai.request.model", model),
        kv_int("gentrail.usage.calls", 1),
        kv_int("gen_ai.usage.total_tokens", total),
        // Always answer. A missing value means that an older client didn't
        // look, and must not read as "no subagents".
        kv_str(
            "gentrail.usage.subagent",
            if subagent.is_subagent {
                "true"
            } else {
                "false"
            },
        ),
    ];
    attrs.extend(
        [
            ("gen_ai.usage.input_tokens", tokens.input),
            ("gen_ai.usage.output_tokens", tokens.output),
            ("gentrail.usage.cache_read_tokens", tokens.cache_read),
            ("gen_ai.usage.cache_read.input_tokens", tokens.cache_read),
            ("gen_ai.usage.cache_creation.input_tokens", cache_write),
            (
                "gentrail.usage.cache_write_5m_tokens",
                tokens.cache_write_5m,
            ),
            (
                "gentrail.usage.cache_write_1h_tokens",
                tokens.cache_write_1h,
            ),
        ]
        .into_iter()
        .filter_map(|(key, count)| Some(kv_int(key, count?))),
    );
    // Left out if the session doesn't say it.
    attrs.extend(requested_by.map(|who| kv_str("gentrail.usage.requested_by", who.name())));
    attrs.extend(subagent.extra_attrs());
    attrs.extend(project);
    Span {
        trace_id,
        span_id,
        parent_span_id: Vec::new(),
        name: "Model usage".to_owned(),
        kind: 1,
        start_time_unix_nano: at_ns,
        end_time_unix_nano: at_ns,
        status: None,
        attributes: attrs,
    }
}

pub(super) fn usage_span_id_bytes(trace_id_hex: &str) -> Vec<u8> {
    otlp_proto::id_bytes(&format!("{trace_id_hex}:Model usage"), 8)
}
