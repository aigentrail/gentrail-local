//! A pre-tool decision and a reported result are different evidence. Only a
//! result with native session and call IDs can be joined to a historical call.
use super::{
    Connection, DecideRequest, DecideResponse, SubagentMeta, attr_int, attr_str,
    build_tool_observation_spans, decide_prepared, hex_id, http_with_timeout,
    sanitize_decision_args, sanitize_tool_args, tool_observation_trace_id, unreachable_response,
};
use gentrail_core::{result_size::result_characters, risk::SentKinds};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A slow collector must not erase a decision by exhausting the host timeout.
const HOOK_TIMEOUT: Duration = Duration::from_millis(750);

#[derive(Deserialize)]
pub struct Event<'a> {
    pub hook_event_name: String,
    tool_name: String,
    session_id: Option<String>,
    #[serde(alias = "tool_call_id", alias = "call_id", alias = "toolCallId")]
    tool_use_id: Option<String>,
    #[serde(
        alias = "parentSessionId",
        alias = "parent_session",
        alias = "parentSession",
        alias = "parent_thread_id",
        alias = "parentConversationId"
    )]
    parent_session_id: Option<String>,
    #[serde(
        alias = "parentToolCallId",
        alias = "parent_tool_use_id",
        alias = "parentToolUseId"
    )]
    parent_tool_call_id: Option<String>,
    #[serde(
        default,
        alias = "isSubagent",
        alias = "subagent",
        alias = "is_sidechain",
        alias = "isSidechain"
    )]
    is_subagent: bool,
    #[serde(borrow)]
    tool_input: Option<&'a RawValue>,
    #[serde(default)]
    tool_response: Value,
    /// Counted by the pi and omp extension, which never passes the result on.
    result_characters: Option<u64>,
}

fn native_id(id: Option<&str>) -> Option<&str> {
    id.filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
}

pub(super) fn fresh_id() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

pub struct Check<'a> {
    pub session: String,
    observation_trace_id: Option<String>,
    request: DecideRequest,
    prepared: &'a [u8],
}

impl Event<'_> {
    fn args(&self) -> Option<Value> {
        serde_json::from_str(self.tool_input?.get()).ok()
    }

    /// The workspace's controls on this call. Returns what to tell the agent if
    /// one of them stops it.
    pub fn check_controls(&self, home: &Path, conn: &Connection) -> Option<String> {
        super::guard_controls::before_call(
            home,
            conn,
            native_id(self.session_id.as_deref()),
            &self.tool_name,
            self.tool_input.map_or("", RawValue::get).as_bytes(),
        )
    }

    /// Feeds the control that pauses a failing tool.
    pub fn count_result(&self, home: &Path, conn: &Connection) {
        let failed = match self.hook_event_name.as_str() {
            "PostToolUse" => false,
            "PostToolUseFailure" => true,
            _ => return,
        };
        super::guard_controls::after_call(home, conn, &self.tool_name, failed);
    }

    pub fn check(&self, conn: &Connection) -> Option<Check<'_>> {
        if self.tool_name.trim().is_empty() || self.tool_name.len() > 256 {
            return None;
        }
        let session = native_id(self.session_id.as_deref());
        let call = native_id(self.tool_use_id.as_deref());
        // Random fallbacks keep separate attempts distinct, but cannot
        // correlate a policy check with a later execution.
        let observation_trace_id = session.zip(call).map(|(session, call)| {
            tool_observation_trace_id(&conn.agent_id, &conn.client, session, call)
        });
        let session = session.map(str::to_owned).or_else(fresh_id)?;
        let call = call.map(str::to_owned).or_else(fresh_id)?;
        let request_id = hex_id(
            &json!([conn.client, "", conn.agent_id, session, call]).to_string(),
            32,
        );
        let invocation_id = hex_id(&format!("{}\0{session}\0{request_id}", conn.agent_id), 16);
        let prepared = self.tool_input.map_or("{}", RawValue::get);
        if !prepared.starts_with('{') {
            return None;
        }
        let request = DecideRequest {
            event_type: "tool_call".into(),
            tool_name: self.tool_name.clone(),
            // Let the server resolve its own registry ID. A native tool-use ID
            // identifies an attempt, not a registry entry.
            tool_id: String::new(),
            tool_args: self.args().map_or_else(
                || json!({}),
                |args| sanitize_decision_args(&conn.client, &args),
            ),
            agent_id: conn.agent_id.clone(),
            invocation_id,
            request_id,
        };
        Some(Check {
            session,
            observation_trace_id,
            request,
            prepared: prepared.as_bytes(),
        })
    }

    pub fn report_result(&self, conn: &Connection) {
        let (Some(session), Some(call)) = (
            native_id(self.session_id.as_deref()),
            native_id(self.tool_use_id.as_deref()),
        ) else {
            // Let the history importer own results that cannot be correlated.
            return;
        };
        if self.tool_name.trim().is_empty() || self.tool_name.len() > 256 {
            return;
        }
        let is_error =
            self.hook_event_name == "PostToolUseFailure" || super::tool_failed(&self.tool_response);
        let parent_session = self
            .parent_session_id
            .as_deref()
            .and_then(super::clean_session_ref)
            .filter(|p| p != session);
        let parent_call = native_id(self.parent_tool_call_id.as_deref()).map(str::to_owned);
        let subagent = SubagentMeta {
            is_subagent: self.is_subagent || parent_session.is_some() || parent_call.is_some(),
            is_advisor: false,
            child_session_id: parent_session.as_ref().map(|_| session.to_owned()),
            parent_session_id: parent_session,
            parent_tool_call_id: parent_call,
        };
        let characters = self
            .result_characters
            .or_else(|| result_characters(&self.tool_response.to_string()));
        let effective_session = subagent.parent_session_id.as_deref().unwrap_or(session);
        let spans = build_tool_observation_spans(
            &conn.agent_id,
            &conn.client,
            effective_session,
            call,
            &self.tool_name,
            // The history of the session has the same arguments.
            &self
                .args()
                .map_or_else(|| json!({}), |args| sanitize_tool_args(&conn.client, &args)),
            self.args()
                .map(|args| SentKinds::of(&self.tool_name, &args).to_string()),
            super::ToolResult::new(is_error, characters),
            now_ns(),
            &subagent,
        );
        send(conn, &spans, HOOK_TIMEOUT);
    }
}

impl Check<'_> {
    pub fn decide(&self, conn: &Connection) -> DecideResponse {
        decide_prepared(conn, &self.request, self.prepared)
            .unwrap_or_else(|error| unreachable_response(conn.when_unreachable, &error))
    }

    pub fn report(&self, conn: &Connection, decision: &str, rule: &str, outcome: &str) {
        report_check(
            conn,
            &self.request,
            &self.session,
            decision,
            rule,
            outcome,
            self.observation_trace_id.as_deref(),
        );
    }
}

pub(super) fn report_check(
    conn: &Connection,
    req: &DecideRequest,
    session: &str,
    decision: &str,
    rule: &str,
    outcome: &str,
    observation_trace_id: Option<&str>,
) {
    let name = format!("Policy check: {}", req.tool_name);
    let now = now_ns().to_string();
    let mut input = json!({
        "kind": "policy_check", "tool": req.tool_name, "arguments": sanitize_tool_args(&conn.client, &req.tool_args),
        "request_id": req.request_id, "outcome": outcome, "decision": decision,
        "failure_policy": conn.when_unreachable.as_str()
    });
    if matches!(decision, "ALLOW" | "WARN")
        && let Some(id) = observation_trace_id
    {
        input["observation_trace_id"] = json!(id);
    }
    let mut attrs = vec![
        attr_str("aigentrail.evidence.kind", "policy_check"),
        attr_str("agent.name", &conn.agent_id),
        attr_str("aigentrail.agent.id", &conn.agent_id),
        attr_str("session.id", session),
        attr_str("source", &conn.client),
        attr_str("gentrail.decision", decision),
        attr_str("gentrail.rule", rule),
        attr_str("input.value", &input.to_string()),
        attr_str(
            "output.value",
            &format!("Policy check: {decision}. Tool execution has not been observed."),
        ),
        attr_str("aigentrail.invocation.status", "ok"),
    ];
    if decision == "BLOCK" {
        attrs.push(attr_int("aigentrail.invocation.blocks", 1));
    }
    send(
        conn,
        &[json!({
            "name": name, "kind": 1, "traceId": req.invocation_id,
            "spanId": hex_id(&format!("{}{name}", req.invocation_id), 8),
            "startTimeUnixNano": now, "endTimeUnixNano": now, "attributes": attrs
        })],
        HOOK_TIMEOUT,
    );
}

/// Sends an empty batch, which stores nothing, to learn whether the collector
/// accepts this credential's reports.
pub fn verify_reporting(conn: &Connection) -> Result<(), String> {
    let response = super::http_agent()
        .post(&conn.trace_url())
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .send(br#"{"resourceSpans":[]}"#.as_slice())
        .map_err(|error| format!("live report check failed: {error}"))?;
    match response.status().as_u16() {
        // Another collector may refuse an empty batch after accepting the key.
        200..300 | 400 => Ok(()),
        status => Err(format!("live report check rejected with HTTP {status}")),
    }
}

pub(super) fn send<T: serde::Serialize>(conn: &Connection, spans: &[T], timeout: Duration) {
    let payload = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    attr_str("service.name", "gentrail-local"),
                    attr_str("service.version", env!("CARGO_PKG_VERSION")),
                    attr_str("gentrail.agent_id", &conn.agent_id),
                    attr_str("gentrail.client", &conn.client),
                ]
            },
            "scopeSpans": [{
                "scope": { "name": "gentrail.guard", "version": env!("CARGO_PKG_VERSION") },
                "spans": spans,
            }]
        }]
    });
    if let Ok(body) = serde_json::to_vec(&payload) {
        let _ = http_with_timeout(timeout)
            .post(&conn.trace_url())
            .header("Content-Type", "application/json")
            .header("Authorization", &format!("Bearer {}", conn.api_key))
            .send(body);
    }
}
