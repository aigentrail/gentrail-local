//! A pre-tool decision and a reported result are different evidence. Only a
//! result with native session and call IDs can be joined to a historical call.
use super::{
    Connection, DecideRequest, DecideResponse, attr_int, attr_str, build_tool_observation_spans,
    decide_prepared, hex_id, http_with_timeout, sanitize_tool_args, tool_observation_trace_id,
    unreachable_response,
};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
pub(crate) struct Event<'a> {
    pub hook_event_name: String,
    tool_name: String,
    session_id: Option<String>,
    #[serde(alias = "tool_call_id", alias = "call_id", alias = "toolCallId")]
    tool_use_id: Option<String>,
    #[serde(borrow)]
    tool_input: Option<&'a RawValue>,
    #[serde(default)]
    tool_response: Value,
}

fn native_id(id: Option<&str>) -> Option<&str> {
    id.filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
}

fn fresh_id() -> Option<String> {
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

fn failed(response: &Value) -> bool {
    response["isError"] == true
        || response["is_error"] == true
        || response["success"] == false
        || ["exit_code", "exitCode"]
            .iter()
            .any(|key| response[key].as_i64().is_some_and(|code| code != 0))
        || match &response["error"] {
            Value::Null | Value::Bool(false) => false,
            Value::String(s) => !s.trim().is_empty(),
            Value::Object(o) => !o.is_empty(),
            _ => true,
        }
}

pub(crate) struct Check<'a> {
    pub session: String,
    observation_trace_id: Option<String>,
    request: DecideRequest,
    prepared: &'a [u8],
}

impl Event<'_> {
    fn args(&self) -> Value {
        self.tool_input
            .and_then(|raw| serde_json::from_str(raw.get()).ok())
            .map(|value| sanitize_tool_args(&value))
            .unwrap_or_else(|| json!({}))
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
            tool_args: self.args(),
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
        let is_error = self.hook_event_name == "PostToolUseFailure" || failed(&self.tool_response);
        let spans = build_tool_observation_spans(
            &conn.agent_id,
            &conn.client,
            session,
            call,
            &self.tool_name,
            &self.args(),
            is_error,
            now_ns(),
            &[],
        );
        send(conn, &spans);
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
        "kind": "policy_check", "tool": req.tool_name, "arguments": sanitize_tool_args(&req.tool_args),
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
    );
}

fn send(conn: &Connection, spans: &[Value]) {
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
    // A slow collector must not erase a decision by exhausting the host timeout.
    if let Ok(body) = serde_json::to_vec(&payload) {
        let _ = http_with_timeout(Duration::from_millis(750))
            .post(&conn.trace_url())
            .header("Content-Type", "application/json")
            .header("Authorization", &format!("Bearer {}", conn.api_key))
            .send(body);
    }
}
