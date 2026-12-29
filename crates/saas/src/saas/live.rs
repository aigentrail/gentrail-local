//! A pre-tool decision and a reported result are different evidence. Only a
//! result with native session and call IDs can be joined to a historical call.
use super::{
    Connection, DecideRequest, DecideResponse, SubagentMeta, attr_int, attr_str,
    build_tool_observation_spans, decide_prepared, fresh_id, hex_id, sanitize_decision_args,
    sanitize_tool_args, send_live_spans, tool_observation_trace_id, unreachable_response,
};
use engine::{
    agent::Agent, agy_database::trajectory_ids_for_hook, result_size::result_characters,
    risk::SentKinds,
};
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
    /// The subagent that made the call.
    #[serde(default)]
    agent_id: Value,
    #[serde(borrow)]
    tool_input: Option<&'a RawValue>,
    #[serde(default)]
    tool_response: Value,
    /// The adapter for Antigravity sets it, which reports a failure apart from the
    /// result.
    #[serde(default)]
    tool_failed: Value,
    /// Counted by the pi and omp extension, which never passes the result on.
    result_characters: Option<u64>,
}

fn native_id(id: Option<&str>) -> Option<&str> {
    id.filter(|s| !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

/// The IDs that an import gives the same call.
struct HistoryIds {
    /// The session whose file has the call.
    writer: String,
    /// The session that the writer is a helper of.
    parent: Option<String>,
}

pub struct Check<'a> {
    /// The session as the agent names it.
    pub session: String,
    /// The session to report the check in.
    reported_session: String,
    observation_trace_id: Option<String>,
    request: DecideRequest,
    prepared: &'a [u8],
}

impl Event<'_> {
    fn args(&self) -> Option<Value> {
        serde_json::from_str(self.tool_input?.get()).ok()
    }

    fn parent(&self) -> Option<String> {
        self.parent_session_id
            .as_deref()
            .and_then(super::clean_session_ref)
    }

    /// The IDs of a call that its agent names in another way in a hook than in its
    /// history. Without them the workspace would count the call twice. They only
    /// name what is reported, and never take part in a decision.
    fn history_ids(&self, home: &Path, agent: Agent) -> Option<HistoryIds> {
        let session = native_id(self.session_id.as_deref())?;
        let parent = self.parent().filter(|parent| parent != session);
        let (writer, parent) = match agent {
            Agent::Agy => {
                let [writer, above] =
                    trajectory_ids_for_hook(home, [Some(session), parent.as_deref()]);
                let known = |id: Option<String>| id.filter(|id| native_id(Some(id)).is_some());
                (
                    known(writer).unwrap_or_else(|| session.to_owned()),
                    known(above).or(parent),
                )
            }
            // A hook of a Codex subagent names the session above it, and `agent_id` is
            // the subagent's own session, which has a file of its own. Claude Code has
            // `agent_id` too, but keeps the session above in the subagent's records.
            Agent::Codex => {
                let own = native_id(self.agent_id.as_str()).filter(|own| *own != session)?;
                (own.to_owned(), Some(session.to_owned()))
            }
            Agent::Claude | Agent::Pi | Agent::Omp => return None,
        };
        Some(HistoryIds {
            parent: parent.filter(|parent| *parent != writer),
            writer,
        })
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
            reported_session: session.clone(),
            session,
            observation_trace_id,
            request,
            prepared: prepared.as_bytes(),
        })
    }

    /// Names the call in the report of a check as its history does. Call this after
    /// the decision, because it can read a file.
    pub fn name_for_history(
        &self,
        check: &mut Check<'_>,
        home: &Path,
        agent: Agent,
        conn: &Connection,
    ) {
        let Some(ids) = self.history_ids(home, agent) else {
            return;
        };
        check.observation_trace_id = native_id(self.tool_use_id.as_deref())
            .map(|call| tool_observation_trace_id(&conn.agent_id, &conn.client, &ids.writer, call));
        check.reported_session = ids.parent.unwrap_or(ids.writer);
    }

    pub fn report_result(&self, home: &Path, agent: Agent, conn: &Connection) {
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
        let is_error = self.hook_event_name == "PostToolUseFailure"
            || self.tool_failed == true
            || super::tool_failed(&self.tool_response);
        let ids = self.history_ids(home, agent).unwrap_or_else(|| HistoryIds {
            writer: session.to_owned(),
            parent: self.parent().filter(|parent| parent != session),
        });
        let session = ids.writer.as_str();
        let parent_session = ids.parent;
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
        send_live_spans(conn, &spans, HOOK_TIMEOUT);
    }
}

impl Check<'_> {
    /// Asks the server. The report then names the decision that counts.
    pub fn decide(&mut self, conn: &Connection) -> DecideResponse {
        let response = decide_prepared(conn, &self.request, self.prepared)
            .unwrap_or_else(|error| unreachable_response(conn.when_unreachable, &error));
        if let Some(id) = &response.replaced_by {
            self.request.request_id.clone_from(id);
        }
        response
    }

    pub fn report(&self, conn: &Connection, decision: &str, rule: &str, outcome: &str) {
        report_check(
            conn,
            &self.request,
            &self.reported_session,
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
    send_live_spans(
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
