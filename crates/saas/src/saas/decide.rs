//! Remote `/api/v1/decide` policy decision client and unreachable fallback.

use super::{Connection, DECIDE_RESPONSE_BYTES_MAX, WhenUnreachable, admission, http_with_timeout};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecideRequest {
    pub event_type: String,
    pub tool_name: String,
    pub tool_id: String,
    pub tool_args: Value,
    pub agent_id: String,
    pub invocation_id: String,
    pub request_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block,
    Warn,
    Ask,
}

impl Decision {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            // The server has recorded the call and lets it run.
            "ALLOW" | "LOG" => Self::Allow,
            "BLOCK" | "DENY" | "GATE" => Self::Block,
            "WARN" => Self::Warn,
            "ASK" | "APPROVAL" => Self::Ask,
            _ => Self::Block,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct DecideResponse {
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub revision_id: String,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub message: String,
}

impl DecideResponse {
    pub fn parsed_decision(&self) -> Decision {
        Decision::parse(&self.decision)
    }
}

/// Calls `POST /api/v1/decide` and applies the connection's `WhenUnreachable` policy on outage/5xx.
pub fn decide(conn: &Connection, req: &DecideRequest) -> Result<DecideResponse, String> {
    let prepared = serde_json::to_vec(&req.tool_args).map_err(|_| "invalid prepared arguments")?;
    decide_prepared(conn, req, &prepared)
}

pub(super) fn decide_prepared(
    conn: &Connection,
    req: &DecideRequest,
    prepared: &[u8],
) -> Result<DecideResponse, String> {
    conn.validate()?;
    let body = admission::proposal(conn, req, prepared)?;
    // Three exchanges plus short best-effort reporting fit the native hook deadline.
    let http = http_with_timeout(Duration::from_secs(3));
    let result = http
        .post(&conn.endpoint)
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .send(body);
    let mut resp = match result {
        Ok(resp) => resp,
        Err(err) => {
            return Ok(unreachable_response(
                conn.when_unreachable,
                &err.to_string(),
            ));
        }
    };
    let status = resp.status().as_u16();
    if status >= 500 {
        return Ok(unreachable_response(
            conn.when_unreachable,
            &format!("HTTP {status}"),
        ));
    }
    if matches!(status, 401 | 403 | 410) {
        // Account/org deleted or key revoked: go silent instead of spamming or blocking.
        return Ok(DecideResponse {
            outcome: "unavailable".into(),
            rule_id: String::new(),
            revision_id: String::new(),
            decision: "ALLOW".into(),
            rule: "account-inactive".into(),
            message: String::new(),
        });
    }
    if status != 200 {
        return Err(format!("decide endpoint returned HTTP {status}"));
    }
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(DECIDE_RESPONSE_BYTES_MAX as u64)
        .read_to_vec()
        .map_err(|e| format!("read decide response: {e}"))?;
    admission::decision(&http, conn, req, &bytes)
}

pub(super) fn unreachable_response(policy: WhenUnreachable, detail: &str) -> DecideResponse {
    match policy {
        WhenUnreachable::Allow => DecideResponse {
            outcome: "unavailable".into(),
            rule_id: String::new(),
            revision_id: String::new(),
            decision: "ALLOW".into(),
            rule: "unreachable-allow".into(),
            message: format!("Gentrail SaaS unreachable ({detail}), allowed by policy."),
        },
        WhenUnreachable::Block => DecideResponse {
            outcome: "unavailable".into(),
            rule_id: String::new(),
            revision_id: String::new(),
            decision: "BLOCK".into(),
            rule: "unreachable-block".into(),
            message: format!("Gentrail SaaS unreachable ({detail}), blocked by policy."),
        },
    }
}
