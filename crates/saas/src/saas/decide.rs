//! Remote `/api/v1/decide` policy decision client and unreachable fallback.

use super::{Connection, DECIDE_RESPONSE_BYTES_MAX, WhenUnreachable, admission, http_with_timeout};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{Duration, Instant};

/// Three exchanges plus short best-effort reporting fit the native hook deadline.
const EXCHANGES: u32 = 3;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);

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
    /// The ID of the decision, if it is not the one of the request.
    #[serde(skip)]
    pub replaced_by: Option<String>,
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
    let body = admission::proposal(conn, req, prepared, None)?;
    let started = Instant::now();
    let http = http_with_timeout(EXCHANGE_TIMEOUT);
    let mut resp = match send(&http, conn, body) {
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
            replaced_by: None,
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
    let bytes = read(&mut resp).map_err(|e| format!("read decide response: {e}"))?;
    Ok(match admission::decision(&http, conn, req, &bytes)? {
        admission::Checked::Answer(response) => response,
        admission::Checked::RulesChanged(blocked) => {
            decide_again(conn, req, prepared, started).unwrap_or(blocked)
        }
    })
}

/// Asks once for a new decision after the rules changed during the check, within
/// the time that the first three exchanges may take.
fn decide_again(
    conn: &Connection,
    req: &DecideRequest,
    prepared: &[u8],
    started: Instant,
) -> Option<DecideResponse> {
    let left = (EXCHANGE_TIMEOUT * EXCHANGES).checked_sub(started.elapsed())?;
    let http = http_with_timeout(EXCHANGE_TIMEOUT.min(left / EXCHANGES));
    let again = DecideRequest {
        request_id: admission::replacement_id(&req.request_id),
        ..req.clone()
    };
    let body = admission::proposal(conn, &again, prepared, Some(&req.request_id)).ok()?;
    let mut resp = send(&http, conn, body).ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let mut response = admission::replacement(&http, conn, &again, &read(&mut resp).ok()?)?;
    response.replaced_by = Some(again.request_id);
    Some(response)
}

type Response = ureq::http::Response<ureq::Body>;

fn send(http: &ureq::Agent, conn: &Connection, body: Vec<u8>) -> Result<Response, ureq::Error> {
    http.post(&conn.endpoint)
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .send(body)
}

fn read(response: &mut Response) -> Result<Vec<u8>, ureq::Error> {
    response
        .body_mut()
        .with_config()
        .limit(DECIDE_RESPONSE_BYTES_MAX as u64)
        .read_to_vec()
}

pub(super) fn unreachable_response(policy: WhenUnreachable, detail: &str) -> DecideResponse {
    match policy {
        WhenUnreachable::Allow => DecideResponse {
            replaced_by: None,
            outcome: "unavailable".into(),
            rule_id: String::new(),
            revision_id: String::new(),
            decision: "ALLOW".into(),
            rule: "unreachable-allow".into(),
            message: format!("Gentrail SaaS unreachable ({detail}), allowed by policy."),
        },
        WhenUnreachable::Block => DecideResponse {
            replaced_by: None,
            outcome: "unavailable".into(),
            rule_id: String::new(),
            revision_id: String::new(),
            decision: "BLOCK".into(),
            rule: "unreachable-block".into(),
            message: format!("Gentrail SaaS unreachable ({detail}), blocked by policy."),
        },
    }
}
