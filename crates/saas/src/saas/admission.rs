//! The operation_v1 decision may require two same-origin exchanges. Only a
//! matching, unexpired consumption receipt authorizes that execution attempt.
//! If an exchange gets no answer, `WhenUnreachable` decides, as for the decision.
use super::{
    Connection, DecideRequest, DecideResponse, Decision, WhenUnreachable, hex_id,
    unreachable_response,
};
use aws_lc_rs::hmac;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

const PROTOCOL: &str = "operation_v1";
/// The server's word for a step that it could not look up. It names every
/// refusal, such as a used-up quota, with another outcome.
const NOT_LOOKED_UP: &str = "quota_unavailable";
/// The server's word for a rule change after the decision that only a new
/// decision can judge. The server has closed the attempt for good.
const RULES_CHANGED: &str = "policy_changed";

/// Why a later step did not authorize the attempt.
enum Failure {
    /// No usable answer came back, so nothing is known about the attempt.
    Unavailable(String),
    /// The server refused, or its answer does not fit this attempt.
    Refused,
    /// The server refused because the rules changed during the check.
    RulesChanged,
}

/// How the first decision and its admission ended.
pub(super) enum Checked {
    Answer(DecideResponse),
    /// The response blocks the call unless a new decision lets it run.
    RulesChanged(DecideResponse),
}

pub(super) fn proposal(
    conn: &Connection,
    req: &DecideRequest,
    prepared: &[u8],
    replaced: Option<&str>,
) -> Result<Vec<u8>, String> {
    if req.request_id.is_empty()
        || req.request_id.len() > 256
        || req.tool_name.trim().is_empty()
        || req.tool_name.len() > 256
        || req.tool_id.len() > 256
        || req.agent_id != conn.agent_id
        || !req.tool_args.is_object()
    {
        return Err("invalid tool decision identity or arguments".into());
    }
    // Match the SDK's JSON header encoding, including Go's HTML escaping.
    // The exact prepared object stays local, independent of the redacted view.
    let header = json!([
        "gentrail.execution.v1",
        req.request_id,
        req.tool_id,
        req.tool_name
    ])
    .to_string()
    .replace('&', "\\u0026")
    .replace('<', "\\u003c")
    .replace('>', "\\u003e")
    .replace('\u{2028}', "\\u2028")
    .replace('\u{2029}', "\\u2029");
    let key = hmac::Key::new(hmac::HMAC_SHA256, conn.api_key.as_bytes());
    let mut mac = hmac::Context::with_key(&key);
    mac.update(header.as_bytes());
    mac.update(&[0]);
    mac.update(prepared);
    let commitment: String = mac
        .sign()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut body = serde_json::to_value(req).map_err(|_| "could not encode decision request")?;
    body["admission_protocol"] = json!(PROTOCOL);
    body["execution_commitment"] = json!(commitment);
    if let Some(replaced) = replaced {
        body["parent_request_id"] = json!(replaced);
    }
    serde_json::to_vec(&body).map_err(|_| "could not encode decision request".into())
}

fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Deserialize)]
struct Link {
    required: bool,
    protocol: String,
    proposal_hash: String,
    reserve_url: String,
}

#[derive(Deserialize)]
struct Receipt {
    outcome: String,
    execution_authorized: bool,
    #[serde(default)]
    consume_url: String,
    reservation: Reservation,
}

#[derive(Deserialize)]
struct Reservation {
    request_id: String,
    state: String,
    expires_at: u64,
    policy_digest: String,
}

impl Receipt {
    fn valid(&self, request: &str, state: &str) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.outcome == "verified"
            && self.reservation.request_id == request
            && self.reservation.state == state
            && digest(&self.reservation.policy_digest)
            && now > 0
            && (1..=30).contains(&self.reservation.expires_at.saturating_sub(now))
    }
}

fn exchange(
    http: &ureq::Agent,
    conn: &Connection,
    path: &str,
    link: &str,
    hash: &str,
) -> Result<Receipt, Failure> {
    let target = conn
        .endpoint
        .parse::<ureq::http::Uri>()
        .ok()
        .and_then(|uri| {
            Some(format!(
                "{}://{}{path}",
                uri.scheme_str()?,
                uri.authority()?
            ))
        })
        .ok_or(Failure::Refused)?;
    // The response cannot choose another host, path or request ID.
    if link != path && link != target {
        return Err(Failure::Refused);
    }
    let mut response = http
        .post(&target)
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .header("Content-Type", "application/json")
        .send(json!({"proposal_hash": hash}).to_string().as_bytes())
        .map_err(|error| Failure::Unavailable(error.to_string()))?;
    match response.status().as_u16() {
        200 => {}
        status @ (429 | 500..) => return Err(Failure::Unavailable(format!("HTTP {status}"))),
        _ => return Err(Failure::Refused),
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_vec()
        .map_err(|error| match error {
            ureq::Error::BodyExceedsLimit(_) => Failure::Refused,
            error => Failure::Unavailable(error.to_string()),
        })?;
    let answer: Value = serde_json::from_slice(&bytes).map_err(|_| Failure::Refused)?;
    if answer["outcome"] == NOT_LOOKED_UP {
        return Err(Failure::Unavailable("the server could not check it".into()));
    }
    if answer["outcome"] == RULES_CHANGED {
        return Err(Failure::RulesChanged);
    }
    serde_json::from_value(answer).map_err(|_| Failure::Refused)
}

fn authorize(
    http: &ureq::Agent,
    conn: &Connection,
    request: &str,
    resource: &Value,
) -> Result<(), Failure> {
    let link: Link = serde_json::from_value(resource.clone()).map_err(|_| Failure::Refused)?;
    if !link.required
        || link.protocol != PROTOCOL
        || !digest(&link.proposal_hash)
        || !request
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Failure::Refused);
    }
    let path = format!("/api/v1/decisions/{request}/admission");
    let reserved = exchange(http, conn, &path, &link.reserve_url, &link.proposal_hash)?;
    if !reserved.valid(request, "reserved") || reserved.execution_authorized {
        return Err(Failure::Refused);
    }
    // Never retry consumption. An interrupted response has an unknown outcome.
    let consumed = exchange(
        http,
        conn,
        &format!("{path}/consume"),
        &reserved.consume_url,
        &link.proposal_hash,
    )?;
    if consumed.valid(request, "consumed")
        && consumed.execution_authorized
        && consumed.reservation.expires_at <= reserved.reservation.expires_at
        && consumed.reservation.policy_digest == reserved.reservation.policy_digest
    {
        Ok(())
    } else {
        Err(Failure::Refused)
    }
}

/// The ID of the one decision that may replace the attempt `request`. It is
/// derived, so a hook that runs again for the same call finds the attempt it used.
pub(super) fn replacement_id(request: &str) -> String {
    hex_id(&json!(["gentrail.recheck.v1", request]).to_string(), 32)
}

pub(super) fn decision(
    http: &ureq::Agent,
    conn: &Connection,
    req: &DecideRequest,
    bytes: &[u8],
) -> Result<Checked, String> {
    let raw: Value = serde_json::from_slice(bytes).map_err(|_| "invalid decision response")?;
    let mut response: DecideResponse =
        serde_json::from_value(raw.clone()).map_err(|_| "invalid decision response")?;
    let decision = response.parsed_decision();
    if decision == Decision::Block {
        return Ok(Checked::Answer(response));
    }
    // Older servers return a bare decision. If the server speaks the new
    // protocol, never treat missing admission information as legacy success.
    let legacy = raw.get("admission").is_none() && raw.get("outcome").is_none();
    let other_request = raw
        .get("request_id")
        .is_some_and(|id| id != &req.request_id);
    let confirmed = if !other_request && legacy {
        Ok(())
    } else {
        confirm(http, conn, req, &raw)
    };
    let Err(failure) = confirmed else {
        return Ok(Checked::Answer(response));
    };
    // The policy already let this call through. Without an answer to a later
    // step, the setting for an unreachable server decides, as in the first step.
    if let Failure::Unavailable(detail) = &failure
        && conn.when_unreachable == WhenUnreachable::Allow
    {
        match decision {
            Decision::Allow => {
                return Ok(Checked::Answer(unreachable_response(
                    conn.when_unreachable,
                    &format!("could not confirm the decision: {detail}"),
                )));
            }
            Decision::Warn => {
                response.outcome = "unavailable".into();
                return Ok(Checked::Answer(response));
            }
            // An approval is never assumed.
            Decision::Ask | Decision::Block => {}
        }
    }
    response.decision = "BLOCK".into();
    response.rule = "admission-unconfirmed".into();
    response.outcome = "unavailable".into();
    response.message = "Gentrail could not confirm authorization for this attempt. Check its status before trying again.".into();
    // A second decision about a held call would ask for a second approval.
    Ok(
        if matches!(failure, Failure::RulesChanged) && decision != Decision::Ask {
            Checked::RulesChanged(response)
        } else {
            Checked::Answer(response)
        },
    )
}

fn confirm(
    http: &ureq::Agent,
    conn: &Connection,
    req: &DecideRequest,
    raw: &Value,
) -> Result<(), Failure> {
    if raw["outcome"] != "verified" || raw["request_id"] != req.request_id {
        return Err(Failure::Refused);
    }
    authorize(http, conn, &req.request_id, &raw["admission"])
}

/// Reads the decision that replaces a closed attempt. It either stops the call
/// or confirms every step. Everything else, an outage too, is `None`, because the
/// server did refuse the first attempt.
pub(super) fn replacement(
    http: &ureq::Agent,
    conn: &Connection,
    req: &DecideRequest,
    bytes: &[u8],
) -> Option<DecideResponse> {
    let raw: Value = serde_json::from_slice(bytes).ok()?;
    let response: DecideResponse = serde_json::from_value(raw.clone()).ok()?;
    if response.parsed_decision() != Decision::Block {
        confirm(http, conn, req, &raw).ok()?;
    }
    Some(response)
}
