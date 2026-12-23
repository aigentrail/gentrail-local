//! The operation_v1 decision may require two same-origin exchanges. Only a
//! matching, unexpired consumption receipt authorizes that execution attempt.
use super::{Connection, DecideRequest, DecideResponse, Decision};
use aws_lc_rs::hmac;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

const PROTOCOL: &str = "operation_v1";

pub(super) fn proposal(
    conn: &Connection,
    req: &DecideRequest,
    prepared: &[u8],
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
) -> Option<Receipt> {
    let uri: ureq::http::Uri = conn.endpoint.parse().ok()?;
    let target = format!("{}://{}{path}", uri.scheme_str()?, uri.authority()?);
    // The response cannot choose another host, path or request ID.
    if link != path && link != target {
        return None;
    }
    let mut response = http
        .post(&target)
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .header("Content-Type", "application/json")
        .send(json!({"proposal_hash": hash}).to_string().as_bytes())
        .ok()?;
    if response.status().as_u16() != 200 {
        return None;
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_vec()
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn authorize(http: &ureq::Agent, conn: &Connection, request: &str, resource: &Value) -> bool {
    let Ok(link) = serde_json::from_value::<Link>(resource.clone()) else {
        return false;
    };
    if !link.required
        || link.protocol != PROTOCOL
        || !digest(&link.proposal_hash)
        || !request
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    let path = format!("/api/v1/decisions/{request}/admission");
    let Some(reserved) = exchange(http, conn, &path, &link.reserve_url, &link.proposal_hash) else {
        return false;
    };
    if !reserved.valid(request, "reserved") || reserved.execution_authorized {
        return false;
    }
    // Never retry consumption. An interrupted response has an unknown outcome.
    let Some(consumed) = exchange(
        http,
        conn,
        &format!("{path}/consume"),
        &reserved.consume_url,
        &link.proposal_hash,
    ) else {
        return false;
    };
    consumed.valid(request, "consumed")
        && consumed.execution_authorized
        && consumed.reservation.expires_at <= reserved.reservation.expires_at
        && consumed.reservation.policy_digest == reserved.reservation.policy_digest
}

pub(super) fn decision(
    http: &ureq::Agent,
    conn: &Connection,
    req: &DecideRequest,
    bytes: &[u8],
) -> Result<DecideResponse, String> {
    let raw: Value = serde_json::from_slice(bytes).map_err(|_| "invalid decision response")?;
    let mut response: DecideResponse =
        serde_json::from_value(raw.clone()).map_err(|_| "invalid decision response")?;
    let decision = response.parsed_decision();
    if decision == Decision::Block {
        return Ok(response);
    }
    // Older servers return a bare decision. If the server speaks the new
    // protocol, never treat missing admission information as legacy success.
    let legacy = raw.get("admission").is_none() && raw.get("outcome").is_none();
    if raw
        .get("request_id")
        .is_some_and(|id| id != &req.request_id)
        || (!legacy
            && (raw["outcome"] != "verified"
                || raw["request_id"] != req.request_id
                || !authorize(http, conn, &req.request_id, &raw["admission"])))
    {
        response.decision = "BLOCK".into();
        response.rule = "admission-unconfirmed".into();
        response.outcome = "unavailable".into();
        response.message = "Gentrail could not confirm authorization for this attempt. Check its status before trying again.".into();
    }
    Ok(response)
}
