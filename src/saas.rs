//! Connected-agent SaaS parity: typed `Connection` persistence, `/api/v1/access`
//! verification, `/api/v1/decide` policy enforcement, and OTLP/HTTP JSON trace
//! export (`POST /v1/traces`) across all five harnesses (including OMP).

use crate::{fix::Agent, report::Report, scope::Scope};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

pub const CONNECTION_BYTES_MAX: usize = 64 * 1024;
pub const DECIDE_RESPONSE_BYTES_MAX: usize = 2 * 1024 * 1024;
pub const INSTALLED_APPROVAL_WAIT_SECONDS: u32 = 300;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WhenUnreachable {
    #[default]
    Allow,
    Block,
}

impl WhenUnreachable {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "allow" => Ok(Self::Allow),
            "block" => Ok(Self::Block),
            _ => Err("--when-unreachable must be allow or block".into()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub client: String,
    pub agent_id: String,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_endpoint: Option<String>,
    pub api_key: String,
    #[serde(default)]
    pub when_unreachable: WhenUnreachable,
    #[serde(default)]
    pub approval_wait_seconds: u32,
}

impl Connection {
    pub fn new(
        agent: Agent,
        server: &str,
        api_key: &str,
        ingest: Option<&str>,
        when_unreachable: WhenUnreachable,
    ) -> Result<Self, String> {
        let mut conn = Self {
            client: agent.name().to_owned(),
            agent_id: format!("gentrail-{}", agent.name()),
            endpoint: server.trim().to_owned(),
            ingest_endpoint: ingest.map(|s| s.trim().to_owned()),
            api_key: api_key.trim().to_owned(),
            when_unreachable,
            approval_wait_seconds: 0,
        };
        conn.normalize();
        conn.validate()?;
        Ok(conn)
    }

    pub fn normalize(&mut self) {
        self.client = self.client.trim().to_ascii_lowercase();
        self.agent_id = self.agent_id.trim().to_owned();
        self.endpoint = normalize_endpoint(&self.endpoint, "/api/v1/decide");
        self.ingest_endpoint = self
            .ingest_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| normalize_endpoint(s, "/v1/traces"));
        self.api_key = self.api_key.trim().to_owned();
    }

    pub fn validate(&self) -> Result<(), String> {
        Agent::parse(&self.client)?;
        if self.agent_id.is_empty() || self.agent_id.len() > 200 {
            return Err("agent_id must contain 1 to 200 characters".into());
        }
        validate_url(&self.endpoint)?;
        if let Some(ingest) = &self.ingest_endpoint {
            validate_url(ingest)?;
        }
        if self.api_key.is_empty()
            || self.api_key.len() > 4096
            || self
                .api_key
                .bytes()
                .any(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            return Err("API key must be non-empty without whitespace".into());
        }
        if self.approval_wait_seconds > INSTALLED_APPROVAL_WAIT_SECONDS {
            return Err(format!(
                "approval_wait_seconds must be <= {INSTALLED_APPROVAL_WAIT_SECONDS}"
            ));
        }
        let encoded = serde_json::to_vec(self).map_err(|e| format!("encode connection: {e}"))?;
        if encoded.len() > CONNECTION_BYTES_MAX {
            return Err("connection config exceeds 64 KiB limit".into());
        }
        Ok(())
    }

    pub fn access_url(&self) -> String {
        let base = self
            .endpoint
            .strip_suffix("/api/v1/decide")
            .unwrap_or(&self.endpoint)
            .trim_end_matches('/');
        format!("{base}/api/v1/access")
    }

    pub fn policy_bundle_url(&self) -> String {
        let base = self
            .endpoint
            .strip_suffix("/api/v1/decide")
            .unwrap_or(&self.endpoint)
            .trim_end_matches('/');
        format!("{base}/api/v1/policy-bundle")
    }

    pub fn trace_url(&self) -> String {
        if let Some(ingest) = &self.ingest_endpoint {
            return ingest.clone();
        }
        let base = self
            .endpoint
            .strip_suffix("/api/v1/decide")
            .unwrap_or(&self.endpoint)
            .trim_end_matches('/');
        format!("{base}/v1/traces")
    }

    pub fn save(&self, home: &Path) -> Result<PathBuf, String> {
        self.validate()?;
        let gentrail_dir = home.join(".gentrail");
        let dir = connections_dir(home);
        fs::create_dir_all(&dir).map_err(|e| format!("create connections dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&gentrail_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod .gentrail dir: {e}"))?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod connections dir: {e}"))?;
        }
        let path = dir.join(format!("{}.json", self.client));
        if path.exists() && path.is_symlink() {
            return Err("refusing to write connection through symlink".into());
        }
        let account = format!("{}:{}", hex_id(&home.to_string_lossy(), 8), self.client);
        let mut to_write = self.clone();
        if crate::credstore::store(&account, &self.api_key) {
            to_write.api_key = crate::credstore::KEYCHAIN_SENTINEL.to_owned();
        }
        let payload = serde_json::to_vec_pretty(&to_write)
            .map_err(|e| format!("serialize connection: {e}"))?;
        let tmp = dir.join(format!(".{}.json.tmp", self.client));
        let mut file = fs::File::create(&tmp).map_err(|e| format!("create temp file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod connection file: {e}"))?;
        }
        file.write_all(&payload)
            .map_err(|e| format!("write connection: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync connection: {e}"))?;
        fs::rename(&tmp, &path).map_err(|e| format!("commit connection: {e}"))?;
        Ok(path)
    }

    pub fn load(home: &Path, agent: Agent) -> Result<Option<Self>, String> {
        let path = connections_dir(home).join(format!("{}.json", agent.name()));
        if !path.exists() {
            return Ok(None);
        }
        if path.is_symlink() {
            return Err("refusing to read connection through symlink".into());
        }
        let raw = fs::read(&path).map_err(|e| format!("read connection: {e}"))?;
        if raw.len() > CONNECTION_BYTES_MAX {
            return Err("connection file exceeds 64 KiB limit".into());
        }
        let mut conn: Self =
            serde_json::from_slice(&raw).map_err(|e| format!("parse connection: {e}"))?;
        if conn.api_key == crate::credstore::KEYCHAIN_SENTINEL {
            let account = format!("{}:{}", hex_id(&home.to_string_lossy(), 8), conn.client);
            conn.api_key = crate::credstore::load(&account).ok_or_else(|| {
                format!(
                    "SaaS API key for {} not found in OS keychain; run `gentrail saas login`",
                    conn.client
                )
            })?;
        }
        conn.normalize();
        conn.validate()?;
        Ok(Some(conn))
    }

    pub fn list(home: &Path) -> Result<Vec<Self>, String> {
        let mut out = Vec::new();
        for agent in Agent::ALL {
            if let Some(conn) = Self::load(home, agent)? {
                out.push(conn);
            }
        }
        Ok(out)
    }

    pub fn remove(home: &Path, agent: Agent) -> Result<bool, String> {
        let account = format!("{}:{}", hex_id(&home.to_string_lossy(), 8), agent.name());
        crate::credstore::delete(&account);
        let path = connections_dir(home).join(format!("{}.json", agent.name()));
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(&path).map_err(|e| format!("remove connection: {e}"))?;
        Ok(true)
    }
}

fn connections_dir(home: &Path) -> PathBuf {
    home.join(".gentrail").join("connections")
}

fn normalize_endpoint(raw: &str, suffix: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.ends_with(suffix) {
        trimmed.to_owned()
    } else {
        format!("{trimmed}{suffix}")
    }
}

fn validate_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://localhost:")
        || url.starts_with("http://[::1]:")
    {
        return Ok(());
    }
    Err(format!(
        "endpoint must use https:// (or loopback http:// for local testing): {url}"
    ))
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(HTTP_TIMEOUT))
        .http_status_as_error(false)
        .build()
        .into()
}

/// Verifies credentials against `GET <server>/api/v1/access`.
pub fn verify_access(conn: &Connection) -> Result<(), String> {
    conn.validate()?;
    let url = conn.access_url();
    let resp = http_agent()
        .get(&url)
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .call()
        .map_err(|e| format!("access check failed: {e}"))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("access check rejected with HTTP {status}"))
    }
}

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
            "BLOCK" | "DENY" => Self::Block,
            "WARN" => Self::Warn,
            "ASK" | "APPROVAL" => Self::Ask,
            _ => Self::Allow,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct DecideResponse {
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
    conn.validate()?;
    let body = serde_json::to_vec(req).map_err(|e| format!("encode decide request: {e}"))?;
    let result = http_agent()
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
    serde_json::from_slice(&bytes).map_err(|e| format!("decode decide response: {e}"))
}

fn unreachable_response(policy: WhenUnreachable, detail: &str) -> DecideResponse {
    match policy {
        WhenUnreachable::Allow => DecideResponse {
            rule_id: String::new(),
            revision_id: String::new(),
            decision: "ALLOW".into(),
            rule: "unreachable-allow".into(),
            message: format!("Gentrail SaaS unreachable ({detail}), allowed by policy."),
        },
        WhenUnreachable::Block => DecideResponse {
            rule_id: String::new(),
            revision_id: String::new(),
            decision: "BLOCK".into(),
            rule: "unreachable-block".into(),
            message: format!("Gentrail SaaS unreachable ({detail}), blocked by policy."),
        },
    }
}

/// Returns `true` at most once per `session_id` so unreachable warnings do not spam every tool call.
pub fn should_warn_unreachable_once(home: &Path, session_id: &str) -> bool {
    let key = if session_id.is_empty() {
        "default"
    } else {
        session_id
    };
    let dir = home.join(".gentrail").join("state");
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(key.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    let marker = dir.join(format!("saas-warned-{}", &digest[..16]));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(marker)
        .is_ok()
}

/// Builds a standard OTLP/HTTP JSON `ExportTraceServiceRequest` from a scanned `Report`.
/// Contains only aggregate & per-project metrics (zero raw transcript strings).
pub fn build_otlp_payload(report: &Report, conn: &Connection) -> Value {
    let start_ns = report
        .window_start
        .timestamp_nanos_opt()
        .unwrap_or(0)
        .max(0) as u64;
    let end_ns = report
        .window_end_exclusive
        .timestamp_nanos_opt()
        .unwrap_or(0)
        .max(0) as u64;
    let trace_id = hex_id(
        &format!(
            "{}:{}:{}",
            conn.agent_id,
            report.window_start.to_rfc3339(),
            report.window_end_exclusive.to_rfc3339()
        ),
        16,
    );

    let mut spans = Vec::new();
    for (source, counts) in report.sources() {
        if counts.tool_calls == 0 && counts.tasks == 0 {
            continue;
        }
        let span_id = hex_id(&format!("{trace_id}:source:{}", source.identity().0), 8);
        spans.push(json!({
            "traceId": trace_id,
            "spanId": span_id,
            "name": format!("gentrail.scan.{}", source.identity().0),
            "kind": 1,
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": [
                attr_str("aigentrail.agent.id", &conn.agent_id),
                attr_str("gen_ai.agent.id", &conn.agent_id),
                attr_str("agent.name", &conn.client),
                attr_str("gen_ai.agent.name", &conn.client),
                attr_str("session.id", &format!("{trace_id}:{span_id}")),
                attr_str("gen_ai.operation.name", "invoke_agent"),
                attr_str("gentrail.source", source.identity().0),
                attr_int("gentrail.tasks", counts.tasks as i64),
                attr_int("gentrail.tool_calls", counts.tool_calls as i64),
                attr_int("gentrail.failed_tool_calls", counts.failed_tool_calls as i64),
                attr_int("gentrail.retry_loops", counts.retry_loops as i64),
                attr_int("gentrail.risky_actions", counts.potentially_risky_actions as i64),
                attr_int("gentrail.pii_outputs", counts.potential_pii_outputs as i64),
                attr_int("gentrail.pii_tool_call_inputs", counts.tool_call_pii_inputs as i64),
            ],
            "status": { "code": 1 }
        }));
    }

    for (project, m) in &report.projects {
        let span_id = hex_id(&format!("{trace_id}:project:{project}"), 8);
        let models = m.models.iter().cloned().collect::<Vec<_>>().join(",");
        spans.push(json!({
            "traceId": trace_id,
            "spanId": span_id,
            "name": format!("gentrail.project.{project}"),
            "kind": 1,
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": [
                attr_str("aigentrail.agent.id", &conn.agent_id),
                attr_str("gen_ai.agent.id", &conn.agent_id),
                attr_str("agent.name", &conn.client),
                attr_str("gen_ai.agent.name", &conn.client),
                attr_str("session.id", &format!("{trace_id}:{span_id}")),
                attr_str("gen_ai.operation.name", "invoke_agent"),
                attr_str("gentrail.project", project),
                attr_int("gentrail.sessions", i64::from(m.sessions)),
                attr_int("gentrail.tool_calls", m.tool_calls as i64),
                attr_int("gentrail.failed_tool_calls", m.failed_tool_calls as i64),
                attr_int("gen_ai.usage.input_tokens", m.input_tokens as i64),
                attr_int("gen_ai.usage.output_tokens", m.output_tokens as i64),
                attr_int("gen_ai.usage.cache_read_tokens", m.cache_read_tokens as i64),
                attr_int("gentrail.estimated_cost_micros", m.estimated_cost_micros as i64),
                attr_int("gentrail.duration_ms", m.duration_ms as i64),
                attr_int("gentrail.sub_agents", i64::from(m.sub_agents)),
                attr_str("gen_ai.request.model", &models),
            ],
            "status": { "code": 1 }
        }));
    }

    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    attr_str("service.name", "gentrail-local"),
                    attr_str("aigentrail.agent.id", &conn.agent_id),
                    attr_str("gen_ai.agent.id", &conn.agent_id),
                    attr_str("agent.name", &conn.client),
                    attr_str("gen_ai.agent.name", &conn.client),
                    attr_str("gentrail.agent_id", &conn.agent_id),
                    attr_str("gentrail.client", &conn.client),
                ]
            },
            "scopeSpans": [{
                "scope": {
                    "name": "gentrail.local.otlp",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "spans": spans
            }]
        }]
    })
}

fn attr_str(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

fn attr_int(key: &str, value: i64) -> Value {
    json!({ "key": key, "value": { "intValue": value.to_string() } })
}

fn hex_id(seed: &str, bytes: usize) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    digest[..bytes].iter().map(|b| format!("{b:02x}")).collect()
}

/// Exports OTLP/HTTP JSON traces to `POST <ingest>/v1/traces`.
pub fn export_otlp_traces(conn: &Connection, report: &Report) -> Result<usize, String> {
    conn.validate()?;
    let payload = build_otlp_payload(report, conn);
    let span_count = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .map_or(0, Vec::len);
    if span_count == 0 {
        return Ok(0);
    }
    let body = serde_json::to_vec(&payload).map_err(|e| format!("encode OTLP payload: {e}"))?;
    let resp = http_agent()
        .post(&conn.trace_url())
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .send(body)
        .map_err(|e| format!("OTLP export failed: {e}"))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        Ok(span_count)
    } else {
        Err(format!("OTLP ingest rejected with HTTP {status}"))
    }
}

/// Backfills individual historical sessions as per-session OTLP traces for
/// `agent` to SaaS and refreshes the cached `PolicyBundle` (best-effort, ETag).
pub fn sync_sessions(
    home: &Path,
    _end: DateTime<Utc>,
    _scope: &Scope,
    agent: Agent,
) -> Result<usize, String> {
    let conn = Connection::load(home, agent)?
        .ok_or_else(|| format!("no SaaS connection configured for {}", agent.name()))?;
    let report = import_history(home, agent, false)?;
    let existing_etag = PolicyBundle::load(home, agent)
        .ok()
        .flatten()
        .map(|b| b.etag);
    if let Ok(Some(bundle)) = fetch_policy_bundle(&conn, existing_etag.as_deref()) {
        let _ = bundle.save(home, agent);
    }
    Ok(report.spans_accepted)
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct HistoryImportReport {
    pub agent: String,
    pub dry_run: bool,
    pub window_days: u32,
    pub sessions_found: usize,
    pub spans_submitted: usize,
    pub spans_accepted: usize,
    pub spans_rejected: usize,
    pub batches_sent: usize,
}

/// Best-effort fire-and-forget OTLP span for a live hook tool call when
/// connected to SaaS (never blocks or fails the hook).
pub fn emit_tool_call_span(conn: &Connection, req: &DecideRequest, decision: &str, rule: &str) {
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let key = format!("{}:{}:{now_ns}", conn.agent_id, req.tool_name);
    let trace_id = hex_id(&key, 16);
    let span_id = hex_id(&format!("{key}:hook"), 8);
    let session_id = if req.invocation_id.is_empty() {
        trace_id.clone()
    } else {
        req.invocation_id.clone()
    };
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
                "scope": { "name": "gentrail.hook", "version": env!("CARGO_PKG_VERSION") },
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "name": format!("gentrail.hook.{}", req.tool_name),
                    "kind": 1,
                    "startTimeUnixNano": now_ns.to_string(),
                    "endTimeUnixNano": now_ns.to_string(),
                    "attributes": [
                        attr_str("aigentrail.agent.id", &conn.agent_id),
                        attr_str("gen_ai.agent.id", &conn.agent_id),
                        attr_str("agent.name", &conn.client),
                        attr_str("gen_ai.agent.name", &conn.client),
                        attr_str("session.id", &session_id),
                        attr_str("gen_ai.operation.name", "invoke_agent"),
                        attr_str("gentrail.tool_name", &req.tool_name),
                        attr_str("gentrail.decision", decision),
                        attr_str("gentrail.rule", rule),
                    ]
                }]
            }]
        }]
    });
    if let Ok(body) = serde_json::to_vec(&payload) {
        let _ = http_agent()
            .post(&conn.trace_url())
            .header("Content-Type", "application/json")
            .header("Authorization", &format!("Bearer {}", conn.api_key))
            .send(body);
    }
}

/// Imports individual historical JSONL sessions for `agent` from the last 30
/// days as per-session OTLP/HTTP JSON traces (zero raw transcript text). When
/// `dry_run` is true, counts sessions without making any network calls.
pub fn import_history(
    home: &Path,
    agent: Agent,
    dry_run: bool,
) -> Result<HistoryImportReport, String> {
    const WINDOW_DAYS: u32 = 30;
    let cutoff = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(
            u64::from(WINDOW_DAYS) * 86_400,
        ))
        .unwrap_or(std::time::UNIX_EPOCH);

    let conn = if dry_run {
        Connection::load(home, agent).ok().flatten()
    } else {
        Some(
            Connection::load(home, agent)?
                .ok_or_else(|| format!("no SaaS connection configured for {}", agent.name()))?,
        )
    };
    let agent_id = conn
        .as_ref()
        .map(|c| c.agent_id.clone())
        .unwrap_or_else(|| format!("gentrail-{}", agent.name()));
    let client_name = conn
        .as_ref()
        .map(|c| c.client.clone())
        .unwrap_or_else(|| agent.name().to_owned());

    let registry = crate::harness::HarnessRegistry::load(home)?;
    let mut spans = Vec::new();
    for spec in registry.all() {
        if spec.id != agent.name() || spec.sessions.format != crate::harness::SessionFormat::Jsonl {
            continue;
        }
        for rel in &spec.sessions.roots {
            collect_session_spans(
                &home.join(rel),
                &spec.id,
                &agent_id,
                &client_name,
                cutoff,
                &mut spans,
                0,
            );
        }
    }

    let sessions_found = spans.len();
    if dry_run || spans.is_empty() {
        return Ok(HistoryImportReport {
            agent: agent.name().to_owned(),
            dry_run,
            window_days: WINDOW_DAYS,
            sessions_found,
            spans_submitted: 0,
            spans_accepted: 0,
            spans_rejected: 0,
            batches_sent: 0,
        });
    }

    let Some(conn) = conn else {
        return Err(format!(
            "no SaaS connection configured for {}",
            agent.name()
        ));
    };
    let mut spans_submitted = 0usize;
    let mut spans_rejected = 0usize;
    let mut batches_sent = 0usize;
    for chunk in spans.chunks(50) {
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
                    "scope": { "name": "gentrail.history_import", "version": env!("CARGO_PKG_VERSION") },
                    "spans": chunk,
                }]
            }]
        });
        let body = serde_json::to_vec(&payload).map_err(|e| format!("encode OTLP batch: {e}"))?;
        let mut resp = http_agent()
            .post(&conn.trace_url())
            .header("Content-Type", "application/json")
            .header("Authorization", &format!("Bearer {}", conn.api_key))
            .send(body)
            .map_err(|e| format!("OTLP history import failed: {e}"))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!("OTLP history import rejected with HTTP {status}"));
        }
        let rejected = resp
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_vec()
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| {
                let r = v.get("partialSuccess")?.get("rejectedSpans")?;
                r.as_u64()
                    .or_else(|| r.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .unwrap_or(0) as usize;
        spans_submitted += chunk.len();
        spans_rejected += rejected.min(chunk.len());
        batches_sent += 1;
    }

    Ok(HistoryImportReport {
        agent: agent.name().to_owned(),
        dry_run: false,
        window_days: WINDOW_DAYS,
        sessions_found,
        spans_submitted,
        spans_accepted: spans_submitted.saturating_sub(spans_rejected),
        spans_rejected,
        batches_sent,
    })
}

fn collect_session_spans(
    dir: &Path,
    source_id: &str,
    agent_id: &str,
    client_name: &str,
    cutoff: std::time::SystemTime,
    out: &mut Vec<Value>,
    depth: u8,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_session_spans(
                &path,
                source_id,
                agent_id,
                client_name,
                cutoff,
                out,
                depth + 1,
            );
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(&path)
            && let Ok(mtime) = meta.modified()
            && mtime < cutoff
        {
            continue;
        }
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        let mut tool_calls = 0i64;
        let mut failed_calls = 0i64;
        let mut input_tokens = 0i64;
        let mut output_tokens = 0i64;
        let mut model: Option<String> = None;
        let mut project: Option<String> = None;

        for line in std::io::BufRead::lines(std::io::BufReader::new(file)) {
            let Ok(line) = line else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if project.is_none()
                && let Some(cwd) = val.get("cwd").and_then(Value::as_str)
                && let Some(base) = Path::new(cwd).file_name().and_then(|s| s.to_str())
            {
                project = Some(base.to_owned());
            }
            if let Some(msg) = val.get("message") {
                if model.is_none()
                    && let Some(m) = msg.get("model").and_then(Value::as_str)
                {
                    model = Some(m.to_owned());
                }
                if let Some(u) = msg.get("usage") {
                    input_tokens += u
                        .get("input")
                        .or_else(|| u.get("input_tokens"))
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    output_tokens += u
                        .get("output")
                        .or_else(|| u.get("output_tokens"))
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                }
                if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
                    for b in blocks {
                        let k = b.get("type").and_then(Value::as_str).unwrap_or("");
                        if matches!(k, "tool_use" | "toolCall") {
                            tool_calls += 1;
                        }
                    }
                }
                if msg.get("isError").and_then(Value::as_bool) == Some(true) {
                    failed_calls += 1;
                }
            }
        }

        let mtime_ns = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let key = format!("{agent_id}:{source_id}:{}", path.display());
        let trace_id = hex_id(&key, 16);
        let span_id = hex_id(&format!("{key}:span"), 8);
        let mut attrs = vec![
            attr_str("aigentrail.agent.id", agent_id),
            attr_str("gen_ai.agent.id", agent_id),
            attr_str("agent.name", client_name),
            attr_str("gen_ai.agent.name", client_name),
            attr_str("session.id", &trace_id),
            attr_str("gen_ai.operation.name", "invoke_agent"),
            attr_str("gentrail.import.kind", "session"),
            attr_str("gentrail.source", source_id),
            attr_int("gentrail.tool_calls", tool_calls),
            attr_int("gentrail.failed_tool_calls", failed_calls),
            attr_int("gen_ai.usage.input_tokens", input_tokens),
            attr_int("gen_ai.usage.output_tokens", output_tokens),
        ];
        if let Some(m) = model {
            attrs.push(attr_str("gen_ai.request.model", &m));
        }
        if let Some(p) = project {
            attrs.push(attr_str("gentrail.project", &p));
        }
        out.push(json!({
            "traceId": trace_id,
            "spanId": span_id,
            "name": format!("gentrail.session.{source_id}"),
            "kind": 1,
            "startTimeUnixNano": mtime_ns.to_string(),
            "endTimeUnixNano": mtime_ns.to_string(),
            "attributes": attrs,
        }));
    }
}

const POLICY_BUNDLE_BYTES_MAX: usize = 256 * 1024;
const POLICY_BUNDLE_RULES_MAX: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTier {
    OrgMandatory,
    TeamDefault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExecution {
    Local,
    EscalateRemote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PolicyAction {
    Allow,
    Log,
    Warn,
    Ask,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSignature {
    pub algorithm: String,
    pub key_id: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyBundleRule {
    pub id: String,
    pub name: String,
    pub tier: PolicyTier,
    pub execution: PolicyExecution,
    pub action: PolicyAction,
    #[serde(default)]
    pub message: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub condition: Value,
}

fn default_enabled() -> bool {
    true
}

/// Versioned policy bundle matching `infra/cue/policy_bundle.cue`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub schema_version: u32,
    pub bundle_id: String,
    pub org_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub revision: u64,
    pub etag: String,
    pub issued_at: String,
    pub expires_at: String,
    pub when_unreachable: WhenUnreachable,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<BundleSignature>,
    #[serde(default)]
    pub rules: Vec<PolicyBundleRule>,
}

impl PolicyBundle {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err(format!(
                "unsupported policy bundle schema_version {}",
                self.schema_version
            ));
        }
        if self.bundle_id.is_empty() || self.org_id.is_empty() || self.etag.is_empty() {
            return Err("policy bundle missing required identity fields".into());
        }
        if self.rules.len() > POLICY_BUNDLE_RULES_MAX {
            return Err(format!(
                "policy bundle exceeds {POLICY_BUNDLE_RULES_MAX} rule limit"
            ));
        }
        Ok(())
    }

    pub fn path(home: &Path, agent: Agent) -> PathBuf {
        home.join(".gentrail")
            .join("connections")
            .join(format!("{}-policy-bundle.json", agent.name()))
    }

    pub fn save(&self, home: &Path, agent: Agent) -> Result<PathBuf, String> {
        self.validate()?;
        let path = Self::path(home, agent);
        let dir = path
            .parent()
            .ok_or_else(|| "invalid policy bundle path".to_owned())?;
        std::fs::create_dir_all(dir).map_err(|e| format!("create connections dir: {e}"))?;
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|e| format!("encode policy bundle: {e}"))?;
        if bytes.len() > POLICY_BUNDLE_BYTES_MAX {
            return Err("policy bundle exceeds size limit".into());
        }
        let tmp = dir.join(format!(".{}-policy-bundle.tmp", agent.name()));
        std::fs::write(&tmp, &bytes).map_err(|e| format!("write policy bundle: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &path).map_err(|e| format!("install policy bundle: {e}"))?;
        Ok(path)
    }

    pub fn load(home: &Path, agent: Agent) -> Result<Option<Self>, String> {
        let path = Self::path(home, agent);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stat policy bundle: {e}")),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("refusing to read non-regular policy bundle".into());
        }
        if meta.len() > POLICY_BUNDLE_BYTES_MAX as u64 {
            return Err("policy bundle exceeds size limit".into());
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("read policy bundle: {e}"))?;
        let bundle: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("decode policy bundle: {e}"))?;
        bundle.validate()?;
        Ok(Some(bundle))
    }
}

/// Fetches `GET <base>/api/v1/policy-bundle` with optional `If-None-Match` ETag.
/// Returns `Ok(None)` on `304 Not Modified`.
pub fn fetch_policy_bundle(
    conn: &Connection,
    etag: Option<&str>,
) -> Result<Option<PolicyBundle>, String> {
    conn.validate()?;
    let url = conn.policy_bundle_url();
    let mut req = http_agent()
        .get(&url)
        .header("Authorization", &format!("Bearer {}", conn.api_key));
    if let Some(tag) = etag.filter(|t| !t.is_empty()) {
        req = req.header("If-None-Match", tag);
    }
    let mut resp = req
        .call()
        .map_err(|e| format!("policy bundle fetch failed: {e}"))?;
    let status = resp.status().as_u16();
    if status == 304 {
        return Ok(None);
    }
    if status != 200 {
        return Err(format!("policy bundle endpoint returned HTTP {status}"));
    }
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(POLICY_BUNDLE_BYTES_MAX as u64)
        .read_to_vec()
        .map_err(|e| format!("read policy bundle: {e}"))?;
    let bundle: PolicyBundle =
        serde_json::from_slice(&bytes).map_err(|e| format!("decode policy bundle: {e}"))?;
    bundle.validate()?;
    Ok(Some(bundle))
}

#[derive(Debug, Deserialize)]
struct DesktopBeginResponse {
    device_code: String,
    verification_path: String,
    expires_in: u64,
    interval: u64,
}

#[derive(Debug, Deserialize)]
struct DesktopCredential {
    api_key: String,
    #[serde(default)]
    ingest_endpoint: String,
}

#[derive(Debug, Deserialize)]
struct DesktopPollResponse {
    status: String,
    #[serde(default)]
    credential: Option<DesktopCredential>,
}

/// Runs the hosted Gentrail browser approval (device-code) login flow:
/// `POST <origin>/api/v1/desktop/connections` -> prints approval URL ->
/// polls `POST <origin>/api/v1/desktop/connections/poll` -> saves `Connection`.
pub fn desktop_login(
    home: &Path,
    agent: Agent,
    server: &str,
    on_url: impl FnOnce(&str),
) -> Result<Connection, String> {
    let origin = server
        .trim()
        .strip_suffix("/api/v1/decide")
        .unwrap_or(server.trim())
        .trim_end_matches('/');
    validate_url(origin)?;

    let device_name = std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "local-machine".to_owned());
    let send_begin = |client: &str| -> Result<ureq::http::Response<ureq::Body>, String> {
        let begin_body = serde_json::to_vec(&json!({
            "client": client,
            "agent_id": format!("gentrail-{}", agent.name()),
            "device_name": device_name,
        }))
        .map_err(|e| format!("encode desktop login request: {e}"))?;
        http_agent()
            .post(&format!("{origin}/api/v1/desktop/connections"))
            .header("Content-Type", "application/json")
            .send(begin_body)
            .map_err(|e| format!("desktop login start failed: {e}"))
    };

    let mut resp = send_begin(agent.name())?;
    let mut status = resp.status().as_u16();
    // Older Gentrail servers only allow "claude" and "codex" as the desktop client
    // field; fall back to "codex" while preserving the real agent_id.
    if status == 400 && !matches!(agent, Agent::Claude | Agent::Codex) {
        resp = send_begin("codex")?;
        status = resp.status().as_u16();
    }
    if status != 201 && status != 200 {
        let detail = resp
            .body_mut()
            .with_config()
            .limit(512)
            .read_to_string()
            .unwrap_or_default();
        let detail = detail.trim();
        let suffix = if detail.is_empty() {
            String::new()
        } else {
            format!(" ({detail})")
        };
        return Err(format!(
            "desktop login start returned HTTP {status}{suffix}. To connect with an API key instead, run: gentrail saas connect --agent {} --url {origin} --api-key <key>",
            agent.name()
        ));
    }
    let bytes = resp
        .body_mut()
        .with_config()
        .limit(DECIDE_RESPONSE_BYTES_MAX as u64)
        .read_to_vec()
        .map_err(|e| format!("read desktop login response: {e}"))?;
    let begin: DesktopBeginResponse =
        serde_json::from_slice(&bytes).map_err(|e| format!("decode desktop login: {e}"))?;
    if begin.device_code.is_empty() || !begin.verification_path.starts_with('/') {
        return Err("Gentrail returned an invalid desktop approval link".into());
    }

    let approval_url = format!("{origin}{}", begin.verification_path);
    on_url(&approval_url);

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(begin.expires_in.clamp(30, 600));
    let mut interval = std::time::Duration::from_secs(begin.interval.clamp(1, 10));
    let poll_body = serde_json::to_vec(&json!({ "device_code": begin.device_code }))
        .map_err(|e| format!("encode desktop poll: {e}"))?;

    while std::time::Instant::now() < deadline {
        std::thread::sleep(interval);
        let mut poll_resp = http_agent()
            .post(&format!("{origin}/api/v1/desktop/connections/poll"))
            .header("Content-Type", "application/json")
            .send(poll_body.clone())
            .map_err(|e| format!("desktop login poll failed: {e}"))?;
        let poll_status = poll_resp.status().as_u16();
        if poll_status == 429 {
            interval = (interval + std::time::Duration::from_secs(2))
                .min(std::time::Duration::from_secs(15));
            continue;
        }
        if poll_status != 200 {
            return Err(format!("desktop login poll returned HTTP {poll_status}"));
        }
        let poll_bytes = poll_resp
            .body_mut()
            .with_config()
            .limit(DECIDE_RESPONSE_BYTES_MAX as u64)
            .read_to_vec()
            .map_err(|e| format!("read desktop poll response: {e}"))?;
        let parsed: DesktopPollResponse = serde_json::from_slice(&poll_bytes)
            .map_err(|e| format!("decode desktop poll response: {e}"))?;
        match parsed.status.as_str() {
            "pending" => continue,
            "slow_down" => {
                interval = (interval + std::time::Duration::from_secs(2))
                    .min(std::time::Duration::from_secs(15));
            }
            "denied" => return Err("desktop connection was declined".into()),
            "expired" => return Err("desktop connection expired; start again".into()),
            "authorized" => {
                let cred = parsed
                    .credential
                    .ok_or_else(|| "authorized response missing credential".to_owned())?;
                let ingest = if cred.ingest_endpoint.trim().is_empty() {
                    None
                } else {
                    Some(cred.ingest_endpoint.as_str())
                };
                let conn = Connection::new(
                    agent,
                    &format!("{origin}/api/v1/decide"),
                    &cred.api_key,
                    ingest,
                    WhenUnreachable::Allow,
                )?;
                conn.save(home)?;
                return Ok(conn);
            }
            other => return Err(format!("unexpected desktop login status: {other}")),
        }
    }
    Err("desktop connection expired; start again".into())
}
