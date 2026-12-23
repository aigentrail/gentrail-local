//! Connected-agent SaaS parity: typed `Connection` persistence, `/api/v1/access`
//! verification, `/api/v1/decide` policy enforcement, and OTLP/HTTP JSON trace
//! export (`POST /v1/traces`) across all five harnesses (including OMP).

use crate::{fix::Agent, report::Report, scope::Scope};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const CONNECTION_BYTES_MAX: usize = 64 * 1024;
pub const DECIDE_RESPONSE_BYTES_MAX: usize = 2 * 1024 * 1024;
pub const INSTALLED_APPROVAL_WAIT_SECONDS: u32 = 300;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const BULK_HTTP_TIMEOUT: Duration = Duration::from_secs(45);
const IMPORT_STATE_BYTES_MAX: usize = 16 * 1024 * 1024;
const CHECKPOINT_FLUSH_EVERY_SESSIONS: usize = 10;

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

fn bulk_http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(BULK_HTTP_TIMEOUT))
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

/// Options controlling bulk historical OTLP import and SaaS sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOptions {
    pub dry_run: bool,
    pub window_days: Option<u32>,
    pub strip_args: bool,
    pub batch_spans: usize,
    pub batch_bytes: usize,
    pub concurrency: usize,
    pub resume: bool,
    pub reset_cursor: bool,
    pub max_retries: u32,
    pub retry_base_ms: u64,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            window_days: Some(30),
            strip_args: false,
            batch_spans: 250,
            batch_bytes: 256 * 1024,
            concurrency: 6,
            resume: true,
            reset_cursor: false,
            max_retries: 4,
            retry_base_ms: 200,
        }
    }
}

/// Live progress snapshot emitted during bulk history upload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ImportProgress {
    pub batches_completed: usize,
    pub batches_total: usize,
    pub spans_submitted: usize,
    pub spans_accepted: usize,
    pub spans_total: usize,
    pub sessions_completed: usize,
    pub sessions_resumed: usize,
    pub sessions_total: usize,
    pub retries: usize,
    pub throttled: bool,
    pub elapsed_ms: u64,
}

/// Target harness selector for `history-import` and `saas sync`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportAgent {
    One(Agent),
    All,
}

impl ImportAgent {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.trim().eq_ignore_ascii_case("all") {
            Ok(Self::All)
        } else {
            Agent::parse(value).map(Self::One)
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::One(agent) => agent.name(),
            Self::All => "all",
        }
    }

    pub fn step(self, delta: isize) -> Self {
        const ALL_TARGETS: [ImportAgent; 6] = [
            ImportAgent::One(Agent::Claude),
            ImportAgent::One(Agent::Codex),
            ImportAgent::One(Agent::Pi),
            ImportAgent::One(Agent::Omp),
            ImportAgent::One(Agent::Agy),
            ImportAgent::All,
        ];
        let pos = ALL_TARGETS
            .iter()
            .position(|&entry| entry == self)
            .unwrap_or(0) as isize;
        let len = ALL_TARGETS.len() as isize;
        let next = (pos + delta).rem_euclid(len) as usize;
        ALL_TARGETS[next]
    }
}

/// Aggregated report when importing or syncing across all agents (`--agent all`).
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct MultiHistoryImportReport {
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_days: Option<u32>,
    pub strip_args: bool,
    pub reports: Vec<HistoryImportReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_unconnected: Vec<(String, usize)>,
    pub elapsed_ms: u64,
}

impl MultiHistoryImportReport {
    pub fn sessions_found(&self) -> usize {
        self.reports.iter().map(|r| r.sessions_found).sum()
    }

    pub fn sessions_skipped_resumed(&self) -> usize {
        self.reports
            .iter()
            .map(|r| r.sessions_skipped_resumed)
            .sum()
    }

    pub fn tool_calls_found(&self) -> usize {
        self.reports.iter().map(|r| r.tool_calls_found).sum()
    }

    pub fn usage_records_found(&self) -> usize {
        self.reports.iter().map(|r| r.usage_records_found).sum()
    }

    pub fn spans_submitted(&self) -> usize {
        self.reports.iter().map(|r| r.spans_submitted).sum()
    }

    pub fn spans_accepted(&self) -> usize {
        self.reports.iter().map(|r| r.spans_accepted).sum()
    }

    pub fn spans_rejected(&self) -> usize {
        self.reports.iter().map(|r| r.spans_rejected).sum()
    }

    pub fn batches_sent(&self) -> usize {
        self.reports.iter().map(|r| r.batches_sent).sum()
    }

    pub fn retries(&self) -> usize {
        self.reports.iter().map(|r| r.retries).sum()
    }

    pub fn compressed_bytes_sent(&self) -> usize {
        self.reports.iter().map(|r| r.compressed_bytes_sent).sum()
    }
}

/// Fast metadata-only count of local session files per built-in harness within
/// `window_days` (`None` = all history). Never reads transcript contents.
pub fn discover_local_session_counts(home: &Path, window_days: Option<u32>) -> Vec<(Agent, usize)> {
    let Ok(registry) = crate::harness::HarnessRegistry::load(home) else {
        return Vec::new();
    };
    let cutoff = window_days.map(|days| {
        SystemTime::now()
            .checked_sub(Duration::from_secs(u64::from(days) * 86_400))
            .unwrap_or(UNIX_EPOCH)
    });
    let mut out = Vec::new();
    for agent in Agent::ALL {
        let mut count = 0usize;
        for spec in registry.all() {
            if spec.id != agent.name() {
                continue;
            }
            for rel in &spec.sessions.roots {
                count += count_session_files(&home.join(rel), &spec.sessions.format, cutoff, 0);
            }
        }
        if count > 0 {
            out.push((agent, count));
        }
    }
    out
}

/// Returns an actionable hint when `agent` has zero local sessions while other
/// harnesses on this machine do have session history.
pub fn zero_session_hint(home: &Path, agent: Agent, window_days: Option<u32>) -> Option<String> {
    let others: Vec<String> = discover_local_session_counts(home, window_days)
        .into_iter()
        .filter(|(other, _)| *other != agent)
        .map(|(other, count)| format!("{} ({count})", other.name()))
        .collect();
    if others.is_empty() {
        return None;
    }
    let first_other = discover_local_session_counts(home, window_days)
        .into_iter()
        .find(|(other, _)| *other != agent)
        .map(|(other, _)| other.name())
        .unwrap_or("all");
    Some(format!(
        "Other agents with local sessions: {}. Try --agent {first_other} or --agent all.",
        others.join(", ")
    ))
}

fn count_session_files(
    dir: &Path,
    format: &crate::harness::SessionFormat,
    cutoff: Option<SystemTime>,
    depth: u8,
) -> usize {
    if depth > 4 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            count += count_session_files(&path, format, cutoff, depth + 1);
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str());
        let matches = match format {
            crate::harness::SessionFormat::Jsonl => ext == Some("jsonl"),
            crate::harness::SessionFormat::Sqlite => matches!(ext, Some("db" | "jsonl")),
        };
        if !matches {
            continue;
        }
        if let Some(c) = cutoff
            && let Some(mtime) = effective_file_mtime(&path, ext == Some("db"))
            && mtime < c
        {
            continue;
        }
        count += 1;
    }
    count
}

fn effective_file_mtime(path: &Path, is_db: bool) -> Option<SystemTime> {
    let base = fs::metadata(path).and_then(|m| m.modified()).ok();
    if !is_db {
        return base;
    }
    let wal = fs::metadata(path.with_extension("db-wal"))
        .and_then(|m| m.modified())
        .ok();
    match (base, wal) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Imports history across all harnesses (`--agent all`). In dry-run mode this
/// previews every harness. In live mode it uploads every connected harness and
/// reports unconnected harnesses that have local session files.
pub fn import_all_history_with_options(
    home: &Path,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(Agent, ImportProgress) + Sync)>,
) -> Result<MultiHistoryImportReport, String> {
    let started = Instant::now();
    let local_counts = discover_local_session_counts(home, options.window_days);
    let mut reports = Vec::new();
    let mut skipped_unconnected = Vec::new();

    if options.dry_run {
        for agent in Agent::ALL {
            let report = import_history_with_options(home, agent, options, None)?;
            if report.sessions_found > 0 || report.sessions_skipped_resumed > 0 {
                reports.push(report);
            }
        }
        return Ok(MultiHistoryImportReport {
            dry_run: true,
            window_days: options.window_days,
            strip_args: options.strip_args,
            reports,
            skipped_unconnected,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }

    let mut connected_agents = Vec::new();
    for agent in Agent::ALL {
        if Connection::load(home, agent)?.is_some() {
            connected_agents.push(agent);
        } else if let Some((_, count)) = local_counts.iter().find(|(a, _)| *a == agent) {
            skipped_unconnected.push((agent.name().to_owned(), *count));
        }
    }
    if connected_agents.is_empty() {
        if let Some((first, _)) = skipped_unconnected.first() {
            let list = skipped_unconnected
                .iter()
                .map(|(name, n)| format!("{name} ({n})"))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "no SaaS connections configured. Agents with local sessions: {list}. Run gentrail saas login --agent {first}"
            ));
        }
        return Err(
            "no SaaS connections configured. Run gentrail saas login --agent <agent>".into(),
        );
    }

    for agent in connected_agents {
        let report = if let Some(cb) = on_progress {
            let scoped = |p: ImportProgress| cb(agent, p);
            import_history_with_options(home, agent, options, Some(&scoped))?
        } else {
            import_history_with_options(home, agent, options, None)?
        };
        reports.push(report);
    }

    Ok(MultiHistoryImportReport {
        dry_run: false,
        window_days: options.window_days,
        strip_args: options.strip_args,
        reports,
        skipped_unconnected,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Syncs sessions and refreshes policy bundles across all connected harnesses.
pub fn sync_all_sessions_with_options(
    home: &Path,
    end: DateTime<Utc>,
    scope: &Scope,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(Agent, ImportProgress) + Sync)>,
) -> Result<MultiHistoryImportReport, String> {
    let report = import_all_history_with_options(home, options, on_progress)?;
    if !options.dry_run {
        for item in &report.reports {
            if let Ok(agent) = Agent::parse(&item.agent)
                && let Ok(Some(conn)) = Connection::load(home, agent)
            {
                let existing_etag = PolicyBundle::load(home, agent)
                    .ok()
                    .flatten()
                    .map(|b| b.etag);
                if let Ok(Some(bundle)) = fetch_policy_bundle(&conn, existing_etag.as_deref()) {
                    let _ = bundle.save(home, agent);
                }
            }
        }
    }
    let _ = (end, scope);
    Ok(report)
}

/// Backfills individual historical tool-call observations and per-turn model
/// usage records for `agent` to SaaS (default last 30 days) and refreshes the
/// cached `PolicyBundle` (best-effort, ETag).
pub fn sync_sessions(
    home: &Path,
    end: DateTime<Utc>,
    scope: &Scope,
    agent: Agent,
) -> Result<usize, String> {
    let report =
        sync_sessions_with_options(home, end, scope, agent, &ImportOptions::default(), None)?;
    Ok(report.spans_accepted)
}

/// Configurable version of `sync_sessions` supporting bulk upload options and
/// live progress reporting.
pub fn sync_sessions_with_options(
    home: &Path,
    _end: DateTime<Utc>,
    _scope: &Scope,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
) -> Result<HistoryImportReport, String> {
    let conn = Connection::load(home, agent)?
        .ok_or_else(|| format!("no SaaS connection configured for {}", agent.name()))?;
    let report = import_history_with_options(home, agent, options, on_progress)?;
    if !options.dry_run {
        let existing_etag = PolicyBundle::load(home, agent)
            .ok()
            .flatten()
            .map(|b| b.etag);
        if let Ok(Some(bundle)) = fetch_policy_bundle(&conn, existing_etag.as_deref()) {
            let _ = bundle.save(home, agent);
        }
    }
    Ok(report)
}

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct HistoryImportReport {
    pub agent: String,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_days: Option<u32>,
    pub sessions_found: usize,
    pub tool_calls_found: usize,
    pub usage_records_found: usize,
    pub spans_submitted: usize,
    pub spans_accepted: usize,
    pub spans_rejected: usize,
    pub batches_sent: usize,
    pub strip_args: bool,
    pub sessions_skipped_resumed: usize,
    pub retries: usize,
    pub compressed_bytes_sent: usize,
    pub elapsed_ms: u64,
}

const DROPPED_ARG_KEYS: &[&str] = &[
    "content",
    "new_string",
    "old_string",
    "newtext",
    "oldtext",
    "edits",
    "prompt",
    "text",
    "body",
    "message",
    "messages",
    "html",
    "markdown",
    "patch",
    "input",
    "code",
    "description",
    "notes",
    "data",
    "contents",
    "new_source",
    "plan",
    "todos",
    "question",
    "questions",
    "answer",
    "system_prompt",
    "instructions",
    "summary",
    "comment",
    "value_text",
];

static HEREDOC_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
static LONG_DOUBLE_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
static LONG_SINGLE_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
static HOME_PATH_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();
static TILDE_PATH_RE: OnceLock<Option<regex::Regex>> = OnceLock::new();

fn cached_regex(
    cell: &'static OnceLock<Option<regex::Regex>>,
    pattern: &str,
) -> Option<&'static regex::Regex> {
    cell.get_or_init(|| regex::Regex::new(pattern).ok())
        .as_ref()
}

fn sanitize_arg_string(raw: &str, max_chars: usize) -> String {
    let mut value = raw.to_owned();
    if let Some(re) = cached_regex(
        &HEREDOC_RE,
        r#"(?s)<<-?\s*['"]?(?:EOF|EOT|END|HEREDOC|PY|SQL|JSON|MD|TXT)['"]?([^\n]*)\n.*?\n\s*(?:EOF|EOT|END|HEREDOC|PY|SQL|JSON|MD|TXT)\b"#,
    ) {
        value = re.replace_all(&value, "<<…${1}").into_owned();
    }
    if let Some(re) = cached_regex(&LONG_DOUBLE_RE, r#""[^"]{40,}""#) {
        value = re.replace_all(&value, "\"…\"").into_owned();
    }
    if let Some(re) = cached_regex(&LONG_SINGLE_RE, r"'[^']{40,}'") {
        value = re.replace_all(&value, "'…'").into_owned();
    }
    if let Some(re) = cached_regex(
        &HOME_PATH_RE,
        r#"(?:/Users|/home)/[^/\s"']+((?:/[^\s"']*)*)"#,
    ) {
        value = re.replace_all(&value, "~/…").into_owned();
    }
    if let Some(re) = cached_regex(&TILDE_PATH_RE, r#"~(/[^\s"']*)+"#) {
        value = re.replace_all(&value, "~/…").into_owned();
    }
    let masked = crate::pii::redact(&value).unwrap_or(value);
    if masked.chars().count() > max_chars {
        masked.chars().take(max_chars).collect()
    } else {
        masked
    }
}

fn sanitize_tool_args(args: &Value) -> Value {
    let Some(map) = args.as_object() else {
        return json!({});
    };
    let mut out = serde_json::Map::new();
    for (k, v) in map {
        if out.len() >= 24 {
            break;
        }
        let lower = k.to_ascii_lowercase();
        if DROPPED_ARG_KEYS.contains(&lower.as_str()) {
            continue;
        }
        let is_cmd = matches!(
            lower.as_str(),
            "command" | "cmd" | "script" | "query" | "sql" | "statement"
        );
        let limit = if is_cmd { 400 } else { 160 };
        match v {
            Value::String(s) => {
                out.insert(k.clone(), Value::String(sanitize_arg_string(s, limit)));
            }
            Value::Array(arr) if is_cmd => {
                let joined = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                out.insert(
                    k.clone(),
                    Value::String(sanitize_arg_string(&joined, limit)),
                );
            }
            Value::Number(_) | Value::Bool(_) => {
                out.insert(k.clone(), v.clone());
            }
            _ => {}
        }
    }
    Value::Object(out)
}

fn parse_timestamp_ns(val: &Value, msg: Option<&Value>, fallback_ns: u64) -> u64 {
    let raw = val
        .get("timestamp")
        .or_else(|| msg.and_then(|m| m.get("timestamp")));
    if let Some(v) = raw {
        if let Some(s) = v.as_str()
            && let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s)
            && let Some(ns) = dt.timestamp_nanos_opt()
            && ns > 0
        {
            return ns as u64;
        }
        if let Some(ms) = v.as_u64() {
            if ms > 1_000_000_000_000_000 {
                return ms;
            }
            if ms > 1_000_000_000_000 {
                return ms.saturating_mul(1_000_000);
            }
            if ms > 1_000_000_000 {
                return ms.saturating_mul(1_000_000_000);
            }
        }
    }
    fallback_ns
}

/// Build the parent `invoke_agent` + child `execute_tool` / `TOOL` OTLP span
/// pair matching `product/cli/internal/guard/observation.go` and
/// `product/ingestion/lambda-authproxy/extract.go`.
#[allow(clippy::too_many_arguments)]
fn build_tool_observation_spans(
    agent_id: &str,
    client_name: &str,
    session_id: &str,
    call_id: &str,
    tool_name: &str,
    sanitized_args: &Value,
    failed: bool,
    at_ns: u64,
    extra_attrs: &[Value],
) -> [Value; 2] {
    let trace_key =
        format!("execution\0{client_name}\0history-import\0{agent_id}\0{session_id}\0{call_id}");
    let trace_id = hex_id(&trace_key, 16);
    let root_span_id = hex_id(&format!("{trace_id}:Tool observation"), 8);
    let tool_span_id = hex_id(&format!("{trace_id}\0tool"), 8);
    let (status_str, status_code, output_text) = if failed {
        ("error", 2, "Tool reported a failure.")
    } else {
        ("ok", 1, "Tool produced a result.")
    };
    let args_json = serde_json::to_string(sanitized_args).unwrap_or_else(|_| "{}".to_owned());
    let at_str = at_ns.to_string();

    let mut root_attrs = vec![
        attr_str("aigentrail.evidence.kind", "execution"),
        attr_str("gen_ai.operation.name", "invoke_agent"),
        attr_str("aigentrail.agent.id", agent_id),
        attr_str("gen_ai.agent.id", agent_id),
        attr_str("agent.name", agent_id),
        attr_str("gen_ai.agent.name", agent_id),
        attr_str("session.id", session_id),
        attr_str("source", client_name),
        attr_str("input.value", &format!("Observed tool: {tool_name}")),
        attr_str("output.value", output_text),
        attr_str("aigentrail.invocation.status", status_str),
        attr_int("aigentrail.tool.count", 1),
    ];
    root_attrs.extend(extra_attrs.iter().cloned());

    let root = json!({
        "traceId": trace_id,
        "spanId": root_span_id,
        "name": "Tool observation",
        "kind": 1,
        "startTimeUnixNano": at_str,
        "endTimeUnixNano": at_str,
        "status": { "code": status_code },
        "attributes": root_attrs,
    });
    let tool = json!({
        "traceId": trace_id,
        "spanId": tool_span_id,
        "parentSpanId": root_span_id,
        "name": tool_name,
        "kind": 1,
        "startTimeUnixNano": at_str,
        "endTimeUnixNano": at_str,
        "status": { "code": status_code },
        "attributes": [
            attr_str("openinference.span.kind", "TOOL"),
            attr_str("gen_ai.operation.name", "execute_tool"),
            attr_str("tool.name", tool_name),
            attr_str("gen_ai.tool.name", tool_name),
            attr_str("aigentrail.agent.id", agent_id),
            attr_str("agent.name", agent_id),
            attr_str("session.id", session_id),
            attr_str("gen_ai.tool.call.id", call_id),
            attr_str("input.value", &args_json),
            attr_str("output.value", output_text),
        ],
    });
    [root, tool]
}

/// Build a model usage record span matching `product/cli/internal/guard/usage.go`
/// and `product/ingestion/lambda-authproxy/extract.go` (`gentrail.usage.record = "true"`).
#[allow(clippy::too_many_arguments)]
fn build_usage_record_span(
    agent_id: &str,
    client_name: &str,
    session_id: &str,
    record_key: &str,
    model: &str,
    input: i64,
    output: i64,
    cache_read: i64,
    cache_write_5m: i64,
    cache_write_1h: i64,
    at_ns: u64,
    subagent: bool,
) -> Value {
    let total = input + output + cache_read + cache_write_5m + cache_write_1h;
    let trace_key = format!(
        "usage\0{client_name}\0history-import\0{agent_id}\0{session_id}\0{record_key}\0{model}"
    );
    let trace_id = hex_id(&trace_key, 16);
    let span_id = hex_id(&format!("{trace_id}:Model usage"), 8);
    let at_str = at_ns.to_string();
    let mut attrs = vec![
        attr_str("aigentrail.evidence.kind", "execution"),
        attr_str("gen_ai.operation.name", "invoke_agent"),
        attr_str("aigentrail.agent.id", agent_id),
        attr_str("gen_ai.agent.id", agent_id),
        attr_str("agent.name", agent_id),
        attr_str("gen_ai.agent.name", agent_id),
        attr_str("session.id", session_id),
        attr_str("source", client_name),
        attr_str("input.value", &format!("Model usage: {model}")),
        attr_str("output.value", &format!("1 model call, {total} tokens")),
        attr_str("aigentrail.invocation.status", "ok"),
        attr_str("gentrail.usage.record", "true"),
        attr_str("gen_ai.request.model", model),
        attr_int("gentrail.usage.calls", 1),
        attr_int("gen_ai.usage.input_tokens", input),
        attr_int("gen_ai.usage.output_tokens", output),
        attr_int("gentrail.usage.cache_read_tokens", cache_read),
        attr_int("gen_ai.usage.cache_read.input_tokens", cache_read),
        attr_int(
            "gen_ai.usage.cache_creation.input_tokens",
            cache_write_5m + cache_write_1h,
        ),
        attr_int("gentrail.usage.cache_write_5m_tokens", cache_write_5m),
        attr_int("gentrail.usage.cache_write_1h_tokens", cache_write_1h),
        attr_int("gen_ai.usage.total_tokens", total),
    ];
    if subagent {
        attrs.push(attr_str("gentrail.usage.subagent", "true"));
    }
    json!({
        "traceId": trace_id,
        "spanId": span_id,
        "name": "Model usage",
        "kind": 1,
        "startTimeUnixNano": at_str,
        "endTimeUnixNano": at_str,
        "attributes": attrs,
    })
}

/// Best-effort fire-and-forget OTLP span pair for a live hook tool call when
/// connected to SaaS (never blocks or fails the hook).
pub fn emit_tool_call_span(conn: &Connection, req: &DecideRequest, decision: &str, rule: &str) {
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let session_id = if req.invocation_id.is_empty() {
        hex_id(&format!("{}:{now_ns}", conn.agent_id), 16)
    } else {
        req.invocation_id.clone()
    };
    let call_id = if req.tool_id.is_empty() {
        format!("hook-{now_ns}")
    } else {
        req.tool_id.clone()
    };
    let sanitized = sanitize_tool_args(&req.tool_args);
    let mut extra = vec![
        attr_str("gentrail.decision", decision),
        attr_str("gentrail.rule", rule),
    ];
    if decision.eq_ignore_ascii_case("BLOCK") {
        extra.push(attr_int("aigentrail.invocation.blocks", 1));
    }
    let spans = build_tool_observation_spans(
        &conn.agent_id,
        &conn.client,
        &session_id,
        &call_id,
        &req.tool_name,
        &sanitized,
        decision.eq_ignore_ascii_case("BLOCK"),
        now_ns,
        &extra,
    );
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
        let _ = http_agent()
            .post(&conn.trace_url())
            .header("Content-Type", "application/json")
            .header("Authorization", &format!("Bearer {}", conn.api_key))
            .send(body);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FileFingerprint {
    mtime_secs: u64,
    mtime_nanos: u32,
    byte_len: u64,
    spans_accepted: usize,
}

type HistoryImportState = BTreeMap<String, BTreeMap<String, FileFingerprint>>;

fn import_state_path(home: &Path) -> PathBuf {
    home.join(".gentrail").join("history-import-state.json")
}

fn file_fingerprint(meta: &fs::Metadata, spans_accepted: usize) -> Option<FileFingerprint> {
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(UNIX_EPOCH).ok()?;
    Some(FileFingerprint {
        mtime_secs: dur.as_secs(),
        mtime_nanos: dur.subsec_nanos(),
        byte_len: meta.len(),
        spans_accepted,
    })
}

fn fingerprint_matches(stored: &FileFingerprint, meta: &fs::Metadata) -> bool {
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    let Ok(dur) = mtime.duration_since(UNIX_EPOCH) else {
        return false;
    };
    stored.mtime_secs == dur.as_secs()
        && stored.mtime_nanos == dur.subsec_nanos()
        && stored.byte_len == meta.len()
}

fn load_import_state(home: &Path) -> Result<HistoryImportState, String> {
    let path = import_state_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("stat history import state: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing to read non-regular history import state".into());
    }
    if meta.len() > IMPORT_STATE_BYTES_MAX as u64 {
        return Ok(BTreeMap::new());
    }
    let bytes = fs::read(&path).map_err(|e| format!("read history import state: {e}"))?;
    Ok(serde_json::from_slice(&bytes).unwrap_or_default())
}

fn save_import_state(home: &Path, state: &HistoryImportState) -> Result<(), String> {
    let dir = home.join(".gentrail");
    fs::create_dir_all(&dir).map_err(|e| format!("create .gentrail dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let path = import_state_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err("refusing to write history import state through symlink".into());
    }
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialize history import state: {e}"))?;
    static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".history-import-state.{}.{seq}.tmp",
        std::process::id()
    ));
    let write_result = (|| -> Result<(), String> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create temp history import state: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod history import state: {e}"))?;
        }
        file.write_all(&bytes)
            .map_err(|e| format!("write history import state: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync history import state: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("commit history import state: {err}"));
    }
    Ok(())
}

/// Imports individual historical tool-call observations and per-turn model
/// usage records for `agent` as OTLP/HTTP JSON traces (zero raw transcript
/// text). `window_days = Some(30)` limits to the last 30 days; `None` performs
/// a full historical backfill across all retained sessions.
pub fn import_history(
    home: &Path,
    agent: Agent,
    dry_run: bool,
    window_days: Option<u32>,
) -> Result<HistoryImportReport, String> {
    let options = ImportOptions {
        dry_run,
        window_days,
        ..ImportOptions::default()
    };
    import_history_with_options(home, agent, &options, None)
}

/// Fast, gzipped, concurrent, throttled, resumable bulk history import.
pub fn import_history_with_options(
    home: &Path,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
) -> Result<HistoryImportReport, String> {
    let started = Instant::now();
    let cutoff = options.window_days.map(|days| {
        SystemTime::now()
            .checked_sub(Duration::from_secs(u64::from(days) * 86_400))
            .unwrap_or(UNIX_EPOCH)
    });

    let conn = if options.dry_run {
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
    let scope_key = format!(
        "{}|{}|{}",
        agent.name(),
        conn.as_ref().map(|c| c.trace_url()).unwrap_or_default(),
        options.strip_args
    );

    let mut checkpoint_state = if options.resume || options.reset_cursor {
        load_import_state(home)?
    } else {
        BTreeMap::new()
    };
    let mut checkpoint_dirty = false;
    if options.reset_cursor && checkpoint_state.remove(&scope_key).is_some() {
        checkpoint_dirty = true;
    }

    let resume_scope = if options.resume && !options.reset_cursor {
        checkpoint_state.get(&scope_key)
    } else {
        None
    };

    let registry = crate::harness::HarnessRegistry::load(home)?;
    let mut collected = CollectedImport::default();
    let collect_ctx = CollectContext {
        agent_id: &agent_id,
        client_name: &client_name,
        cutoff,
        strip_args: options.strip_args,
        collect_spans: !options.dry_run,
        resume_scope,
    };
    for spec in registry.all() {
        if spec.id != agent.name() {
            continue;
        }
        match spec.sessions.format {
            crate::harness::SessionFormat::Jsonl => {
                for rel in &spec.sessions.roots {
                    collect_session_records(&home.join(rel), &collect_ctx, &mut collected, 0);
                }
            }
            crate::harness::SessionFormat::Sqlite => {
                for rel in &spec.sessions.roots {
                    collect_agy_session_records(&home.join(rel), &collect_ctx, &mut collected, 0);
                }
            }
        }
    }

    if options.dry_run || collected.units.is_empty() {
        if !options.dry_run && checkpoint_dirty {
            save_import_state(home, &checkpoint_state)?;
        }
        return Ok(HistoryImportReport {
            agent: agent.name().to_owned(),
            dry_run: options.dry_run,
            window_days: options.window_days,
            sessions_found: collected.sessions_found,
            tool_calls_found: collected.tool_calls_found,
            usage_records_found: collected.usage_records_found,
            spans_submitted: 0,
            spans_accepted: 0,
            spans_rejected: 0,
            batches_sent: 0,
            strip_args: options.strip_args,
            sessions_skipped_resumed: collected.sessions_skipped_resumed,
            retries: 0,
            compressed_bytes_sent: 0,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }

    let Some(conn) = conn else {
        return Err(format!(
            "no SaaS connection configured for {}",
            agent.name()
        ));
    };

    let (envelope_prefix, envelope_suffix) = build_otlp_envelope_parts(&conn)?;
    let batch_spans_cap = options.batch_spans.clamp(1, 1000);
    let batch_bytes_cap = if options.batch_bytes == 0 {
        256 * 1024
    } else {
        options.batch_bytes.min(8 * 1024 * 1024)
    };
    let batches = pack_batches(
        collected.units,
        batch_spans_cap,
        batch_bytes_cap,
        envelope_prefix.len() + envelope_suffix.len(),
    );

    let sessions = collected.sessions;
    let remaining_batches: Vec<AtomicUsize> =
        (0..sessions.len()).map(|_| AtomicUsize::new(0)).collect();
    let had_rejection: Vec<AtomicBool> = (0..sessions.len())
        .map(|_| AtomicBool::new(false))
        .collect();
    for batch in &batches {
        for &sidx in &batch.session_indices {
            if let Some(counter) = remaining_batches.get(sidx) {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let batches_total = batches.len();
    let spans_total: usize = batches.iter().map(|b| b.spans.len()).sum();
    let sessions_total = sessions.len();
    let sessions_resumed = collected.sessions_skipped_resumed;
    let concurrency = options.concurrency.clamp(1, 16).min(batches_total.max(1));
    let persist_checkpoints = options.resume || options.reset_cursor;

    let throttle = ThrottleState::new();
    let next_batch = AtomicUsize::new(0);
    let batches_completed = AtomicUsize::new(0);
    let spans_submitted = AtomicUsize::new(0);
    let spans_accepted = AtomicUsize::new(0);
    let spans_rejected = AtomicUsize::new(0);
    let compressed_bytes_sent = AtomicUsize::new(0);
    let sessions_completed = AtomicUsize::new(0);
    let first_error: Mutex<Option<String>> = Mutex::new(None);
    let progress_lock: Mutex<()> = Mutex::new(());
    let checkpoint_guard = Mutex::new(CheckpointTracker {
        state: checkpoint_state,
        unsaved_sessions: 0,
        dirty: checkpoint_dirty,
    });

    let emit_progress = |throttled: bool| {
        if let Some(cb) = on_progress {
            let _lock = progress_lock.lock().unwrap_or_else(|e| e.into_inner());
            cb(ImportProgress {
                batches_completed: batches_completed.load(Ordering::Acquire),
                batches_total,
                spans_submitted: spans_submitted.load(Ordering::Acquire),
                spans_accepted: spans_accepted.load(Ordering::Acquire),
                spans_total,
                sessions_completed: sessions_completed.load(Ordering::Acquire),
                sessions_resumed,
                sessions_total,
                retries: throttle.retries.load(Ordering::Acquire),
                throttled,
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }
    };

    let trace_url = conn.trace_url();
    let auth_header = format!("Bearer {}", conn.api_key);

    std::thread::scope(|scope| {
        for _ in 0..concurrency {
            scope.spawn(|| {
                let http = bulk_http_agent();
                loop {
                    if throttle.abort.load(Ordering::Acquire) {
                        break;
                    }
                    let idx = next_batch.fetch_add(1, Ordering::Relaxed);
                    let Some(batch) = batches.get(idx) else {
                        break;
                    };
                    if !throttle.wait_if_paused() {
                        break;
                    }
                    let gz_body =
                        match compress_batch_gzip(&envelope_prefix, &envelope_suffix, &batch.spans)
                        {
                            Ok(body) => body,
                            Err(err) => {
                                throttle.abort.store(true, Ordering::Release);
                                let mut slot =
                                    first_error.lock().unwrap_or_else(|e| e.into_inner());
                                if slot.is_none() {
                                    *slot = Some(err);
                                }
                                break;
                            }
                        };

                    match send_batch_with_retry(
                        &http,
                        &trace_url,
                        &auth_header,
                        &gz_body,
                        batch.spans.len(),
                        idx,
                        options,
                        &throttle,
                        || emit_progress(true),
                    ) {
                        Ok(Some((sub, rej))) => {
                            let acc = sub.saturating_sub(rej);
                            spans_submitted.fetch_add(sub, Ordering::AcqRel);
                            spans_accepted.fetch_add(acc, Ordering::AcqRel);
                            spans_rejected.fetch_add(rej, Ordering::AcqRel);
                            batches_completed.fetch_add(1, Ordering::AcqRel);
                            compressed_bytes_sent.fetch_add(gz_body.len(), Ordering::AcqRel);

                            if rej > 0 {
                                for &sidx in &batch.session_indices {
                                    if let Some(flag) = had_rejection.get(sidx) {
                                        flag.store(true, Ordering::Release);
                                    }
                                }
                            }

                            let mut newly_completed_indices = Vec::new();
                            for &sidx in &batch.session_indices {
                                if let Some(rem) = remaining_batches.get(sidx)
                                    && rem.fetch_sub(1, Ordering::AcqRel) == 1
                                {
                                    let rejected_any = had_rejection
                                        .get(sidx)
                                        .is_some_and(|flag| flag.load(Ordering::Acquire));
                                    if !rejected_any {
                                        sessions_completed.fetch_add(1, Ordering::AcqRel);
                                        newly_completed_indices.push(sidx);
                                    }
                                }
                            }

                            if persist_checkpoints && !newly_completed_indices.is_empty() {
                                let mut tracker =
                                    checkpoint_guard.lock().unwrap_or_else(|e| e.into_inner());
                                for sidx in newly_completed_indices {
                                    if let Some(meta) = sessions.get(sidx)
                                        && let Some(fp) = &meta.fingerprint
                                    {
                                        tracker
                                            .state
                                            .entry(scope_key.clone())
                                            .or_default()
                                            .insert(meta.path_key.clone(), fp.clone());
                                        tracker.unsaved_sessions += 1;
                                        tracker.dirty = true;
                                    }
                                }
                                if tracker.unsaved_sessions >= CHECKPOINT_FLUSH_EVERY_SESSIONS
                                    && save_import_state(home, &tracker.state).is_ok()
                                {
                                    tracker.unsaved_sessions = 0;
                                    tracker.dirty = false;
                                }
                            }

                            emit_progress(throttle.is_throttled());
                        }
                        Ok(None) => break,
                        Err(err) => {
                            throttle.abort.store(true, Ordering::Release);
                            let mut slot = first_error.lock().unwrap_or_else(|e| e.into_inner());
                            if slot.is_none() {
                                *slot = Some(err);
                            }
                            break;
                        }
                    }
                }
            });
        }
    });

    let err_opt = first_error.lock().unwrap_or_else(|e| e.into_inner()).take();
    if persist_checkpoints {
        let tracker = checkpoint_guard.lock().unwrap_or_else(|e| e.into_inner());
        if tracker.dirty {
            let save_res = save_import_state(home, &tracker.state);
            if err_opt.is_none() {
                save_res?;
            }
        }
    }

    if let Some(err) = err_opt {
        return Err(err);
    }

    Ok(HistoryImportReport {
        agent: agent.name().to_owned(),
        dry_run: false,
        window_days: options.window_days,
        sessions_found: collected.sessions_found,
        tool_calls_found: collected.tool_calls_found,
        usage_records_found: collected.usage_records_found,
        spans_submitted: spans_submitted.load(Ordering::Acquire),
        spans_accepted: spans_accepted.load(Ordering::Acquire),
        spans_rejected: spans_rejected.load(Ordering::Acquire),
        batches_sent: batches_completed.load(Ordering::Acquire),
        strip_args: options.strip_args,
        sessions_skipped_resumed: sessions_resumed,
        retries: throttle.retries.load(Ordering::Acquire),
        compressed_bytes_sent: compressed_bytes_sent.load(Ordering::Acquire),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

struct CheckpointTracker {
    state: HistoryImportState,
    unsaved_sessions: usize,
    dirty: bool,
}

struct ThrottleState {
    pause_until: Mutex<Instant>,
    abort: AtomicBool,
    retries: AtomicUsize,
}

impl ThrottleState {
    fn new() -> Self {
        Self {
            pause_until: Mutex::new(Instant::now()),
            abort: AtomicBool::new(false),
            retries: AtomicUsize::new(0),
        }
    }

    fn is_throttled(&self) -> bool {
        *self.pause_until.lock().unwrap_or_else(|e| e.into_inner()) > Instant::now()
    }

    fn advance_pause(&self, delay: Duration) {
        if delay.is_zero() {
            return;
        }
        let target = Instant::now() + delay;
        let mut guard = self.pause_until.lock().unwrap_or_else(|e| e.into_inner());
        if target > *guard {
            *guard = target;
        }
    }

    fn wait_if_paused(&self) -> bool {
        loop {
            if self.abort.load(Ordering::Acquire) {
                return false;
            }
            let target = *self.pause_until.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if target <= now {
                return true;
            }
            let step = target
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            std::thread::sleep(step);
        }
    }

    fn sleep_interruptible(&self, delay: Duration) -> bool {
        if delay.is_zero() {
            return !self.abort.load(Ordering::Acquire);
        }
        let deadline = Instant::now() + delay;
        loop {
            if self.abort.load(Ordering::Acquire) {
                return false;
            }
            let now = Instant::now();
            if deadline <= now {
                return true;
            }
            let step = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            std::thread::sleep(step);
        }
    }
}

fn parse_retry_after_delay(
    header_val: Option<&str>,
    body: &[u8],
    retry_base_ms: u64,
    attempt: u32,
) -> Duration {
    if let Some(secs) = header_val.and_then(|v| v.trim().parse::<u64>().ok()) {
        return Duration::from_secs(secs.min(30));
    }
    if let Ok(val) = serde_json::from_slice::<Value>(body)
        && let Some(raw) = val.get("retry_after_seconds")
    {
        if let Some(secs) = raw.as_u64() {
            return Duration::from_secs(secs.min(30));
        }
        if let Some(secs_f) = raw.as_f64()
            && secs_f.is_finite()
            && secs_f >= 0.0
        {
            return Duration::from_secs_f64(secs_f.min(30.0));
        }
        if let Some(secs) = raw.as_str().and_then(|s| s.trim().parse::<u64>().ok()) {
            return Duration::from_secs(secs.min(30));
        }
    }
    let ms = retry_base_ms
        .saturating_mul(1u64 << attempt.min(10))
        .min(30_000);
    Duration::from_millis(ms)
}

fn backoff_delay(base_ms: u64, attempt: u32, salt: usize) -> Duration {
    if base_ms == 0 {
        return Duration::ZERO;
    }
    let exp = base_ms.saturating_mul(1u64 << attempt.min(10)).min(30_000);
    let jitter_range = (exp / 4).max(1);
    let mix = (salt as u64)
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(u64::from(attempt).wrapping_mul(1_442_695_040_888_963_407));
    let jitter = mix % jitter_range;
    Duration::from_millis(exp.saturating_add(jitter).min(30_000))
}

fn build_otlp_envelope_parts(conn: &Connection) -> Result<(Vec<u8>, Vec<u8>), String> {
    let resource = json!({
        "attributes": [
            attr_str("service.name", "gentrail-local"),
            attr_str("service.version", env!("CARGO_PKG_VERSION")),
            attr_str("gentrail.agent_id", &conn.agent_id),
            attr_str("gentrail.client", &conn.client),
        ]
    });
    let scope = json!({
        "name": "gentrail.guard",
        "version": env!("CARGO_PKG_VERSION"),
    });
    let resource_bytes =
        serde_json::to_vec(&resource).map_err(|e| format!("encode OTLP resource: {e}"))?;
    let scope_bytes = serde_json::to_vec(&scope).map_err(|e| format!("encode OTLP scope: {e}"))?;
    let mut prefix = Vec::with_capacity(resource_bytes.len() + scope_bytes.len() + 64);
    prefix.extend_from_slice(br#"{"resourceSpans":[{"resource":"#);
    prefix.extend_from_slice(&resource_bytes);
    prefix.extend_from_slice(br#","scopeSpans":[{"scope":"#);
    prefix.extend_from_slice(&scope_bytes);
    prefix.extend_from_slice(br#","spans":["#);
    let suffix = br#"]}]}]}"#.to_vec();
    Ok((prefix, suffix))
}

fn compress_batch_gzip(prefix: &[u8], suffix: &[u8], spans: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder
        .write_all(prefix)
        .map_err(|e| format!("gzip OTLP prefix: {e}"))?;
    for (idx, span_json) in spans.iter().enumerate() {
        if idx > 0 {
            encoder
                .write_all(b",")
                .map_err(|e| format!("gzip OTLP separator: {e}"))?;
        }
        encoder
            .write_all(span_json)
            .map_err(|e| format!("gzip OTLP span: {e}"))?;
    }
    encoder
        .write_all(suffix)
        .map_err(|e| format!("gzip OTLP suffix: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("finish gzip OTLP batch: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn send_batch_with_retry(
    http: &ureq::Agent,
    trace_url: &str,
    auth_header: &str,
    gz_body: &[u8],
    span_count: usize,
    batch_idx: usize,
    options: &ImportOptions,
    throttle: &ThrottleState,
    on_throttle: impl Fn(),
) -> Result<Option<(usize, usize)>, String> {
    for attempt in 0..=options.max_retries {
        if !throttle.wait_if_paused() {
            return Ok(None);
        }
        let result = http
            .post(trace_url)
            .header("Content-Type", "application/json")
            .header("Content-Encoding", "gzip")
            .header("Authorization", auth_header)
            .send(gz_body);
        match result {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                if (200..300).contains(&status) {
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
                    return Ok(Some((span_count, rejected.min(span_count))));
                }
                if status == 429 {
                    let retry_after = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let body = resp
                        .body_mut()
                        .with_config()
                        .limit(16 * 1024)
                        .read_to_vec()
                        .unwrap_or_default();
                    if attempt >= options.max_retries {
                        return Err(format!(
                            "OTLP history import rate limited with HTTP 429 after {} retries",
                            options.max_retries
                        ));
                    }
                    let delay = parse_retry_after_delay(
                        retry_after.as_deref(),
                        &body,
                        options.retry_base_ms,
                        attempt,
                    );
                    throttle.retries.fetch_add(1, Ordering::AcqRel);
                    throttle.advance_pause(delay);
                    on_throttle();
                    continue;
                }
                let _ = resp.body_mut().with_config().limit(16 * 1024).read_to_vec();
                if matches!(status, 408 | 502 | 503 | 504) {
                    if attempt >= options.max_retries {
                        return Err(format!(
                            "OTLP history import rejected with HTTP {status} after {} retries",
                            options.max_retries
                        ));
                    }
                    throttle.retries.fetch_add(1, Ordering::AcqRel);
                    let delay = backoff_delay(options.retry_base_ms, attempt, batch_idx);
                    if !throttle.sleep_interruptible(delay) {
                        return Ok(None);
                    }
                    continue;
                }
                return Err(format!("OTLP history import rejected with HTTP {status}"));
            }
            Err(err) => {
                if attempt >= options.max_retries {
                    return Err(format!(
                        "OTLP history import failed after {} retries: {err}",
                        options.max_retries
                    ));
                }
                throttle.retries.fetch_add(1, Ordering::AcqRel);
                let delay = backoff_delay(options.retry_base_ms, attempt, batch_idx);
                if !throttle.sleep_interruptible(delay) {
                    return Ok(None);
                }
            }
        }
    }
    Err("OTLP history import exhausted retries".into())
}

struct SessionMeta {
    path_key: String,
    fingerprint: Option<FileFingerprint>,
}

struct TraceUnit {
    session_idx: usize,
    spans: Vec<Vec<u8>>,
}

struct PackedBatch {
    spans: Vec<Vec<u8>>,
    session_indices: Vec<usize>,
}

fn pack_batches(
    units: Vec<TraceUnit>,
    max_spans: usize,
    max_bytes: usize,
    envelope_overhead: usize,
) -> Vec<PackedBatch> {
    let mut batches = Vec::new();
    let mut current_spans: Vec<Vec<u8>> = Vec::with_capacity(max_spans.min(256));
    let mut current_sessions: Vec<usize> = Vec::new();
    let mut current_bytes = envelope_overhead;

    for mut unit in units {
        let unit_spans = unit.spans.len();
        if unit_spans == 0 {
            continue;
        }
        let unit_bytes: usize = unit.spans.iter().map(|s| s.len() + 1).sum();
        if !current_spans.is_empty()
            && (current_spans.len() + unit_spans > max_spans
                || current_bytes + unit_bytes > max_bytes)
        {
            current_sessions.sort_unstable();
            current_sessions.dedup();
            batches.push(PackedBatch {
                spans: std::mem::take(&mut current_spans),
                session_indices: std::mem::take(&mut current_sessions),
            });
            current_bytes = envelope_overhead;
        }
        current_spans.append(&mut unit.spans);
        current_bytes += unit_bytes;
        if current_sessions.last() != Some(&unit.session_idx) {
            current_sessions.push(unit.session_idx);
        }
    }
    if !current_spans.is_empty() {
        current_sessions.sort_unstable();
        current_sessions.dedup();
        batches.push(PackedBatch {
            spans: current_spans,
            session_indices: current_sessions,
        });
    }
    batches
}

#[derive(Default)]
struct CollectedImport {
    sessions_found: usize,
    sessions_skipped_resumed: usize,
    tool_calls_found: usize,
    usage_records_found: usize,
    sessions: Vec<SessionMeta>,
    units: Vec<TraceUnit>,
}

struct CollectContext<'a> {
    agent_id: &'a str,
    client_name: &'a str,
    cutoff: Option<SystemTime>,
    strip_args: bool,
    collect_spans: bool,
    resume_scope: Option<&'a BTreeMap<String, FileFingerprint>>,
}

struct ParsedToolCall {
    call_id: String,
    tool_name: String,
    args: Value,
    at_ns: u64,
}

fn collect_session_records(
    dir: &Path,
    ctx: &CollectContext<'_>,
    out: &mut CollectedImport,
    depth: u8,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            collect_session_records(&path, ctx, out, depth + 1);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let mtime = meta.modified().ok();
        if let (Some(c), Some(m)) = (ctx.cutoff, mtime)
            && m < c
        {
            continue;
        }
        let path_key = path.display().to_string();
        if let Some(existing) = ctx.resume_scope.and_then(|scope| scope.get(&path_key))
            && fingerprint_matches(existing, &meta)
        {
            out.sessions_skipped_resumed += 1;
            continue;
        }
        let Ok(file) = fs::File::open(&path) else {
            continue;
        };
        let fallback_ns = mtime
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let fallback_session = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("session")
            .to_owned();
        let is_subagent = path
            .components()
            .any(|c| c.as_os_str().to_str() == Some("subagents"));

        let mut session_id = fallback_session;
        let mut tool_calls: Vec<ParsedToolCall> = Vec::new();
        let mut failed_ids: BTreeSet<String> = BTreeSet::new();
        let mut session_units: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut turn_idx = 0usize;
        let mut session_usage_count = 0usize;
        let mut codex_model = String::new();
        let mut last_codex_total_tokens: Option<i64> = None;

        for line in std::io::BufRead::lines(std::io::BufReader::new(file)) {
            let Ok(line) = line else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let entry_type = val.get("type").and_then(Value::as_str).unwrap_or("");
            if entry_type == "session"
                && let Some(id) = val.get("id").and_then(Value::as_str)
                && !id.is_empty()
            {
                session_id = id.to_owned();
            } else if entry_type == "session_meta"
                && let Some(id) = val
                    .get("payload")
                    .and_then(|p| p.get("id"))
                    .and_then(Value::as_str)
                && !id.is_empty()
            {
                session_id = id.to_owned();
            } else if let Some(id) = val.get("sessionId").and_then(Value::as_str)
                && !id.is_empty()
            {
                session_id = id.to_owned();
            }

            if entry_type == "turn_context"
                && let Some(model) = val
                    .get("payload")
                    .and_then(|p| p.get("model"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                && !model.is_empty()
            {
                codex_model = model.to_owned();
            }

            let msg = val.get("message");
            let at_ns = parse_timestamp_ns(&val, msg, fallback_ns);

            // Codex JSONL entries (`response_item` tool calls/outputs and `event_msg` token_count).
            if let Some(payload) = val.get("payload") {
                let ptype = payload.get("type").and_then(Value::as_str).unwrap_or("");
                if entry_type == "response_item" {
                    if matches!(
                        ptype,
                        "function_call" | "custom_tool_call" | "local_shell_call"
                    ) {
                        let cid = payload
                            .get("call_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("call-{turn_idx}"));
                        let name = payload
                            .get("name")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(ptype);
                        let args = if ctx.strip_args || !ctx.collect_spans {
                            json!({})
                        } else {
                            let raw_field = match ptype {
                                "custom_tool_call" => {
                                    payload.get("input").or_else(|| payload.get("action"))
                                }
                                "local_shell_call" => payload.get("action"),
                                _ => payload.get("arguments"),
                            };
                            let parsed_args = match raw_field {
                                Some(Value::String(s)) => serde_json::from_str::<Value>(s)
                                    .unwrap_or_else(|_| {
                                        if s.trim().is_empty() {
                                            json!({})
                                        } else {
                                            json!({ "command": s })
                                        }
                                    }),
                                Some(other) => other.clone(),
                                None => json!({}),
                            };
                            sanitize_tool_args(&parsed_args)
                        };
                        tool_calls.push(ParsedToolCall {
                            call_id: cid,
                            tool_name: name.to_owned(),
                            args,
                            at_ns,
                        });
                    } else if matches!(ptype, "function_call_output" | "custom_tool_call_output")
                        && codex_output_failed(payload.get("output"))
                        && let Some(cid) = payload.get("call_id").and_then(Value::as_str)
                        && !cid.is_empty()
                    {
                        failed_ids.insert(cid.to_owned());
                    }
                } else if entry_type == "event_msg"
                    && ptype == "token_count"
                    && let Some(info) = payload.get("info")
                {
                    let total_seen = info
                        .get("total_token_usage")
                        .and_then(|t| t.get("total_tokens"))
                        .and_then(Value::as_i64);
                    let is_dup = total_seen.is_some() && total_seen == last_codex_total_tokens;
                    if !is_dup && let Some(last) = info.get("last_token_usage") {
                        let raw_in = last
                            .get("input_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or(0)
                            .max(0);
                        let cache_read = last
                            .get("cached_input_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or(0)
                            .max(0);
                        let input = raw_in.saturating_sub(cache_read);
                        let output = last
                            .get("output_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or(0)
                            .max(0);
                        let model = info
                            .get("model")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(codex_model.as_str());
                        if !model.is_empty() && input + output + cache_read > 0 {
                            if let Some(t) = total_seen {
                                last_codex_total_tokens = Some(t);
                            }
                            if ctx.collect_spans {
                                let span = build_usage_record_span(
                                    ctx.agent_id,
                                    ctx.client_name,
                                    &session_id,
                                    &format!("import:{path_key}#{turn_idx}"),
                                    model,
                                    input,
                                    output,
                                    cache_read,
                                    0,
                                    0,
                                    at_ns,
                                    is_subagent,
                                );
                                if let Ok(encoded) = serde_json::to_vec(&span) {
                                    session_units.push(vec![encoded]);
                                }
                            }
                            session_usage_count += 1;
                        }
                    }
                }
            }

            if let Some(msg) = msg {
                // 1. OMP toolResult line (`role: "toolResult"`, `toolCallId`, `isError`)
                if msg.get("role").and_then(Value::as_str) == Some("toolResult")
                    && msg.get("isError").and_then(Value::as_bool) == Some(true)
                    && let Some(cid) = msg
                        .get("toolCallId")
                        .or_else(|| msg.get("tool_use_id"))
                        .and_then(Value::as_str)
                {
                    failed_ids.insert(cid.to_owned());
                }

                // 2. Content blocks: tool_use / toolCall and Claude tool_result
                if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
                    for (bidx, b) in blocks.iter().enumerate() {
                        let k = b.get("type").and_then(Value::as_str).unwrap_or("");
                        if matches!(k, "tool_use" | "toolCall")
                            && let Some(name) = b.get("name").and_then(Value::as_str)
                        {
                            let cid = b
                                .get("id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("call-{turn_idx}-{bidx}"));
                            let args = if ctx.strip_args || !ctx.collect_spans {
                                json!({})
                            } else {
                                let raw_args = b
                                    .get("arguments")
                                    .or_else(|| b.get("input"))
                                    .cloned()
                                    .unwrap_or_else(|| json!({}));
                                sanitize_tool_args(&raw_args)
                            };
                            tool_calls.push(ParsedToolCall {
                                call_id: cid,
                                tool_name: name.to_owned(),
                                args,
                                at_ns,
                            });
                        } else if k == "tool_result"
                            && b.get("is_error").and_then(Value::as_bool) == Some(true)
                            && let Some(cid) = b.get("tool_use_id").and_then(Value::as_str)
                        {
                            failed_ids.insert(cid.to_owned());
                        }
                    }
                }

                // 3. Per-turn model usage record (OMP + Claude fields, including cache tokens)
                if let Some(u) = msg.get("usage") {
                    let model = msg
                        .get("model")
                        .or_else(|| val.get("model"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let input = u
                        .get("input")
                        .or_else(|| u.get("input_tokens"))
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .max(0);
                    let output = u
                        .get("output")
                        .or_else(|| u.get("output_tokens"))
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .max(0);
                    let cache_read = u
                        .get("cacheRead")
                        .or_else(|| u.get("cache_read_input_tokens"))
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .max(0);
                    let (cache_write_5m, cache_write_1h) =
                        if let Some(cc) = u.get("cache_creation").and_then(Value::as_object) {
                            let w5 = cc
                                .get("ephemeral_5m_input_tokens")
                                .and_then(Value::as_i64)
                                .unwrap_or(0)
                                .max(0);
                            let w1 = cc
                                .get("ephemeral_1h_input_tokens")
                                .and_then(Value::as_i64)
                                .unwrap_or(0)
                                .max(0);
                            (w5, w1)
                        } else {
                            let w = u
                                .get("cacheWrite")
                                .or_else(|| u.get("cache_creation_input_tokens"))
                                .and_then(Value::as_i64)
                                .unwrap_or(0)
                                .max(0);
                            (w, 0)
                        };
                    let total = input + output + cache_read + cache_write_5m + cache_write_1h;
                    if !model.is_empty() && total > 0 {
                        if ctx.collect_spans {
                            let span = build_usage_record_span(
                                ctx.agent_id,
                                ctx.client_name,
                                &session_id,
                                &format!("import:{path_key}#{turn_idx}"),
                                model,
                                input,
                                output,
                                cache_read,
                                cache_write_5m,
                                cache_write_1h,
                                at_ns,
                                is_subagent,
                            );
                            if let Ok(encoded) = serde_json::to_vec(&span) {
                                session_units.push(vec![encoded]);
                            }
                        }
                        session_usage_count += 1;
                    }
                }
            }
            turn_idx += 1;
        }

        let session_tool_count = tool_calls.len();
        if ctx.collect_spans {
            for tc in tool_calls {
                let failed = failed_ids.contains(&tc.call_id);
                let pair = build_tool_observation_spans(
                    ctx.agent_id,
                    ctx.client_name,
                    &session_id,
                    &tc.call_id,
                    &tc.tool_name,
                    &tc.args,
                    failed,
                    tc.at_ns,
                    &[],
                );
                if let (Ok(root_bytes), Ok(tool_bytes)) =
                    (serde_json::to_vec(&pair[0]), serde_json::to_vec(&pair[1]))
                {
                    session_units.push(vec![root_bytes, tool_bytes]);
                }
            }
        }

        out.usage_records_found += session_usage_count;
        out.tool_calls_found += session_tool_count;

        if session_usage_count > 0 || session_tool_count > 0 {
            out.sessions_found += 1;
            if ctx.collect_spans && !session_units.is_empty() {
                let session_idx = out.sessions.len();
                let total_spans: usize = session_units.iter().map(Vec::len).sum();
                out.sessions.push(SessionMeta {
                    path_key,
                    fingerprint: file_fingerprint(&meta, total_spans),
                });
                for spans in session_units {
                    out.units.push(TraceUnit { session_idx, spans });
                }
            }
        }
    }
}

fn codex_output_failed(output: Option<&Value>) -> bool {
    let Some(val) = output else {
        return false;
    };
    if let Some(code) = val
        .get("exit_code")
        .or_else(|| val.get("metadata").and_then(|m| m.get("exit_code")))
        .and_then(Value::as_i64)
    {
        return code != 0;
    }
    let Some(text) = val.as_str() else {
        return false;
    };
    if let Ok(parsed) = serde_json::from_str::<Value>(text)
        && let Some(code) = parsed
            .get("exit_code")
            .or_else(|| parsed.get("metadata").and_then(|m| m.get("exit_code")))
            .and_then(Value::as_i64)
    {
        return code != 0;
    }
    for line in text.lines().take(4) {
        if let Some(rest) = line.strip_prefix("Process exited with code ")
            && let Some(num) = rest.split_whitespace().next()
            && let Ok(code) = num.parse::<i64>()
        {
            return code != 0;
        }
    }
    false
}

fn db_file_fingerprint(
    path: &Path,
    meta: &fs::Metadata,
    spans_accepted: usize,
) -> Option<FileFingerprint> {
    let is_db = path.extension().and_then(|e| e.to_str()) == Some("db");
    let mtime = effective_file_mtime(path, is_db)?;
    let dur = mtime.duration_since(UNIX_EPOCH).ok()?;
    let wal_len = if is_db {
        fs::metadata(path.with_extension("db-wal"))
            .ok()
            .map(|m| m.len())
            .unwrap_or(0)
    } else {
        0
    };
    Some(FileFingerprint {
        mtime_secs: dur.as_secs(),
        mtime_nanos: dur.subsec_nanos(),
        byte_len: meta.len().saturating_add(wal_len),
        spans_accepted,
    })
}

fn db_fingerprint_matches(existing: &FileFingerprint, path: &Path, meta: &fs::Metadata) -> bool {
    let Some(current) = db_file_fingerprint(path, meta, existing.spans_accepted) else {
        return false;
    };
    existing.mtime_secs == current.mtime_secs
        && existing.mtime_nanos == current.mtime_nanos
        && existing.byte_len == current.byte_len
}

fn collect_agy_session_records(
    dir: &Path,
    ctx: &CollectContext<'_>,
    out: &mut CollectedImport,
    depth: u8,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            collect_agy_session_records(&path, ctx, out, depth + 1);
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str());
        let is_db = ext == Some("db");
        if !is_db && ext != Some("jsonl") {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let mtime = effective_file_mtime(&path, is_db);
        if let (Some(c), Some(m)) = (ctx.cutoff, mtime)
            && m < c
        {
            continue;
        }
        let path_key = path.display().to_string();
        if let Some(existing) = ctx.resume_scope.and_then(|scope| scope.get(&path_key))
            && db_fingerprint_matches(existing, &path, &meta)
        {
            out.sessions_skipped_resumed += 1;
            continue;
        }
        let fallback_ns = mtime
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let parse_args = ctx.collect_spans && !ctx.strip_args;

        let extracted = if is_db {
            match crate::agy_database::extract_session_from_db(&path, fallback_ns, parse_args) {
                Ok(session) => session,
                Err(_) => continue,
            }
        } else {
            let Ok(file) = fs::File::open(&path) else {
                continue;
            };
            let steps: Vec<_> = std::io::BufRead::lines(std::io::BufReader::new(file))
                .map_while(Result::ok)
                .filter_map(|line| crate::agy::decode_step_json(line.as_bytes()))
                .collect();
            let (tool_calls, usage_records) =
                crate::agy::extract_steps_for_import(steps, fallback_ns, &[], parse_args);
            let session_id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("session")
                .to_owned();
            crate::agy::AgyExtractedSession {
                session_id,
                tool_calls,
                usage_records,
            }
        };

        let session_tool_count = extracted.tool_calls.len();
        let session_usage_count = extracted.usage_records.len();
        if session_tool_count == 0 && session_usage_count == 0 {
            continue;
        }

        let mut session_units: Vec<Vec<Vec<u8>>> = Vec::new();
        if ctx.collect_spans {
            for usage in extracted.usage_records {
                let span = build_usage_record_span(
                    ctx.agent_id,
                    ctx.client_name,
                    &extracted.session_id,
                    &format!("import:{path_key}#{}", usage.record_key),
                    &usage.model,
                    usage.input_tokens,
                    usage.output_tokens,
                    usage.cache_read_tokens,
                    0,
                    0,
                    usage.at_ns,
                    false,
                );
                if let Ok(encoded) = serde_json::to_vec(&span) {
                    session_units.push(vec![encoded]);
                }
            }
            for tc in extracted.tool_calls {
                let args = if ctx.strip_args {
                    json!({})
                } else {
                    sanitize_tool_args(&tc.raw_args)
                };
                let pair = build_tool_observation_spans(
                    ctx.agent_id,
                    ctx.client_name,
                    &extracted.session_id,
                    &tc.call_id,
                    &tc.tool_name,
                    &args,
                    tc.failed,
                    tc.at_ns,
                    &[],
                );
                if let (Ok(root_bytes), Ok(tool_bytes)) =
                    (serde_json::to_vec(&pair[0]), serde_json::to_vec(&pair[1]))
                {
                    session_units.push(vec![root_bytes, tool_bytes]);
                }
            }
        }

        out.usage_records_found += session_usage_count;
        out.tool_calls_found += session_tool_count;
        out.sessions_found += 1;
        if ctx.collect_spans && !session_units.is_empty() {
            let session_idx = out.sessions.len();
            let total_spans: usize = session_units.iter().map(Vec::len).sum();
            out.sessions.push(SessionMeta {
                path_key,
                fingerprint: db_file_fingerprint(&path, &meta, total_spans),
            });
            for spans in session_units {
                out.units.push(TraceUnit { session_idx, spans });
            }
        }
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
