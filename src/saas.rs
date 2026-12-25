//! Connected-agent SaaS parity: typed `Connection` persistence, `/api/v1/access`
//! verification, `/api/v1/decide` policy enforcement, and OTLP/HTTP JSON trace
//! export (`POST /v1/traces`) across all five harnesses (including OMP).

mod admission;
mod attribution;
mod conversations;
mod coverage;
mod fast_jsonl;
pub(crate) mod live;
pub(crate) mod live_usage;
mod multi;
mod otlp_proto;
mod progress;
mod receipts;
mod upload;

pub use coverage::{HistoryCoverage, RequestTotals, SupportingRequests};
pub use multi::{
    ImportAgent, InterruptedImport, MultiHistoryImportReport, discover_local_session_counts,
    empty_import_hint, import_all_history_in_scope, import_all_history_with_options,
    sync_all_sessions_with_options, zero_session_hint,
};
pub use otlp_proto::OtlpWireFormat;
pub use progress::ImportProgress;

use crate::{fix::Agent, report::Report, scope::Scope};
use attribution::{ProjectNames, project_attr};
use chrono::{DateTime, Utc};
use coverage::Outcome;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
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
            org_id: None,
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
        if self
            .org_id
            .as_ref()
            .is_some_and(|id| id.trim().is_empty() || id.len() > 256)
        {
            return Err("invalid credential organization identity".into());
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

    pub fn matches_server(&self, server: &str) -> bool {
        self.endpoint == normalize_endpoint(server, "/api/v1/decide")
    }

    pub fn access_url(&self) -> String {
        let base = self
            .endpoint
            .strip_suffix("/api/v1/decide")
            .unwrap_or(&self.endpoint)
            .trim_end_matches('/');
        format!("{base}/api/v1/access")
    }

    /// Hook settings an administrator chose for the organization.
    fn controls_url(&self) -> String {
        let base = self
            .endpoint
            .strip_suffix("/api/v1/decide")
            .unwrap_or(&self.endpoint)
            .trim_end_matches('/');
        format!("{base}/api/v1/guard/controls")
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

    // A late policy response for an old account must never become active
    // when the same harness signs in to another workspace.
    fn policy_cache_id(&self) -> String {
        let mut hash = Sha256::new();
        for part in [
            self.client.as_str(),
            &self.endpoint,
            &self.trace_url(),
            &self.agent_id,
            self.org_id.as_deref().unwrap_or_default(),
            &self.api_key,
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        format!("{:x}", hash.finalize())
    }

    pub fn save(&self, home: &Path) -> Result<PathBuf, String> {
        self.validate()?;
        let dir = connections_dir(home);
        fs::create_dir_all(&dir).map_err(|e| format!("create connections dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let gentrail_dir = home.join(".gentrail");
            fs::set_permissions(&gentrail_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod .gentrail dir: {e}"))?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod connections dir: {e}"))?;
        }
        let path = dir.join(format!("{}.json", self.client));
        if path.exists() && path.is_symlink() {
            return Err("refusing to write connection through symlink".into());
        }
        let agent = Agent::parse(&self.client)?;
        if PolicyBundle::path(home, agent).exists()
            && Self::load(home, agent)
                .ok()
                .flatten()
                .is_none_or(|existing| existing.policy_cache_id() != self.policy_cache_id())
        {
            clear_policy(home, agent)?;
        }
        let account = format!("{}:{}", hex_id(&home.to_string_lossy(), 8), self.client);
        let mut to_write = self.clone();
        if crate::credstore::store(&account, &self.api_key) {
            to_write.api_key = crate::credstore::KEYCHAIN_SENTINEL.to_owned();
        }
        let payload = serde_json::to_vec_pretty(&to_write)
            .map_err(|e| format!("serialize connection: {e}"))?;
        write_private_file(&path, &payload)?;
        Ok(path)
    }

    /// Whether an account is saved, without reading its key from the keychain.
    pub fn saved(home: &Path, client: &str) -> bool {
        connections_dir(home)
            .join(format!("{client}.json"))
            .is_file()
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
        if conn.client != agent.name() {
            return Err("connection does not match requested agent".into());
        }
        if conn.api_key == crate::credstore::KEYCHAIN_SENTINEL {
            let account = format!("{}:{}", hex_id(&home.to_string_lossy(), 8), conn.client);
            conn.api_key = crate::credstore::load(&account).ok_or_else(|| {
                format!(
                    "SaaS API key for {0} not found in OS keychain; run `gentrail saas login --agent {0}`",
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
        clear_policy(home, agent)?;
        let path = connections_dir(home).join(format!("{}.json", agent.name()));
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(&path).map_err(|e| format!("remove connection: {e}"))?;
        Ok(true)
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
    let tmp = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| format!("create temporary configuration: {e}"))?;
    if let Err(e) = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&tmp, path))
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!("save configuration: {e}"));
    }
    Ok(())
}

fn clear_policy(home: &Path, agent: Agent) -> Result<(), String> {
    match fs::remove_file(PolicyBundle::path(home, agent)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("clear previous policy bundle: {error}")),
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
    let uri: ureq::http::Uri = url.parse().map_err(|_| "invalid SaaS endpoint")?;
    if uri.authority().is_some_and(|a| !a.as_str().contains('@'))
        && uri.query().is_none()
        && !url.contains('#')
        && (uri.scheme_str() == Some("https")
            || (uri.scheme_str() == Some("http")
                && matches!(uri.host(), Some("127.0.0.1" | "localhost" | "[::1]"))))
    {
        return Ok(());
    }
    Err("endpoint must use HTTPS or loopback HTTP, without credentials or query strings".into())
}

fn http_with_timeout(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into()
}

fn http_agent() -> ureq::Agent {
    http_with_timeout(HTTP_TIMEOUT)
}

fn bulk_http_agent() -> ureq::Agent {
    http_with_timeout(BULK_HTTP_TIMEOUT)
}

/// Discover the identity bound to the bearer credential when available.
struct CredentialAccess {
    agent_id: Option<String>,
    org_id: Option<String>,
}

fn credential_access(conn: &Connection) -> Result<CredentialAccess, String> {
    conn.validate()?;
    let url = conn.access_url();
    let mut resp = http_agent()
        .get(&url)
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .call()
        .map_err(|e| format!("access check failed: {e}"))?;
    let status = resp.status().as_u16();
    if status != 200 {
        return Err(format!("access check rejected with HTTP {status}"));
    }
    let body = resp
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_vec()
        .map_err(|_| "could not read credential access response")?;
    let doc: Value =
        serde_json::from_slice(&body).map_err(|_| "invalid credential access response")?;
    if !doc.is_object() || doc.get("ok").is_some_and(|ok| ok != true) {
        return Err("credential access declined".into());
    }
    // Current servers return the credential's actual grants. Keep the legacy
    // positive acknowledgement, but never infer access from an empty object.
    if let Some(permissions) = doc.get("permissions")
        && !permissions
            .as_array()
            .is_some_and(|items| items.iter().any(|p| p == "decide"))
    {
        return Err("credential lacks decision access for this hook".into());
    }
    let agent_id = match doc.get("agent_id") {
        Some(Value::String(id)) if !id.trim().is_empty() => Some(id.clone()),
        None if doc["ok"] == true => None,
        _ => return Err("missing or invalid credential agent identity".into()),
    };
    let org_id = match doc.get("organization_id") {
        Some(Value::String(id)) if !id.trim().is_empty() && id.len() <= 256 => Some(id.clone()),
        None => None,
        _ => return Err("invalid credential organization identity".into()),
    };
    if conn.org_id.is_some() && org_id != conn.org_id {
        return Err("credential belongs to another workspace. Reconnect before setup".into());
    }
    Ok(CredentialAccess { agent_id, org_id })
}

fn verified_access(conn: &Connection) -> Result<CredentialAccess, String> {
    let access = credential_access(conn)?;
    if let Some(bound) = access.agent_id.as_ref()
        && bound != &conn.agent_id
    {
        return Err("credential belongs to another agent. Reconnect before setup".into());
    }
    Ok(access)
}

/// Verify saved credentials without changing settings or agent attribution.
pub fn verify_access(conn: &Connection) -> Result<(), String> {
    verified_access(conn).map(drop)
}

/// Explicit setup upgrades legacy credentials that predate organization IDs.
pub fn verify_setup_access(home: &Path, conn: &mut Connection) -> Result<(), String> {
    let access = verified_access(conn)?;
    if conn.org_id.is_none() && access.org_id.is_some() {
        conn.org_id = access.org_id;
        conn.save(home)?;
    }
    Ok(())
}

/// Manual API keys can be bound to a custom agent ID by the server.
pub fn bind_access(conn: &mut Connection) -> Result<(), String> {
    let access = credential_access(conn)?;
    if let Some(bound) = access.agent_id {
        conn.agent_id = bound;
    }
    conn.org_id = access.org_id;
    conn.validate()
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
            "ALLOW" => Self::Allow,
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

fn decide_prepared(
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

fn unreachable_response(policy: WhenUnreachable, detail: &str) -> DecideResponse {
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
        let usage = m.usage();
        let span_id = hex_id(&format!("{trace_id}:project:{project}"), 8);
        let models = m.models.iter().cloned().collect::<Vec<_>>().join(",");
        let mut span = json!({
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
                attr_int("gentrail.duration_ms", m.duration_ms as i64),
                attr_int("gentrail.sub_agents", i64::from(m.sub_agents)),
                attr_str("gen_ai.request.model", &models),
            ],
            "status": { "code": 1 }
        });
        // Leave out unknown totals. The server would read a zero as a known value.
        if let Some(attributes) = span["attributes"].as_array_mut() {
            if let Some(tokens) = usage.tokens {
                attributes.extend([
                    attr_int("gen_ai.usage.input_tokens", tokens.input as i64),
                    attr_int("gen_ai.usage.output_tokens", tokens.output as i64),
                    attr_int("gen_ai.usage.cache_read_tokens", tokens.cache_read as i64),
                ]);
            }
            if let Some(micros) = usage.cost_micros {
                attributes.push(attr_int("gentrail.estimated_cost_micros", micros as i64));
            }
        }
        spans.push(span);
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
    let mut resp = http_agent()
        .post(&conn.trace_url())
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .send(body)
        .map_err(|e| format!("OTLP export failed: {e}"))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        Ok(receipts::read(&mut resp, span_count)?.accepted)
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
    pub wire_format: OtlpWireFormat,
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
            wire_format: OtlpWireFormat::default(),
        }
    }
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
    end: DateTime<Utc>,
    scope: &Scope,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
) -> Result<HistoryImportReport, String> {
    let conn = Connection::load(home, agent)?
        .ok_or_else(|| format!("no SaaS connection configured for {}", agent.name()))?;
    let report = import_history_in_scope(home, agent, options, on_progress, end.into(), scope)?;
    if !options.dry_run {
        refresh_policy(home, agent, &conn);
    }
    Ok(report)
}

/// Refresh cached rules independently of any history import.
pub fn refresh_policy(home: &Path, agent: Agent, conn: &Connection) {
    let existing_etag = PolicyBundle::load_for(home, agent, Some(conn))
        .ok()
        .flatten()
        .filter(PolicyBundle::is_current)
        .map(|b| b.etag);
    // A 304 cannot renew the issue/expiry times of a cached bundle.
    if let Ok(Some(bundle)) = fetch_policy_bundle(conn, existing_etag.as_deref())
        && Connection::load(home, agent).ok().flatten().as_ref() == Some(conn)
    {
        let _ = bundle.save_for(home, agent, Some(conn));
    }
}

fn is_zero(n: &usize) -> bool {
    *n == 0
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
    /// Submitted spans for which the collector supplied no persistence receipt.
    pub spans_unverified: usize,
    /// Present as a pair only when every batch has an exact write breakdown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spans_created: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spans_replayed: Option<usize>,
    pub batches_sent: usize,
    pub strip_args: bool,
    /// `sent`, `hidden` by the organization, or `unsupported` by the server.
    /// Absent from a dry run, which doesn't contact the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_names: Option<&'static str>,
    pub sessions_skipped_resumed: usize,
    /// Spans that earlier runs uploaded from the files skipped by this one.
    /// With `spans_submitted`, this covers every file with usage.
    pub spans_already_imported: usize,
    /// Session files that could not be read in full. Never checkpointed.
    #[serde(skip_serializing_if = "is_zero")]
    pub sessions_incomplete: usize,
    pub coverage: HistoryCoverage,
    /// Covers the files read by this run. Only omp records these requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supporting_requests: Option<SupportingRequests>,
    pub retries: usize,
    pub compressed_bytes_sent: usize,
    pub elapsed_ms: u64,
}

impl HistoryImportReport {
    /// Sessions imported by this run, then those left out of it.
    pub fn session_summary(&self) -> String {
        let mut summary = format!("{} session(s)", self.sessions_found);
        if self.sessions_skipped_resumed > 0 {
            summary.push_str(&format!(", {} resumed", self.sessions_skipped_resumed));
        }
        if self.sessions_incomplete > 0 {
            summary.push_str(&format!(", {} incomplete", self.sessions_incomplete));
        }
        summary
    }

    /// Ingest acknowledgements describe storage, not dashboard freshness.
    pub fn span_summary(&self) -> String {
        let mut summary = format!(
            "{} submitted, {} accepted, {} rejected",
            self.spans_submitted, self.spans_accepted, self.spans_rejected
        );
        if let (Some(created), Some(replayed)) = (self.spans_created, self.spans_replayed) {
            summary.push_str(&format!(", {created} new, {replayed} already stored"));
        }
        if self.spans_unverified > 0 {
            summary.push_str(&format!(
                ", {} unverified (no server receipt)",
                self.spans_unverified
            ));
        }
        summary
    }
}

// Lowercase letters and digits only, matching the normalized input keys.
const DROPPED_ARG_KEYS: &[&str] = &[
    "content",
    "newstring",
    "oldstring",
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
    "newsource",
    "oldsource",
    "filecontent",
    "filecontents",
    "oldcontent",
    "newcontent",
    "plan",
    "todos",
    "question",
    "questions",
    "answer",
    "systemprompt",
    "userprompt",
    "systeminstructions",
    "instructions",
    "summary",
    "comment",
    "valuetext",
    "inputtext",
    "patchtext",
    // Antigravity file edits.
    "codecontent",
    "replacementcontent",
    "targetcontent",
    "instruction",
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
    let masked = crate::pii::redact(&value).unwrap_or_else(|_| "[redacted]".into());
    if masked.chars().count() > max_chars {
        masked.chars().take(max_chars).collect()
    } else {
        masked
    }
}

fn arg_key_policy(client: &str, key: &str) -> Option<(bool, usize)> {
    if key.len() > 128 || (client == "codex" && !rollout::ARG_KEYS.contains(&key)) {
        return None;
    }
    let lower = key.to_ascii_lowercase();
    let compact: String = lower.chars().filter(char::is_ascii_alphanumeric).collect();
    if compact.is_empty()
        || DROPPED_ARG_KEYS.contains(&compact.as_str())
        || [
            "password",
            "passwd",
            "authorization",
            "cookie",
            "apikey",
            "token",
            "secret",
            "privatekey",
            "credential",
        ]
        .iter()
        .any(|needle| compact.contains(needle))
    {
        return None;
    }
    let is_cmd = matches!(
        lower.as_str(),
        "command" | "cmd" | "script" | "query" | "sql" | "statement"
    );
    let limit = if is_cmd { 400 } else { 160 };
    Some((is_cmd, limit))
}

pub(crate) fn sanitize_tool_args(client: &str, args: &Value) -> Value {
    let Some(map) = args.as_object() else {
        return json!({});
    };
    let mut out = serde_json::Map::new();
    for (k, v) in map {
        if out.len() >= 24 {
            break;
        }
        let Some((is_cmd, limit)) = arg_key_policy(client, k) else {
            continue;
        };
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

/// Stream-parse and sanitize a top-level tool-argument JSON object directly
/// from an `io::Read` source, skipping dropped content keys (`CodeContent`,
/// `content`, `patch`, etc.) via `IgnoredAny` without allocating them.
pub(crate) fn sanitize_tool_args_from_reader(client: &str, reader: impl std::io::Read) -> Value {
    use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

    struct CmdArrayVisitor;
    impl<'de> Visitor<'de> for CmdArrayVisitor {
        type Value = String;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("command argument array")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            struct OptStr;
            impl<'de> Visitor<'de> for OptStr {
                type Value = Option<String>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("optional string element")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(Some(v.to_owned()))
                }
                fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                    Ok(Some(v))
                }
                fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_seq<S: SeqAccess<'de>>(self, mut s: S) -> Result<Self::Value, S::Error> {
                    while s.next_element::<IgnoredAny>()?.is_some() {}
                    Ok(None)
                }
                fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Self::Value, M::Error> {
                    while m.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                    Ok(None)
                }
            }
            struct OptStrSeed;
            impl<'de> DeserializeSeed<'de> for OptStrSeed {
                type Value = Option<String>;
                fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                    d.deserialize_any(OptStr)
                }
            }

            let mut joined = String::new();
            let mut overflowed = false;
            while let Some(item) = seq.next_element_seed(OptStrSeed)? {
                let Some(part) = item else { continue };
                if overflowed {
                    continue;
                }
                if !joined.is_empty() {
                    joined.push(' ');
                }
                if joined.len().saturating_add(part.len()) > crate::pii::TEXT_BYTES_MAX {
                    overflowed = true;
                } else {
                    joined.push_str(&part);
                }
            }
            if overflowed {
                Ok("[redacted]".to_owned())
            } else {
                Ok(joined)
            }
        }
    }

    struct KeptValueSeed {
        is_cmd: bool,
        limit: usize,
    }
    impl<'de> DeserializeSeed<'de> for KeptValueSeed {
        type Value = Option<Value>;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_any(self)
        }
    }
    impl<'de> Visitor<'de> for KeptValueSeed {
        type Value = Option<Value>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("tool argument value")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(Value::String(sanitize_arg_string(v, self.limit))))
        }
        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(Value::String(sanitize_arg_string(&v, self.limit))))
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(Value::Bool(v)))
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(Value::Number(v.into())))
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(Value::Number(v.into())))
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
            Ok(serde_json::Number::from_f64(v).map(Value::Number))
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if self.is_cmd {
                let joined = CmdArrayVisitor.visit_seq(seq)?;
                Ok(Some(Value::String(sanitize_arg_string(
                    &joined, self.limit,
                ))))
            } else {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            // Preserve `serde_json`'s arbitrary_precision number representation if encountered.
            let mut single_num: Option<serde_json::Number> = None;
            let mut count = 0usize;
            while let Some(k) = map.next_key::<String>()? {
                count += 1;
                if count == 1 && k == "$serde_json::private::Number" {
                    let s: String = map.next_value()?;
                    single_num = s.parse::<serde_json::Number>().ok();
                } else {
                    single_num = None;
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
            if count == 1
                && let Some(num) = single_num
            {
                return Ok(Some(Value::Number(num)));
            }
            Ok(None)
        }
    }

    struct RootVisitor<'a> {
        client: &'a str,
    }
    impl<'de> Visitor<'de> for RootVisitor<'_> {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("tool argument JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = serde_json::Map::new();
            while let Some(k) = map.next_key::<String>()? {
                if out.len() >= 24 && out.keys().next_back().is_some_and(|last| &k > last) {
                    let _ = map.next_value::<IgnoredAny>()?;
                    continue;
                }
                if let Some((is_cmd, limit)) = arg_key_policy(self.client, &k) {
                    if let Some(val) = map.next_value_seed(KeptValueSeed { is_cmd, limit })? {
                        out.insert(k, val);
                        if out.len() > 24
                            && let Some(last) = out.keys().next_back().cloned()
                        {
                            out.remove(&last);
                        }
                    }
                } else {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(Value::Object(out))
        }
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(json!({}))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(json!({}))
        }
    }

    let mut de = serde_json::Deserializer::from_reader(std::io::BufReader::new(reader));
    match de.deserialize_any(RootVisitor { client }) {
        Ok(val) => {
            if de.end().is_ok() {
                val
            } else {
                json!({})
            }
        }
        Err(_) => json!({}),
    }
}

fn parse_timestamp_ns(val: &Value, msg: Option<&Value>, fallback_ns: u64) -> u64 {
    val.get("timestamp")
        .or_else(|| msg.and_then(|m| m.get("timestamp")))
        .map_or(fallback_ns, |raw| timestamp_value_ns(raw, fallback_ns))
}

fn timestamp_value_ns(v: &Value, fallback_ns: u64) -> u64 {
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

// Tool request and result records can be separated by a sync boundary.
// A missing result does not establish success or failure.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
enum ToolOutcome {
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

    fn record(outcomes: &mut BTreeMap<String, Self>, call: &str, result: &Value) {
        let current = outcomes.entry(call.to_owned()).or_default();
        // Duplicate result notifications must not erase a recorded failure.
        *current = (*current).max(Self::result(tool_failed(result)));
    }

    fn status(self) -> (&'static str, u8, &'static str) {
        match self {
            Self::Unknown => ("unknown", 0, "No tool result was recorded."),
            Self::Succeeded => ("ok", 1, "Tool produced a result."),
            Self::Failed => ("error", 2, "Tool reported a failure."),
        }
    }
}

pub(crate) fn tool_failed(response: &Value) -> bool {
    response["isError"] == true
        || response["is_error"] == true
        || response["success"] == false
        || matches!(response["status"].as_str(), Some("failed" | "error"))
        || ["exit_code", "exitCode"].iter().any(|key| {
            response[key].as_i64().is_some_and(|code| code != 0)
                || response["metadata"][key]
                    .as_i64()
                    .is_some_and(|code| code != 0)
        })
        || match &response["error"] {
            Value::Null | Value::Bool(false) => false,
            Value::String(s) => !s.trim().is_empty(),
            Value::Object(o) => !o.is_empty(),
            _ => true,
        }
}

// Stable across the live result hook and later imports of the same call.
// This identifies an observation only. It conveys no policy authorization.
fn tool_observation_trace_id(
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
    pub(crate) fn extra_attrs(&self) -> Vec<Value> {
        let mut attrs = Vec::new();
        if self.is_subagent {
            attrs.push(attr_str("gentrail.subagent", "true"));
        }
        if self.is_advisor {
            attrs.push(attr_str("gentrail.advisor", "true"));
        }
        if let Some(parent) = self
            .parent_session_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            attrs.push(attr_str("gentrail.parent_session_id", parent));
        }
        if let Some(child) = self
            .child_session_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            attrs.push(attr_str("gentrail.child_session_id", child));
        }
        if let Some(call) = self
            .parent_tool_call_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            attrs.push(attr_str("gentrail.parent_tool_call_id", call));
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
fn build_tool_observation_spans(
    agent_id: &str,
    client_name: &str,
    session_id: &str,
    call_id: &str,
    tool_name: &str,
    sanitized_args: &Value,
    outcome: ToolOutcome,
    at_ns: u64,
    subagent: &SubagentMeta,
) -> [Value; 2] {
    let writer = subagent.writer(session_id);
    let trace_id = tool_observation_trace_id(agent_id, client_name, writer, call_id);
    let extra_attrs = subagent.extra_attrs();
    let root_span_id = hex_id(&format!("{trace_id}:Tool observation"), 8);
    let tool_span_id = hex_id(&format!("{trace_id}\0tool"), 8);
    let (status_str, status_code, output_text) = outcome.status();
    let args_json = serde_json::to_string(sanitized_args).unwrap_or_else(|_| "{}".to_owned());
    let at_str = at_ns.to_string();

    let mut root_attrs = vec![
        attr_str("aigentrail.evidence.kind", "execution"),
        attr_str("gen_ai.operation.name", "invoke_agent"),
        attr_str("aigentrail.agent.id", agent_id),
        attr_str("gen_ai.agent.id", agent_id),
        attr_str("agent.name", agent_id),
        attr_str("gen_ai.agent.name", agent_id),
        attr_str("gen_ai.tool.call.id", call_id),
        attr_str("session.id", session_id),
        attr_str("source", client_name),
        attr_str("input.value", &format!("Observed tool: {tool_name}")),
        attr_str("output.value", output_text),
        attr_str("aigentrail.invocation.status", status_str),
        attr_int("aigentrail.tool.count", 1),
    ];
    root_attrs.extend(extra_attrs.iter().cloned());

    let mut tool_attrs = vec![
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
    ];
    tool_attrs.extend(extra_attrs);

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
        "attributes": tool_attrs,
    });
    [root, tool]
}

/// Token counts of one model call. `None` is a count that the agent didn't
/// record. A report leaves it out, because zero would claim to know it.
#[derive(Clone, Copy, Debug, Default)]
struct TokenCounts {
    input: Option<i64>,
    output: Option<i64>,
    cache_read: Option<i64>,
    cache_write_5m: Option<i64>,
    cache_write_1h: Option<i64>,
}

impl TokenCounts {
    /// The recorded counts together, or `None` when they are too large to add.
    fn total(self) -> Option<i64> {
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

/// Build a model usage record span matching `product/cli/internal/guard/usage.go`
/// and `product/ingestion/lambda-authproxy/extract.go` (`gentrail.usage.record = "true"`).
#[allow(clippy::too_many_arguments)]
fn build_usage_record_span(
    agent_id: &str,
    client_name: &str,
    session_id: &str,
    record_key: &str,
    turn_id: &str,
    model: &str,
    tokens: TokenCounts,
    at_ns: u64,
    subagent: &SubagentMeta,
    project: Option<Value>,
) -> Value {
    let total = tokens.total().unwrap_or(i64::MAX);
    let cache_write = match (tokens.cache_write_5m, tokens.cache_write_1h) {
        (Some(short), Some(long)) => Some(short.saturating_add(long)),
        (short, long) => short.or(long),
    };
    let writer = subagent.writer(session_id);
    let trace_key = format!(
        "usage\0{client_name}\0history-import\0{agent_id}\0{writer}\0{record_key}\0{model}"
    );
    let trace_id = hex_id(&trace_key, 16);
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
        attr_str("gentrail.usage.turn_id", turn_id),
        attr_str("gen_ai.request.model", model),
        attr_int("gentrail.usage.calls", 1),
        attr_int("gen_ai.usage.total_tokens", total),
        // Always answer. A missing value means that an older client didn't
        // look, and must not read as "no subagents".
        attr_str(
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
        .filter_map(|(key, count)| Some(attr_int(key, count?))),
    );
    attrs.extend(subagent.extra_attrs());
    attrs.extend(project);
    json!({
        "traceId": trace_id,
        "spanId": usage_span_id(&trace_id),
        "name": "Model usage",
        "kind": 1,
        "startTimeUnixNano": at_str,
        "endTimeUnixNano": at_str,
        "attributes": attrs,
    })
}

fn usage_span_id(trace_id: &str) -> String {
    hex_id(&format!("{trace_id}:Model usage"), 8)
}

/// Compatibility entry point for callers that only have a policy decision.
/// A pre-tool decision must not count as a completed execution.
pub fn emit_tool_call_span(conn: &Connection, req: &DecideRequest, decision: &str, rule: &str) {
    live::report_check(
        conn,
        req,
        &req.invocation_id,
        decision,
        rule,
        "unavailable",
        None,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FileFingerprint {
    mtime_secs: u64,
    mtime_nanos: u32,
    byte_len: u64,
    spans_accepted: usize,
    #[serde(default)]
    window_start: Option<Duration>,
    #[serde(default)]
    content_hash: String,
}

const COLLECTOR_HASH: &str = env!("GENTRAIL_COLLECTOR_HASH");

type HistoryImportState = BTreeMap<String, BTreeMap<String, FileFingerprint>>;

fn import_state_path(home: &Path) -> PathBuf {
    home.join(".gentrail").join("history-import-state.json")
}

fn epoch_scope_key(scope_base: &str, epoch: u64) -> String {
    format!("v3:{scope_base}:e{epoch}")
}

/// Identifies a history file in checkpoints without storing its path.
fn path_key(path: &Path) -> String {
    hex_id(&path.display().to_string(), 32)
}

/// Fast bounded content fingerprint (first 4 KiB + last 4 KiB) so same-size
/// in-place edits within a single filesystem timestamp tick cannot silently skip.
fn hash_file_head_tail(path: &Path, byte_len: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    const WINDOW: usize = 4096;
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(byte_len.to_be_bytes());
    let mut buf = [0u8; WINDOW];
    let head = file.read(&mut buf).ok()?;
    hasher.update(&buf[..head]);
    if byte_len > WINDOW as u64 {
        let tail_start = byte_len.saturating_sub(WINDOW as u64);
        if file.seek(SeekFrom::Start(tail_start)).is_ok() {
            let tail = file.read(&mut buf).ok()?;
            hasher.update(&buf[..tail]);
        }
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for &b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Some(out)
}

fn file_fingerprint(
    path: &Path,
    meta: &fs::Metadata,
    spans_accepted: usize,
) -> Option<FileFingerprint> {
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(UNIX_EPOCH).ok()?;
    let byte_len = meta.len();
    let content_hash = hash_file_head_tail(path, byte_len)?;
    Some(FileFingerprint {
        mtime_secs: dur.as_secs(),
        mtime_nanos: dur.subsec_nanos(),
        byte_len,
        spans_accepted,
        window_start: None,
        content_hash,
    })
}

fn fingerprint_matches(stored: &FileFingerprint, current: &FileFingerprint) -> bool {
    !stored.content_hash.is_empty()
        && stored.mtime_secs == current.mtime_secs
        && stored.mtime_nanos == current.mtime_nanos
        && stored.byte_len == current.byte_len
        && stored.content_hash == current.content_hash
}

/// Probe the ingest server with an empty OTLP envelope to learn the
/// organization's current monotonic trace reset epoch before consulting any
/// local skip checkpoint. Returns `Ok(None)` if the server does not attest an
/// epoch or the probe could not establish one (callers then fail closed by
/// disabling local cursor skipping).
fn probe_trace_epoch(conn: &Connection, format: OtlpWireFormat) -> Result<Option<u64>, String> {
    let http = bulk_http_agent();
    let auth = format!("Bearer {}", conn.api_key);
    let Ok(mut resp) = http
        .post(&conn.trace_url())
        .header("Content-Type", format.content_type())
        .header("Authorization", &auth)
        .send(format.empty_request())
    else {
        return Ok(None);
    };
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let _ = resp.body_mut().with_config().limit(16 * 1024).read_to_vec();
        return Ok(None);
    }
    receipts::read_epoch(&mut resp)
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
    import_history_in_scope(
        home,
        agent,
        options,
        on_progress,
        SystemTime::now(),
        &Scope::User,
    )
}

pub fn import_history_in_scope(
    home: &Path,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
    end: SystemTime,
    scope: &Scope,
) -> Result<HistoryImportReport, String> {
    import_target_in_scope(
        home,
        CollectTarget::Builtin(agent),
        agent,
        options,
        on_progress,
        end,
        scope,
    )
}

/// Imports a custom JSONL harness from `~/.config/gentrail/harnesses.json`
/// through its declarative `FieldMap`, with the same redaction, batching,
/// retries and resumable checkpoints as a built-in harness. Custom harnesses
/// have no saved account of their own, so spans upload with the saved
/// `connection` of a built-in agent and carry `source = <harness id>`.
pub fn import_custom_history_in_scope(
    home: &Path,
    harness_id: &str,
    connection: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
    end: SystemTime,
    scope: &Scope,
) -> Result<HistoryImportReport, String> {
    let registry = crate::harness::HarnessRegistry::load(home)?;
    let spec = registry
        .custom()
        .find(|spec| spec.id == harness_id)
        .ok_or_else(|| {
            format!("no custom harness '{harness_id}' in ~/.config/gentrail/harnesses.json")
        })?;
    if spec.sessions.format != crate::harness::SessionFormat::Jsonl {
        return Err(format!(
            "custom harness '{harness_id}' must use jsonl sessions to import history"
        ));
    }
    import_target_in_scope(
        home,
        CollectTarget::Custom(spec),
        connection,
        options,
        on_progress,
        end,
        scope,
    )
}

fn import_target_in_scope(
    home: &Path,
    target: CollectTarget<'_>,
    agent: Agent,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(ImportProgress) + Sync)>,
    end: SystemTime,
    scope: &Scope,
) -> Result<HistoryImportReport, String> {
    let started = Instant::now();
    let cutoff = options.window_days.map(|days| {
        end.checked_sub(Duration::from_secs(u64::from(days) * 86_400))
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
    let label = target.label();
    let agent_id = conn
        .as_ref()
        .map(|c| c.agent_id.clone())
        .unwrap_or_else(|| format!("gentrail-{label}"));
    let client_name = match target {
        CollectTarget::Builtin(_) => conn
            .as_ref()
            .map(|c| c.client.clone())
            .unwrap_or_else(|| label.to_owned()),
        CollectTarget::Custom(spec) => spec.id.clone(),
    };
    let target_identity = match target {
        CollectTarget::Builtin(_) => label.to_owned(),
        // A field map edit changes what each record means, so it must not
        // resume from checkpoints written under the old mapping.
        CollectTarget::Custom(spec) => format!(
            "custom\0{}\0{}\0{}",
            spec.id,
            agent.name(),
            serde_json::to_string(&spec.sessions).map_err(|e| format!("encode harness: {e}"))?
        ),
    };
    // Bind the checkpoint scope to the compile-time collector hash (rotates
    // automatically on any parser, redactor, or span-emitter change), the
    // credential/target identity, and the server's monotonic trace reset epoch.
    // Neither a key nor the local project path is serialized in the scope ID.
    let mut hash = Sha256::new();
    for part in [
        COLLECTOR_HASH,
        &target_identity,
        &agent_id,
        &client_name,
        scope.name(),
        &conn.as_ref().map(Connection::trace_url).unwrap_or_default(),
        conn.as_ref().map_or("", |c| c.api_key.as_str()),
        &format!("{:?}/{}", options.window_days, options.strip_args),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    if let Some(org_id) = conn.as_ref().and_then(|c| c.org_id.as_deref()) {
        hash.update((org_id.len() as u64).to_be_bytes());
        hash.update(org_id.as_bytes());
    }
    if let Scope::Dir(path) | Scope::Repo(path) = scope {
        hash.update(path.as_os_str().as_encoded_bytes());
    }
    let scope_base = format!("{:x}", hash.finalize());
    let trace_epoch = if !options.dry_run
        && let Some(c) = conn.as_ref()
    {
        probe_trace_epoch(c, options.wire_format)?
    } else {
        None
    };
    let project_names = match conn.as_ref().filter(|_| !options.dry_run) {
        Some(c) => ProjectNames::fetch(c, options.max_retries, options.retry_base_ms)?,
        None => ProjectNames::Unsupported,
    };
    let window_start = cutoff.map(|t| t.duration_since(UNIX_EPOCH).unwrap_or_default());
    let mut state = if options.resume || options.reset_cursor {
        load_import_state(home)?
    } else {
        BTreeMap::new()
    };
    let mut dirty = false;
    if options.reset_cursor {
        let prefix = format!("v3:{scope_base}:");
        let before = state.len();
        state.retain(|k, _| !k.starts_with(&prefix));
        dirty = state.len() != before;
    }
    // Fail closed: only skip locally when the server explicitly attested its
    // current trace reset epoch. Otherwise re-send and let the server dedupe.
    let resume_scope = if !options.dry_run
        && options.resume
        && !options.reset_cursor
        && let Some(epoch) = trace_epoch
    {
        let key = epoch_scope_key(&scope_base, epoch);
        state.get(&key).cloned().map(|mut files| {
            // A backdated --end may expose earlier events in an unchanged file.
            files.retain(|_, fp| fp.window_start <= window_start);
            files
        })
    } else {
        None
    };
    let ctx = CollectContext {
        home,
        project_names,
        target,
        end,
        scope,
        agent_id: &agent_id,
        client_name: &client_name,
        cutoff,
        strip_args: options.strip_args,
        collect_spans: !options.dry_run,
        resume_scope: resume_scope.as_ref(),
        wanted: None,
    };
    let (mut report, collected) = if options.dry_run {
        (HistoryImportReport::default(), collect(home, &ctx, None)?)
    } else {
        let conn = conn.as_ref().ok_or("missing SaaS connection")?;
        upload::Upload {
            home,
            conn,
            options,
            on_progress,
            scope_base: &scope_base,
            initial_epoch: trace_epoch,
            window_start,
            started,
        }
        .run(&ctx, state, dirty)?
    };
    report.agent = label.to_owned();
    report.dry_run = options.dry_run;
    report.window_days = options.window_days;
    report.sessions_found = collected.sessions_found;
    report.tool_calls_found = collected.tool_calls_found;
    report.usage_records_found = collected.usage_records_found;
    report.sessions_skipped_resumed = collected.sessions_skipped_resumed;
    report.spans_already_imported = collected.spans_already_imported;
    report.sessions_incomplete = collected.sessions_incomplete;
    report.coverage = collected.coverage;
    report.supporting_requests = matches!(target, CollectTarget::Builtin(Agent::Omp))
        .then(|| SupportingRequests::reconcile(&collected.requests));
    report.strip_args = options.strip_args;
    report.project_names = (!options.dry_run).then(|| project_names.as_str());
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(report)
}

fn collect(
    home: &Path,
    ctx: &CollectContext<'_>,
    writer: Option<upload::Writer>,
) -> Result<CollectedImport, String> {
    let registry = crate::harness::HarnessRegistry::load(home)?;
    let mut collected = CollectedImport {
        writer,
        ..CollectedImport::default()
    };
    let specs: Vec<&crate::harness::HarnessSpec> = match ctx.target {
        CollectTarget::Builtin(agent) => registry
            .all()
            .filter(|spec| spec.id == agent.name())
            .collect(),
        CollectTarget::Custom(spec) => vec![spec],
    };
    let mut roots = Vec::new();
    for spec in specs {
        // Some installations link their session root to another directory
        // under HOME. Never follow that link outside the selected home.
        let canonical_home = home
            .canonicalize()
            .map_err(|_| "cannot resolve import home")?;
        for rel in &spec.sessions.roots {
            let root = home.join(rel);
            let Ok(resolved) = root.canonicalize() else {
                continue;
            };
            if !resolved.starts_with(&canonical_home) || resolved == canonical_home {
                collected.coverage.folders_not_read += 1;
                continue;
            }
            roots.push((root, &spec.sessions.format));
        }
    }
    if let Some(writer) = &collected.writer {
        // Uploads hold back the reader, so only a listing made in advance can
        // tell how much is left.
        let (mut paths, mut files) = (Vec::new(), HistoryCoverage::default());
        for (root, format) in &roots {
            match format {
                crate::harness::SessionFormat::Jsonl => {
                    collect_jsonl_paths(root, 0, &mut paths, &mut files);
                }
                crate::harness::SessionFormat::Sqlite => {
                    paths.extend(conversations::list(root, &mut files));
                }
            }
        }
        writer.expect_files(
            files.found + paths.len(),
            paths
                .iter()
                .map(|path| (path_key(path), ctx.bytes_to_send(path))),
        );
    }
    for (root, format) in &roots {
        match format {
            crate::harness::SessionFormat::Jsonl => {
                collect_session_records(root, ctx, &mut collected, 0)?;
            }
            crate::harness::SessionFormat::Sqlite => {
                conversations::collect(root, ctx, &mut collected)?;
            }
        }
    }
    if let Some(writer) = collected.writer.take() {
        writer.finish(collected.coverage)?;
    }
    Ok(collected)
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

    fn pause_until(&self) -> Instant {
        *self.pause_until.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_throttled(&self) -> bool {
        self.pause_until() > Instant::now()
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

fn batch_encoder(
    conn: &Connection,
    format: OtlpWireFormat,
) -> Result<otlp_proto::BatchEncoder, String> {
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
    otlp_proto::BatchEncoder::new(format, &resource, &scope)
}

#[allow(clippy::too_many_arguments)]
fn send_batch_with_retry(
    http: &ureq::Agent,
    trace_url: &str,
    auth_header: &str,
    format: OtlpWireFormat,
    gz_body: &[u8],
    span_count: usize,
    batch_idx: usize,
    options: &ImportOptions,
    throttle: &ThrottleState,
    on_throttle: impl Fn(),
) -> Result<Option<receipts::Receipt>, String> {
    for attempt in 0..=options.max_retries {
        if !throttle.wait_if_paused() {
            return Ok(None);
        }
        let result = http
            .post(trace_url)
            .header("Content-Type", format.content_type())
            .header("Content-Encoding", "gzip")
            .header("Authorization", auth_header)
            .send(gz_body);
        match result {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                if (200..300).contains(&status) {
                    return receipts::read(&mut resp, span_count).map(Some);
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
                if matches!(status, 408 | 500 | 502 | 503 | 504) {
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

#[derive(Default)]
struct CollectedImport {
    sessions_found: usize,
    sessions_skipped_resumed: usize,
    spans_already_imported: usize,
    sessions_incomplete: usize,
    tool_calls_found: usize,
    usage_records_found: usize,
    coverage: HistoryCoverage,
    requests: Vec<coverage::Request>,
    writer: Option<upload::Writer>,
}

impl CollectedImport {
    /// Records what happened to one listed file.
    fn count(&mut self, outcome: Outcome, path_key: &str) {
        self.coverage.add(outcome);
        if let Some(writer) = &self.writer {
            writer.file_done(self.coverage, path_key);
        }
    }

    /// An earlier run uploaded this file, and the server confirmed it.
    fn skip(&mut self, checkpoint: &FileFingerprint) {
        self.sessions_skipped_resumed += 1;
        self.spans_already_imported += checkpoint.spans_accepted;
    }

    fn add_session_iter<I>(
        &mut self,
        meta: SessionMeta,
        total_spans: usize,
        units: I,
    ) -> Result<(), String>
    where
        I: IntoIterator<Item = Result<Vec<Vec<u8>>, String>>,
    {
        self.writer
            .as_mut()
            .ok_or("missing history writer")?
            .add_session_iter(meta, total_spans, units)
    }
}

/// Harness whose session files a collection reads.
#[derive(Clone, Copy)]
enum CollectTarget<'a> {
    Builtin(Agent),
    Custom(&'a crate::harness::HarnessSpec),
}

impl<'a> CollectTarget<'a> {
    fn label(self) -> &'a str {
        match self {
            Self::Builtin(agent) => agent.name(),
            Self::Custom(spec) => &spec.id,
        }
    }
}

struct CollectContext<'a> {
    home: &'a Path,
    project_names: ProjectNames,
    target: CollectTarget<'a>,
    end: SystemTime,
    scope: &'a Scope,
    agent_id: &'a str,
    client_name: &'a str,
    cutoff: Option<SystemTime>,
    strip_args: bool,
    collect_spans: bool,
    resume_scope: Option<&'a BTreeMap<String, FileFingerprint>>,
    /// Look for one model response instead of collecting a history.
    wanted: Option<&'a live_usage::Wanted>,
}

impl CollectContext<'_> {
    /// Size of a file that this import probably has to upload, from its
    /// metadata alone. Zero for a file that is unchanged since an earlier
    /// import, or older than the selected window.
    fn bytes_to_send(&self, path: &Path) -> u64 {
        let (Ok(meta), Some(modified)) = (fs::metadata(path), conversations::modified(path)) else {
            return 0;
        };
        let at = modified.duration_since(UNIX_EPOCH).unwrap_or_default();
        let unchanged = self
            .resume_scope
            .and_then(|scope| scope.get(&path_key(path)))
            .is_some_and(|saved| {
                (saved.mtime_secs, saved.mtime_nanos) == (at.as_secs(), at.subsec_nanos())
            });
        if unchanged || self.cutoff.is_some_and(|cutoff| modified < cutoff) {
            return 0;
        }
        meta.len()
    }
}

struct ParsedToolCall {
    call_id: String,
    tool_name: String,
    args: Value,
    at_ns: u64,
    subagent: SubagentMeta,
}

fn clean_session_ref(raw: &str) -> Option<String> {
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

fn detect_record_subagent(val: &Value) -> (bool, Option<String>, Option<String>) {
    let mut is_subagent = val["isSidechain"] == true
        || val["is_sidechain"] == true
        || val["isSubagent"] == true
        || val["is_subagent"] == true
        || val["subagent"] == true;
    let mut parent_session = None;
    let parent_call = [
        val.get("parentToolCallId"),
        val.get("parent_tool_call_id"),
        val["message"].get("parentToolCallId"),
        val["message"].get("parent_tool_call_id"),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    .find_map(clean_session_ref);
    if parent_call.is_some() {
        is_subagent = true;
    }
    match val["type"].as_str() {
        Some("session_meta") => {
            let p = &val["payload"];
            if p["source"].as_str() == Some("subagent") || p["source"].get("subagent").is_some() {
                is_subagent = true;
            }
            let codex_parent = [
                p["source"]["subagent"]["thread_spawn"]["parent_thread_id"].as_str(),
                p["source"]["subagent"]["parent_thread_id"].as_str(),
                p["parent_thread_id"].as_str(),
            ]
            .into_iter()
            .flatten()
            .find_map(clean_session_ref);
            if let Some(pid) = codex_parent {
                is_subagent = true;
                parent_session = Some(pid);
            }
        }
        Some("session") => {
            let omp_parent = [
                val["parentSession"].as_str(),
                val["parent_session"].as_str(),
                val["parentSessionId"].as_str(),
                val["parent_session_id"].as_str(),
            ]
            .into_iter()
            .flatten()
            .find_map(clean_session_ref);
            if let Some(pid) = omp_parent {
                is_subagent = true;
                parent_session = Some(pid);
            }
        }
        _ => {}
    }
    (is_subagent, parent_session, parent_call)
}

#[path = "saas_rollout.rs"]
mod rollout;
pub(crate) use rollout::Rollout;

fn timestamp_ns(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
        .unwrap_or(0)
}

// A prompt starts a task. A tool result may also have the user role, but it
// continues the current task. Never use the prompt text for identification.
fn observe_turn(record: &Value, index: usize, turn: &mut Option<String>) {
    let payload = &record["payload"];
    let event = record["type"] == "event_msg";
    if event && (payload["type"] == "task_complete" || payload["type"] == "turn_aborted") {
        *turn = None;
        return;
    }
    if (record["type"] == "turn_context" || (event && payload["type"] == "task_started"))
        && let Some(id) = payload["turn_id"].as_str().filter(|s| !s.is_empty())
    {
        *turn = Some(format!("codex:{id}"));
        return;
    }
    let msg = &record["message"];
    let has_prompt = msg["role"] == "user"
        && (msg["content"].is_string()
            || msg["content"]
                .as_array()
                .is_some_and(|blocks| blocks.iter().any(|b| b["type"] == "text")));
    // Codex may repeat turn_context before each model request. Preserve
    // its explicit ID across the user_message that belongs to this turn.
    if has_prompt
        || (event
            && payload["type"] == "user_message"
            && !turn.as_deref().is_some_and(|id| id.starts_with("codex:")))
    {
        *turn = Some(format!("prompt:{index}"));
    }
}

/// How many folders below its session root an agent's file can be.
const SESSION_FOLDERS_MAX: u8 = 4;

fn collect_jsonl_paths(
    dir: &Path,
    depth: u8,
    out: &mut Vec<PathBuf>,
    coverage: &mut HistoryCoverage,
) {
    let Some(entries) = (depth <= SESSION_FOLDERS_MAX)
        .then(|| fs::read_dir(dir).ok())
        .flatten()
    else {
        coverage.folders_not_read += 1;
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let compressed = [".zst", ".gz"]
            .iter()
            .find_map(|ext| name.strip_suffix(ext))
            .filter(|plain| plain.ends_with(".jsonl"));
        if path.is_symlink() {
            if name.ends_with(".jsonl") {
                coverage.add(Outcome::Excluded);
            }
        } else if path.is_dir() {
            collect_jsonl_paths(&path, depth + 1, out, coverage);
        } else if name.ends_with(".jsonl") {
            out.push(path);
        } else if let Some(plain) = compressed
            // Both exist for a moment while an agent compresses a session.
            && !path.with_file_name(plain).exists()
        {
            coverage.add(Outcome::Unsupported);
        }
    }
}

fn collect_session_records(
    dir: &Path,
    ctx: &CollectContext<'_>,
    out: &mut CollectedImport,
    depth: u8,
) -> Result<(), String> {
    let mut paths = Vec::new();
    collect_jsonl_paths(dir, depth, &mut paths, &mut out.coverage);
    if paths.is_empty() {
        return Ok(());
    }

    let end_ns = timestamp_ns(ctx.end);
    let start_ns = ctx.cutoff.map(timestamp_ns).unwrap_or(0);

    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(1, 16)
        .min(paths.len());
    let next_idx = AtomicUsize::new(0);
    let out_lock = Mutex::new(&mut *out);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let aborted = AtomicBool::new(false);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut line_buf = Vec::with_capacity(64 * 1024);
                loop {
                    if aborted.load(Ordering::Acquire) {
                        return;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = paths.get(idx) else {
                        return;
                    };
                    let window = start_ns..=end_ns;
                    let processed = match ctx.target {
                        CollectTarget::Builtin(agent) => process_jsonl_file(
                            dir,
                            path,
                            ctx,
                            agent,
                            window,
                            &mut line_buf,
                            &out_lock,
                        ),
                        CollectTarget::Custom(spec) => process_custom_jsonl_file(
                            path,
                            ctx,
                            &spec.sessions.field_map,
                            window,
                            &mut line_buf,
                            &out_lock,
                        ),
                    };
                    match processed {
                        Ok(outcome) => out_lock
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .count(outcome, &path_key(path)),
                        Err(err) => {
                            if let Ok(mut slot) = first_err.lock() {
                                slot.get_or_insert(err);
                            }
                            aborted.store(true, Ordering::Release);
                            return;
                        }
                    }
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    Ok(())
}

/// A session file admitted for parsing after the resume checkpoint check.
struct SessionFile {
    reader: std::io::BufReader<fs::File>,
    path_text: String,
    path_key: String,
    /// Taken before reading, so an append during the scan leaves the stored
    /// checkpoint stale on the next run.
    fingerprint: Option<FileFingerprint>,
    /// mtime is only a fallback for undated events: appending one call must
    /// not import the entire lifetime of a long-running session.
    fallback_ns: u64,
    fallback_session: String,
}

impl SessionFile {
    fn open(
        path: &Path,
        ctx: &CollectContext<'_>,
        out_lock: &Mutex<&mut CollectedImport>,
    ) -> Result<Self, Outcome> {
        let Ok(meta) = fs::metadata(path) else {
            return Err(Outcome::Failed);
        };
        if !meta.is_file() {
            return Err(Outcome::Excluded);
        }
        let path_text = path.display().to_string();
        let path_key = path_key(path);
        let fingerprint = file_fingerprint(path, &meta, 0);
        if let Some(fp) = &fingerprint
            && let Some(existing) = ctx.resume_scope.and_then(|scope| scope.get(&path_key))
            && fingerprint_matches(existing, fp)
        {
            if let Ok(mut guard) = out_lock.lock() {
                guard.skip(existing);
            }
            return Err(Outcome::AlreadyImported);
        }
        let Ok(file) = fs::File::open(path) else {
            return Err(Outcome::Failed);
        };
        Ok(Self {
            reader: std::io::BufReader::with_capacity(64 * 1024, file),
            path_text,
            path_key,
            fingerprint,
            fallback_ns: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0),
            fallback_session: path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("session")
                .to_owned(),
        })
    }

    /// Read the next non-empty line into `line_buf`. `false` at end of file.
    fn next_line(&mut self, line_buf: &mut Vec<u8>) -> Result<bool, String> {
        read_next_line(&mut self.reader, line_buf)
    }
}

fn read_next_line(
    reader: &mut std::io::BufReader<fs::File>,
    line_buf: &mut Vec<u8>,
) -> Result<bool, String> {
    loop {
        line_buf.clear();
        let n = std::io::BufRead::read_until(reader, b'\n', line_buf)
            .map_err(|_| "could not read a session record")?;
        if n == 0 {
            return Ok(false);
        }
        while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
            line_buf.pop();
        }
        if !line_buf.is_empty() {
            return Ok(true);
        }
    }
}

/// Everything one custom session file contributes to an import.
struct ParsedSession {
    session_id: String,
    usage_units: Vec<Vec<Vec<u8>>>,
    usage_count: usize,
    tool_calls: Vec<ParsedToolCall>,
    outcomes: BTreeMap<String, ToolOutcome>,
    contains_future: bool,
}

impl ParsedSession {
    fn new(session_id: String) -> Self {
        Self {
            session_id,
            usage_units: Vec::new(),
            usage_count: 0,
            tool_calls: Vec::new(),
            outcomes: BTreeMap::new(),
            contains_future: false,
        }
    }

    /// Emit tool observation pairs and hand the session to the uploader.
    fn finish(
        self,
        file: SessionFile,
        record_count: usize,
        lines_not_read: usize,
        ctx: &CollectContext<'_>,
        out_lock: &Mutex<&mut CollectedImport>,
    ) -> Result<Outcome, String> {
        let tool_count = self.tool_calls.len();
        let total_spans = self.usage_units.iter().map(Vec::len).sum::<usize>()
            + if ctx.collect_spans { tool_count * 2 } else { 0 };
        let mut encoded_units = None;
        if (self.usage_count > 0 || tool_count > 0) && ctx.collect_spans && total_spans > 0 {
            let mut all_units = Vec::with_capacity(self.usage_units.len() + tool_count);
            all_units.extend(self.usage_units);
            for tc in self.tool_calls {
                let outcome = self.outcomes.get(&tc.call_id).copied().unwrap_or_default();
                let pair = build_tool_observation_spans(
                    ctx.agent_id,
                    ctx.client_name,
                    &self.session_id,
                    &tc.call_id,
                    &tc.tool_name,
                    &tc.args,
                    outcome,
                    tc.at_ns,
                    &tc.subagent,
                );
                let root_bytes = serde_json::to_vec(&pair[0])
                    .map_err(|e| format!("serialize history span: {e}"))?;
                let tool_bytes = serde_json::to_vec(&pair[1])
                    .map_err(|e| format!("serialize history span: {e}"))?;
                all_units.push(vec![root_bytes, tool_bytes]);
            }
            encoded_units = Some(all_units);
        }

        let mut guard = out_lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.usage_records_found += self.usage_count;
        guard.tool_calls_found += tool_count;
        guard.coverage.lines_not_read += lines_not_read;
        if self.usage_count == 0 && tool_count == 0 {
            return Ok(if record_count == 0 && lines_not_read > 0 {
                Outcome::Failed
            } else {
                Outcome::Excluded
            });
        }
        guard.sessions_found += 1;
        if let Some(all_units) = encoded_units {
            guard.add_session_iter(
                SessionMeta {
                    path_key: file.path_key,
                    fingerprint: if self.contains_future {
                        None
                    } else {
                        file.fingerprint.map(|fp| FileFingerprint {
                            spans_accepted: total_spans,
                            ..fp
                        })
                    },
                },
                total_spans,
                all_units.into_iter().map(Ok),
            )?;
        }
        Ok(Outcome::Imported)
    }
}

#[allow(clippy::too_many_arguments)]
fn process_jsonl_file(
    root: &Path,
    path: &Path,
    ctx: &CollectContext<'_>,
    agent: Agent,
    window: std::ops::RangeInclusive<u64>,
    line_buf: &mut Vec<u8>,
    out_lock: &Mutex<&mut CollectedImport>,
) -> Result<Outcome, String> {
    let Ok(meta) = fs::metadata(path) else {
        return Ok(Outcome::Failed);
    };
    let first_location = coverage::first_location(agent, path);
    if !meta.is_file() || first_location.as_ref().is_some_and(|first| first.exists()) {
        return Ok(Outcome::Excluded);
    }
    let (start_ns, end_ns) = (*window.start(), *window.end());
    let source = match agent {
        Agent::Codex => crate::report::Source::Codex,
        Agent::Claude => crate::report::Source::Claude,
        Agent::Pi => crate::report::Source::Pi,
        Agent::Omp => crate::report::Source::Omp,
        Agent::Agy => crate::report::Source::Agy,
    };
    // mtime is only a fallback for undated events: appending one call
    // must not import the entire lifetime of a long-running session.
    let mtime = meta.modified().ok();
    let path_key = path_key(path);
    let path_text = first_location
        .as_deref()
        .unwrap_or(path)
        .display()
        .to_string();
    // Compute the file fingerprint before reading so any append during the
    // scan leaves the stored checkpoint stale on the next run.
    let current_fp = file_fingerprint(path, &meta, 0);
    if let Some(fp) = &current_fp
        && let Some(existing) = ctx.resume_scope.and_then(|scope| scope.get(&path_key))
        && fingerprint_matches(existing, fp)
    {
        if let Ok(mut guard) = out_lock.lock() {
            guard.skip(existing);
        }
        return Ok(Outcome::AlreadyImported);
    }
    let Ok(file) = fs::File::open(path) else {
        return Ok(Outcome::Failed);
    };
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, file);
    let fallback_ns = mtime
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let fallback_session = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session")
        .to_owned();
    let lineage = attribution::Lineage::of(agent, root, path);
    let mut file_is_subagent = lineage.is_subagent;
    let mut parent_session_id = lineage.parent.clone();
    let mut forked_from: Option<String> = None;
    // Keep the first folder. Later records can name another one after a `cd`.
    let mut cwd_known = lineage.cwd.is_some();
    let mut project = project_attr(ctx.project_names, ctx.home, lineage.cwd.as_deref());
    let mut raw_session_id = fallback_session.clone();
    let mut session_id = lineage.parent.clone().unwrap_or(fallback_session);
    let mut admitted = matches!(ctx.scope, Scope::User);
    let mut contains_future = false;
    let mut codex = rollout::Rollout::default();
    let mut turn = None;
    let mut assistant_ids = BTreeSet::new();
    let mut seen_tools = BTreeSet::new();
    let mut tool_calls: Vec<ParsedToolCall> = Vec::new();
    let mut outcomes: BTreeMap<String, ToolOutcome> = BTreeMap::new();
    let mut session_units: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut turn_idx = 0usize;
    let mut lines_not_read = 0usize;
    let mut requests: Vec<coverage::Request> = Vec::new();
    let mut session_usage_count = 0usize;
    let mut noted = live_usage::Noted::default();

    let use_fast = agent != Agent::Codex;
    let parse_args = ctx.collect_spans && !ctx.strip_args;

    while read_next_line(&mut reader, line_buf)? {
        if use_fast {
            let Ok(rec) = serde_json::from_slice::<fast_jsonl::FastLine<'_>>(line_buf) else {
                lines_not_read += 1;
                continue;
            };
            let record_idx = turn_idx;
            turn_idx += 1;
            if !matches!(ctx.scope, Scope::User) {
                match ctx.scope.includes_session(line_buf, source) {
                    Ok(Some(true)) => admitted = true,
                    Ok(Some(false)) | Err(_) => return Ok(Outcome::Excluded),
                    Ok(None) if !admitted => continue,
                    Ok(None) => {}
                }
            }
            if !cwd_known && let Some(cwd) = rec.cwd.as_deref() {
                cwd_known = true;
                project = project_attr(ctx.project_names, ctx.home, Some(cwd));
            }
            let rec_parent = rec.parent_session().and_then(clean_session_ref);
            let rec_parent_call = rec.parent_tool_call_id().and_then(clean_session_ref);
            // Forks, rewinds and clones also name a parent session. Only a
            // task hands work to a subagent.
            let delegated = rec_parent.is_some()
                && rec
                    .fork_trigger
                    .as_deref()
                    .map_or(lineage.is_subagent, |trigger| trigger == "task");
            let rec_subagent = !lineage.is_advisor
                && (rec.subagent_flags() || delegated || rec_parent_call.is_some());
            // Other flags cover one record. A person's session can hold a
            // subagent's records between those of the main agent.
            if rec.is_session_header() {
                file_is_subagent |= rec_subagent;
            }
            if rec_subagent && parent_session_id.is_none() {
                parent_session_id = rec_parent.clone().or_else(|| forked_from.clone());
            }
            if rec_parent.is_some() {
                forked_from = rec_parent;
            }
            if let Some(id) = rec.record_session_id() {
                raw_session_id = id.to_owned();
                if parent_session_id.is_none() {
                    session_id = id.to_owned();
                }
            }
            if let Some(ref pid) = parent_session_id {
                session_id = pid.clone();
            }
            let child_session_id = (raw_session_id != session_id).then(|| raw_session_id.clone());
            let record_subagent_meta = SubagentMeta {
                is_subagent: file_is_subagent || rec_subagent,
                is_advisor: lineage.is_advisor,
                parent_session_id: parent_session_id.clone(),
                child_session_id: child_session_id.clone(),
                parent_tool_call_id: rec_parent_call.clone(),
            };
            // Only a person starts a task. Messages that the app adds, or that
            // the main agent sends to a subagent, belong to the current one.
            if !rec.is_meta
                && (file_is_subagent || !rec_subagent)
                && rec
                    .message
                    .as_ref()
                    .is_some_and(fast_jsonl::FastMessage::has_user_prompt)
            {
                turn = Some(format!("prompt:{record_idx}"));
            }
            let at_ns = rec.timestamp_ns(fallback_ns);
            let selected = at_ns >= start_ns && at_ns <= end_ns;
            contains_future |= at_ns > end_ns;
            if !selected {
                continue;
            }
            // One request keeps its ID in every copy of a session. Without an
            // ID it can only match itself.
            let mut note_request = |usage: &fast_jsonl::FastUsage, supporting: bool| {
                let tokens = usage.counts().total().unwrap_or(i64::MAX);
                if agent == Agent::Omp && tokens > 0 {
                    requests.push(coverage::Request {
                        id: match rec.id.as_deref().filter(|id| !id.is_empty()) {
                            Some(id) => id.to_owned(),
                            None => format!("{path_text}#{record_idx}"),
                        },
                        at_ns,
                        supporting,
                        tokens,
                        cost_usd: usage.cost,
                    });
                }
            };
            if let Some(usage) = rec.supporting_usage() {
                note_request(&usage, true);
            }
            if let Some(msg) = rec.message.as_ref() {
                if msg.role.as_deref() == Some("toolResult")
                    && let Some(cid) = msg.result_call_id()
                {
                    let current = outcomes.entry(cid.to_owned()).or_default();
                    *current = (*current).max(ToolOutcome::result(msg.failed()));
                }
                if let Some(fast_jsonl::FastContent::Blocks { blocks, .. }) = &msg.content {
                    for (bidx, b) in blocks {
                        let k = b.kind.as_deref().unwrap_or("");
                        if matches!(k, "tool_use" | "toolCall")
                            && let Some(name) = b.name.as_deref()
                        {
                            let cid =
                                b.id.as_deref()
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| format!("call-{record_idx}-{bidx}"));
                            if !seen_tools.insert(cid.clone()) {
                                continue;
                            }
                            let args = if !parse_args {
                                json!({})
                            } else if let Some(raw) = b.arguments.or(b.input) {
                                sanitize_tool_args_from_reader(
                                    ctx.client_name,
                                    raw.get().as_bytes(),
                                )
                            } else {
                                json!({})
                            };
                            let block_parent_call = b
                                .parent_tool_call_id()
                                .and_then(clean_session_ref)
                                .or_else(|| record_subagent_meta.parent_tool_call_id.clone());
                            let tool_subagent = SubagentMeta {
                                is_subagent: record_subagent_meta.is_subagent
                                    || (!lineage.is_advisor && block_parent_call.is_some()),
                                is_advisor: lineage.is_advisor,
                                parent_session_id: record_subagent_meta.parent_session_id.clone(),
                                child_session_id: record_subagent_meta.child_session_id.clone(),
                                parent_tool_call_id: block_parent_call,
                            };
                            tool_calls.push(ParsedToolCall {
                                call_id: cid,
                                tool_name: name.to_owned(),
                                args,
                                at_ns,
                                subagent: tool_subagent,
                            });
                        } else if k == "tool_result"
                            && let Some(cid) = b.tool_use_id.as_deref()
                        {
                            let current = outcomes.entry(cid.to_owned()).or_default();
                            *current = (*current).max(ToolOutcome::result(b.failed()));
                        }
                    }
                }
                if let Some(u) = &msg.usage {
                    let model = msg
                        .model
                        .as_deref()
                        .or(rec.model.as_deref())
                        .unwrap_or("")
                        .trim();
                    let tokens = u.counts();
                    if !model.is_empty() && tokens.total().is_some_and(|n| n > 0) {
                        if agent == Agent::Claude
                            && let Some(id) = msg.id.as_deref().filter(|id| !id.is_empty())
                            && !assistant_ids.insert(id.to_owned())
                        {
                            continue;
                        }
                        if ctx.wanted.is_some_and(|wanted| !wanted.is(msg)) {
                            continue;
                        }
                        if ctx.collect_spans {
                            let key = format!("import:{path_text}#{record_idx}");
                            let group = turn.as_deref().unwrap_or(&key);
                            let turn_id = hex_id(&format!("{raw_session_id}\0{group}"), 16);
                            let mut span = build_usage_record_span(
                                ctx.agent_id,
                                ctx.client_name,
                                &session_id,
                                &key,
                                &turn_id,
                                model,
                                tokens,
                                at_ns,
                                &record_subagent_meta,
                                project.clone(),
                            );
                            if live_usage::supports(agent)
                                && let Some(entry) = rec.id.as_deref().filter(|id| !id.is_empty())
                            {
                                match noted.trace_id(ctx, &raw_session_id, entry) {
                                    Ok(Some(trace_id)) => {
                                        span["spanId"] = json!(usage_span_id(trace_id));
                                        span["traceId"] = json!(trace_id);
                                    }
                                    Ok(None) => {}
                                    Err(_) => return Ok(Outcome::Failed),
                                }
                                if let Some(wanted) = ctx.wanted {
                                    wanted.found(&raw_session_id, entry, span);
                                    continue;
                                }
                            }
                            if let Ok(encoded) = serde_json::to_vec(&span) {
                                session_units.push(vec![encoded]);
                            }
                        }
                        note_request(u, false);
                        session_usage_count += 1;
                    }
                }
            }
            continue;
        }

        // Codex rollout JSONL path (also parallelized across worker threads).
        let Ok(val) = serde_json::from_slice::<Value>(line_buf) else {
            lines_not_read += 1;
            continue;
        };
        let record_idx = turn_idx;
        turn_idx += 1;
        if !matches!(ctx.scope, Scope::User) {
            match ctx.scope.includes_session(line_buf, source) {
                Ok(Some(true)) => admitted = true,
                Ok(Some(false)) | Err(_) => return Ok(Outcome::Excluded),
                Ok(None) if !admitted => continue,
                Ok(None) => {}
            }
        }
        if !cwd_known && let Some(cwd) = val["payload"]["cwd"].as_str() {
            cwd_known = true;
            project = project_attr(ctx.project_names, ctx.home, Some(cwd));
        }
        let (rec_subagent, rec_parent, rec_parent_call) = detect_record_subagent(&val);
        if matches!(val["type"].as_str(), Some("session" | "session_meta"))
            || val["isSidechain"] == true
            || val["is_sidechain"] == true
        {
            file_is_subagent |= rec_subagent;
        }
        if let Some(pid) = rec_parent {
            file_is_subagent = true;
            parent_session_id = Some(pid);
        }
        let id = match val["type"].as_str() {
            Some("session") => val["id"].as_str(),
            Some("session_meta") => val["payload"]["id"].as_str(),
            _ => val["sessionId"].as_str(),
        };
        if let Some(id) = id.filter(|id| !id.is_empty()) {
            raw_session_id = id.to_owned();
            if parent_session_id.is_none() {
                session_id = id.to_owned();
            }
        }
        if let Some(ref pid) = parent_session_id {
            session_id = pid.clone();
        }
        let child_session_id = (raw_session_id != session_id).then(|| raw_session_id.clone());
        let record_subagent_meta = SubagentMeta {
            is_subagent: file_is_subagent || rec_subagent,
            is_advisor: false,
            parent_session_id: parent_session_id.clone(),
            child_session_id: child_session_id.clone(),
            parent_tool_call_id: rec_parent_call.clone(),
        };
        observe_turn(&val, record_idx, &mut turn);
        let at_ns = parse_timestamp_ns(&val, val.get("message"), fallback_ns);
        let selected = at_ns >= start_ns && at_ns <= end_ns;
        contains_future |= at_ns > end_ns;
        let native = codex.message(&val, selected, parse_args);
        if !selected {
            continue;
        }
        if let Some(msg) = native.as_ref().or_else(|| val.get("message")) {
            if msg.get("role").and_then(Value::as_str) == Some("toolResult")
                && let Some(cid) = msg
                    .get("toolCallId")
                    .or_else(|| msg.get("tool_use_id"))
                    .or_else(|| msg.get("tool_call_id"))
                    .and_then(Value::as_str)
            {
                ToolOutcome::record(&mut outcomes, cid, msg);
            }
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
                            .unwrap_or_else(|| format!("call-{record_idx}-{bidx}"));
                        if !seen_tools.insert(cid.clone()) {
                            continue;
                        }
                        let args = if !parse_args {
                            json!({})
                        } else {
                            let raw_args = b
                                .get("arguments")
                                .or_else(|| b.get("input"))
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            sanitize_tool_args(ctx.client_name, &raw_args)
                        };
                        let block_parent_call = b
                            .get("parentToolCallId")
                            .or_else(|| b.get("parent_tool_call_id"))
                            .and_then(Value::as_str)
                            .and_then(clean_session_ref)
                            .or_else(|| record_subagent_meta.parent_tool_call_id.clone());
                        let tool_subagent = SubagentMeta {
                            is_subagent: record_subagent_meta.is_subagent
                                || block_parent_call.is_some(),
                            is_advisor: false,
                            parent_session_id: record_subagent_meta.parent_session_id.clone(),
                            child_session_id: record_subagent_meta.child_session_id.clone(),
                            parent_tool_call_id: block_parent_call,
                        };
                        tool_calls.push(ParsedToolCall {
                            call_id: cid,
                            tool_name: name.to_owned(),
                            args,
                            at_ns,
                            subagent: tool_subagent,
                        });
                    } else if k == "tool_result"
                        && let Some(cid) = b.get("tool_use_id").and_then(Value::as_str)
                    {
                        ToolOutcome::record(&mut outcomes, cid, b);
                    }
                }
            }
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
                let tokens = TokenCounts {
                    input: Some(input),
                    output: Some(output),
                    cache_read: Some(cache_read),
                    cache_write_5m: Some(cache_write_5m),
                    cache_write_1h: Some(cache_write_1h),
                };
                if !model.is_empty() && tokens.total().is_some_and(|n| n > 0) {
                    if ctx.collect_spans {
                        let key = format!("import:{path_text}#{record_idx}");
                        let group = turn.as_deref().unwrap_or(&key);
                        let turn_id = hex_id(&format!("{raw_session_id}\0{group}"), 16);
                        let span = build_usage_record_span(
                            ctx.agent_id,
                            ctx.client_name,
                            &session_id,
                            &key,
                            &turn_id,
                            model,
                            tokens,
                            at_ns,
                            &record_subagent_meta,
                            project.clone(),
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

    if ctx.wanted.is_some() {
        return Ok(Outcome::Excluded);
    }
    let session_tool_count = tool_calls.len();
    let total_spans = session_units.iter().map(Vec::len).sum::<usize>()
        + if ctx.collect_spans {
            session_tool_count * 2
        } else {
            0
        };
    let mut encoded_units = None;
    if (session_usage_count > 0 || session_tool_count > 0) && ctx.collect_spans && total_spans > 0 {
        let mut all_units = Vec::with_capacity(session_units.len() + session_tool_count);
        all_units.extend(session_units);
        let child_session_id = (raw_session_id != session_id).then_some(raw_session_id);
        for mut tc in tool_calls {
            let outcome = outcomes.get(&tc.call_id).copied().unwrap_or_default();
            tc.subagent.child_session_id = child_session_id.clone();
            let pair = build_tool_observation_spans(
                ctx.agent_id,
                ctx.client_name,
                &session_id,
                &tc.call_id,
                &tc.tool_name,
                &tc.args,
                outcome,
                tc.at_ns,
                &tc.subagent,
            );
            let root_bytes =
                serde_json::to_vec(&pair[0]).map_err(|e| format!("serialize history span: {e}"))?;
            let tool_bytes =
                serde_json::to_vec(&pair[1]).map_err(|e| format!("serialize history span: {e}"))?;
            all_units.push(vec![root_bytes, tool_bytes]);
        }
        encoded_units = Some(all_units);
    }

    let mut guard = out_lock.lock().unwrap_or_else(|e| e.into_inner());
    guard.usage_records_found += session_usage_count;
    guard.tool_calls_found += session_tool_count;
    guard.coverage.lines_not_read += lines_not_read;
    guard.requests.append(&mut requests);
    if session_usage_count + session_tool_count == 0 {
        return Ok(if turn_idx == 0 && lines_not_read > 0 {
            Outcome::Failed
        } else {
            Outcome::Excluded
        });
    }
    guard.sessions_found += 1;
    if let Some(all_units) = encoded_units {
        guard.add_session_iter(
            SessionMeta {
                path_key,
                fingerprint: if contains_future {
                    None
                } else {
                    current_fp.map(|fp| FileFingerprint {
                        spans_accepted: total_spans,
                        ..fp
                    })
                },
            },
            total_spans,
            all_units.into_iter().map(Ok),
        )?;
    }
    Ok(Outcome::Imported)
}

/// Parse one custom harness JSONL session through its declarative `FieldMap`.
/// Each line is one record, folded into its parent session like the built-in
/// subagent transcripts, with arguments masked by the shared privacy boundary.
fn process_custom_jsonl_file(
    path: &Path,
    ctx: &CollectContext<'_>,
    field_map: &crate::harness::FieldMap,
    window: std::ops::RangeInclusive<u64>,
    line_buf: &mut Vec<u8>,
    out_lock: &Mutex<&mut CollectedImport>,
) -> Result<Outcome, String> {
    let mut file = match SessionFile::open(path, ctx, out_lock) {
        Ok(file) => file,
        Err(outcome) => return Ok(outcome),
    };
    let path_is_subagent = field_map.is_subagent_path(path);
    // `<parent>/<segment>/<child>.jsonl` names the parent session directory.
    let path_parent_session = path_is_subagent
        .then(|| path.parent()?.parent()?.file_name()?.to_str())
        .flatten()
        .and_then(clean_session_ref);
    let scope_root = match ctx.scope {
        Scope::User => None,
        Scope::Dir(root) | Scope::Repo(root) => Some(root.as_path()),
    };
    let parse_args = ctx.collect_spans && !ctx.strip_args;

    let mut admitted = scope_root.is_none();
    let mut file_is_subagent = path_is_subagent;
    let mut parent_session_id = path_parent_session.clone();
    let mut parent_tool_call_id = None;
    let mut raw_session_id = file.fallback_session.clone();
    let mut last_model: Option<String> = None;
    let mut seen_tools = BTreeSet::new();
    let mut cwd_known = false;
    let mut project = project_attr(ctx.project_names, ctx.home, None);
    let mut session =
        ParsedSession::new(path_parent_session.unwrap_or_else(|| file.fallback_session.clone()));
    let mut record_count = 0usize;
    let mut lines_not_read = 0usize;

    while file.next_line(line_buf)? {
        let Ok(val) = serde_json::from_slice::<Value>(line_buf) else {
            lines_not_read += 1;
            continue;
        };
        let record_index = record_count;
        record_count += 1;
        let record = field_map.project(&val);
        if let Some(root) = scope_root {
            match record.cwd.map(|cwd| cwd_in_scope(cwd, root)) {
                Some(Some(true)) => admitted = true,
                Some(Some(false) | None) => return Ok(Outcome::Excluded),
                None if !admitted => continue,
                None => {}
            }
        }
        if !cwd_known && let Some(cwd) = record.cwd {
            cwd_known = true;
            project = project_attr(ctx.project_names, ctx.home, Some(cwd));
        }
        if let Some(model) = record.model {
            last_model = Some(model.to_owned());
        }
        if let Some(call) = record.parent_tool_call_id.and_then(clean_session_ref) {
            file_is_subagent = true;
            parent_tool_call_id = Some(call);
        }
        if let Some(parent) = record.parent_session_id.and_then(clean_session_ref) {
            file_is_subagent = true;
            parent_session_id = Some(parent);
        }
        file_is_subagent |= record.is_subagent;
        if let Some(id) = record.session_id.and_then(clean_session_ref) {
            raw_session_id = id;
        }
        session.session_id = parent_session_id
            .clone()
            .unwrap_or_else(|| raw_session_id.clone());
        let subagent = SubagentMeta {
            is_subagent: file_is_subagent,
            is_advisor: false,
            parent_session_id: parent_session_id.clone(),
            child_session_id: (file_is_subagent && raw_session_id != session.session_id)
                .then(|| raw_session_id.clone()),
            parent_tool_call_id: parent_tool_call_id.clone(),
        };

        let at_ns = record.timestamp.map_or(file.fallback_ns, |value| {
            timestamp_value_ns(value, file.fallback_ns)
        });
        session.contains_future |= at_ns > *window.end();
        if !window.contains(&at_ns) {
            continue;
        }

        match (record.tool_name, record.tool_call_id, record.is_error) {
            (Some(tool_name), call_id, failed) => {
                let call_id = call_id
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("call-{record_index}"));
                if let Some(failed) = failed {
                    let current = session.outcomes.entry(call_id.clone()).or_default();
                    *current = (*current).max(ToolOutcome::result(failed));
                }
                if seen_tools.insert(call_id.clone()) {
                    let args = match record.tool_input {
                        Some(input) if parse_args => match input {
                            // Some writers store arguments as encoded JSON.
                            Value::String(encoded) => {
                                sanitize_tool_args_from_reader(ctx.client_name, encoded.as_bytes())
                            }
                            other => sanitize_tool_args(ctx.client_name, other),
                        },
                        _ => json!({}),
                    };
                    session.tool_calls.push(ParsedToolCall {
                        call_id,
                        tool_name: tool_name.to_owned(),
                        args,
                        at_ns,
                        subagent: subagent.clone(),
                    });
                }
            }
            // A result record names the call it completes.
            (None, Some(call_id), Some(failed)) => {
                let current = session.outcomes.entry(call_id.to_owned()).or_default();
                *current = (*current).max(ToolOutcome::result(failed));
            }
            (None, _, _) => {}
        }

        let tokens = (
            i64::try_from(record.tokens_in),
            i64::try_from(record.tokens_out),
        );
        let (Ok(input), Ok(output)) = tokens else {
            continue;
        };
        let Some(model) = last_model.as_deref() else {
            continue;
        };
        if input.checked_add(output).is_none_or(|total| total == 0) {
            continue;
        }
        if ctx.collect_spans {
            let key = format!("import:{}#{record_index}", file.path_text);
            let turn_id = hex_id(&format!("{}\0{key}", session.session_id), 16);
            let span = build_usage_record_span(
                ctx.agent_id,
                ctx.client_name,
                &session.session_id,
                &key,
                &turn_id,
                model,
                TokenCounts {
                    input: Some(input),
                    output: Some(output),
                    cache_read: Some(0),
                    cache_write_5m: Some(0),
                    cache_write_1h: Some(0),
                },
                at_ns,
                &subagent,
                project.clone(),
            );
            let encoded =
                serde_json::to_vec(&span).map_err(|e| format!("serialize history span: {e}"))?;
            session.usage_units.push(vec![encoded]);
        }
        session.usage_count += 1;
    }
    session.finish(file, record_count, lines_not_read, ctx, out_lock)
}

/// `None` when a recorded directory is ambiguous, which excludes the session.
fn cwd_in_scope(cwd: &str, root: &Path) -> Option<bool> {
    let directory = Path::new(cwd);
    let ambiguous = !directory.is_absolute()
        || cwd.len() > 4096
        || directory
            .components()
            .any(|part| part == std::path::Component::ParentDir);
    (!ambiguous).then(|| directory.starts_with(root))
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

#[derive(Serialize, Deserialize)]
struct CachedPolicy<T> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cache_id: Option<String>,
    #[serde(flatten)]
    bundle: T,
}

impl PolicyBundle {
    pub(crate) fn is_current(&self) -> bool {
        let now = DateTime::<Utc>::from(SystemTime::now());
        DateTime::parse_from_rfc3339(&self.issued_at).is_ok_and(|issued| issued <= now)
            && DateTime::parse_from_rfc3339(&self.expires_at).is_ok_and(|expiry| expiry > now)
    }

    fn belongs_to(&self, conn: Option<&Connection>, agent: Agent) -> bool {
        conn.is_none_or(|c| {
            c.client == agent.name() && c.org_id.as_ref().is_none_or(|org| org == &self.org_id)
        })
    }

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
        self.save_for(home, agent, Connection::load(home, agent)?.as_ref())
    }

    fn save_for(
        &self,
        home: &Path,
        agent: Agent,
        conn: Option<&Connection>,
    ) -> Result<PathBuf, String> {
        self.validate()?;
        if !self.belongs_to(conn, agent) {
            return Err("policy bundle belongs to another workspace".into());
        }
        let path = Self::path(home, agent);
        let dir = path
            .parent()
            .ok_or_else(|| "invalid policy bundle path".to_owned())?;
        std::fs::create_dir_all(dir).map_err(|e| format!("create connections dir: {e}"))?;
        let cached = CachedPolicy {
            cache_id: conn.map(Connection::policy_cache_id),
            bundle: self,
        };
        let bytes =
            serde_json::to_vec_pretty(&cached).map_err(|e| format!("encode policy bundle: {e}"))?;
        if bytes.len() > POLICY_BUNDLE_BYTES_MAX {
            return Err("policy bundle exceeds size limit".into());
        }
        write_private_file(&path, &bytes)?;
        Ok(path)
    }

    pub fn load(home: &Path, agent: Agent) -> Result<Option<Self>, String> {
        Self::load_for(home, agent, Connection::load(home, agent)?.as_ref())
    }

    pub(crate) fn load_for(
        home: &Path,
        agent: Agent,
        conn: Option<&Connection>,
    ) -> Result<Option<Self>, String> {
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
        let cached: CachedPolicy<Self> =
            serde_json::from_slice(&bytes).map_err(|e| format!("decode policy bundle: {e}"))?;
        // Never apply a late response from a previous credential, even if
        // another sign-in happened between fetching it and writing the file.
        if cached.cache_id != conn.map(Connection::policy_cache_id)
            || !cached.bundle.belongs_to(conn, agent)
        {
            return Ok(None);
        }
        cached.bundle.validate()?;
        Ok(Some(cached.bundle))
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
    if conn
        .org_id
        .as_ref()
        .is_some_and(|org| org != &bundle.org_id)
    {
        return Err("policy bundle belongs to another workspace".into());
    }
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
    agent_id: Option<String>,
    #[serde(default)]
    org_id: Option<String>,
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
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingDesktopLogin {
    device_code: String,
    verification_path: String,
    agent_id: String,
    expires_at_unix: u64,
    interval: u64,
}

fn pending_logins_path(home: &Path) -> PathBuf {
    home.join(".gentrail").join("pending_logins.json")
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn load_pending_logins(home: &Path) -> BTreeMap<String, PendingDesktopLogin> {
    let path = pending_logins_path(home);
    if path.is_symlink() {
        return BTreeMap::new();
    }
    let Ok(raw) = fs::read(&path) else {
        return BTreeMap::new();
    };
    if raw.len() > CONNECTION_BYTES_MAX {
        return BTreeMap::new();
    }
    let mut map: BTreeMap<String, PendingDesktopLogin> =
        serde_json::from_slice(&raw).unwrap_or_default();
    let now = unix_now_secs();
    map.retain(|_, item| item.expires_at_unix > now && !item.device_code.is_empty());
    map
}

fn save_pending_logins(home: &Path, map: &BTreeMap<String, PendingDesktopLogin>) {
    let dir = home.join(".gentrail");
    let path = pending_logins_path(home);
    if path.is_symlink() {
        return;
    }
    if map.is_empty() {
        let _ = fs::remove_file(&path);
        return;
    }
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let Ok(bytes) = serde_json::to_vec(map) else {
        return;
    };
    if bytes.len() > CONNECTION_BYTES_MAX {
        return;
    }
    let tmp = dir.join(format!(".pending_logins.{}.tmp", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(&tmp)
        && std::io::Write::write_all(&mut file, &bytes).is_ok()
    {
        let _ = fs::rename(&tmp, &path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

enum PollOutcome {
    Authorized(Connection),
    Pending,
    SlowDown,
    Denied,
    Expired,
}

fn poll_desktop_login_once(
    home: &Path,
    agent: Agent,
    origin: &str,
    expected_agent_id: &str,
    device_code: &str,
) -> Result<PollOutcome, String> {
    let poll_body = serde_json::to_vec(&json!({ "device_code": device_code }))
        .map_err(|e| format!("encode desktop poll: {e}"))?;
    let mut poll_resp = http_agent()
        .post(&format!("{origin}/api/v1/desktop/connections/poll"))
        .header("Content-Type", "application/json")
        .send(poll_body)
        .map_err(|e| format!("desktop login poll failed: {e}"))?;
    let poll_status = poll_resp.status().as_u16();
    if poll_status == 429 {
        return Ok(PollOutcome::SlowDown);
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
        "pending" => Ok(PollOutcome::Pending),
        "slow_down" => Ok(PollOutcome::SlowDown),
        "denied" => Ok(PollOutcome::Denied),
        "expired" => Ok(PollOutcome::Expired),
        "authorized" => {
            let cred = parsed
                .credential
                .ok_or_else(|| "authorized response missing credential".to_owned())?;
            if cred
                .agent_id
                .as_ref()
                .is_some_and(|id| id != expected_agent_id)
            {
                return Err("approved credential does not match requested agent".into());
            }
            let ingest = if cred.ingest_endpoint.trim().is_empty() {
                None
            } else {
                Some(cred.ingest_endpoint.as_str())
            };
            let mut conn = Connection::new(
                agent,
                &format!("{origin}/api/v1/decide"),
                &cred.api_key,
                ingest,
                WhenUnreachable::Allow,
            )?;
            conn.org_id = cred.org_id;
            conn.save(home)?;
            Ok(PollOutcome::Authorized(conn))
        }
        other => Err(format!("unexpected desktop login status: {other}")),
    }
}

pub fn desktop_login(
    home: &Path,
    agent: Agent,
    server: &str,
    on_url: impl FnOnce(&str),
) -> Result<Connection, String> {
    desktop_login_with_timeout(home, agent, server, None, on_url)
}

/// Interactive browser device-code login with optional bounded wait timeout.
/// Persists the pending device code in `~/.gentrail/pending_logins.json` so a
/// timed-out agent shell command can re-run setup and pick up the same browser
/// approval immediately without minting a second link.
pub fn desktop_login_with_timeout(
    home: &Path,
    agent: Agent,
    server: &str,
    timeout_secs: Option<u64>,
    on_url: impl FnOnce(&str),
) -> Result<Connection, String> {
    let origin = server
        .trim()
        .strip_suffix("/api/v1/decide")
        .unwrap_or(server.trim())
        .trim_end_matches('/');
    validate_url(origin)?;

    let agent_id = format!("gentrail-{}", agent.name());
    let pending_key = format!("{origin}\0{}", agent.name());
    let mut pending_map = load_pending_logins(home);

    // Resume an in-flight approval if the user approved while a previous call
    // timed out (common when an agent runs setup inside a bounded shell tool).
    let mut active: Option<PendingDesktopLogin> = None;
    if let Some(existing) = pending_map.get(&pending_key).cloned()
        && existing.agent_id == agent_id
        && existing.verification_path.starts_with('/')
    {
        match poll_desktop_login_once(home, agent, origin, &agent_id, &existing.device_code) {
            Ok(PollOutcome::Authorized(conn)) => {
                pending_map.remove(&pending_key);
                save_pending_logins(home, &pending_map);
                return Ok(conn);
            }
            Ok(PollOutcome::Pending | PollOutcome::SlowDown) => {
                active = Some(existing);
            }
            Ok(PollOutcome::Denied | PollOutcome::Expired) | Err(_) => {
                pending_map.remove(&pending_key);
                save_pending_logins(home, &pending_map);
            }
        }
    }

    let pending = match active {
        Some(existing) => existing,
        None => {
            let device_name = std::env::var("HOSTNAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "local-machine".to_owned());
            let begin_body = serde_json::to_vec(&json!({
                "client": agent.name(),
                "agent_id": agent_id,
                "device_name": device_name,
            }))
            .map_err(|e| format!("encode desktop login request: {e}"))?;
            // Never retry as a different client. Approval is specific to this harness.
            let mut resp = http_agent()
                .post(&format!("{origin}/api/v1/desktop/connections"))
                .header("Content-Type", "application/json")
                .send(begin_body)
                .map_err(|e| format!("desktop login start failed: {e}"))?;
            let status = resp.status().as_u16();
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
            let expires_in = begin.expires_in.clamp(30, 600);
            let created = PendingDesktopLogin {
                device_code: begin.device_code,
                verification_path: begin.verification_path,
                agent_id: agent_id.clone(),
                expires_at_unix: unix_now_secs().saturating_add(expires_in),
                interval: begin.interval.clamp(1, 10),
            };
            pending_map.insert(pending_key.clone(), created.clone());
            save_pending_logins(home, &pending_map);
            created
        }
    };

    let approval_url = format!("{origin}{}", pending.verification_path);
    on_url(&approval_url);

    let remaining_server_secs = pending.expires_at_unix.saturating_sub(unix_now_secs());
    let bounded_wait = timeout_secs.is_some_and(|t| t < remaining_server_secs);
    let wait_secs = timeout_secs.map_or(remaining_server_secs, |t| t.min(remaining_server_secs));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
    let mut interval = std::time::Duration::from_secs(pending.interval.clamp(1, 10));

    while std::time::Instant::now() < deadline {
        let sleep_for = interval.min(deadline.saturating_duration_since(std::time::Instant::now()));
        if sleep_for.is_zero() {
            break;
        }
        std::thread::sleep(sleep_for);
        match poll_desktop_login_once(home, agent, origin, &agent_id, &pending.device_code)? {
            PollOutcome::Pending => continue,
            PollOutcome::SlowDown => {
                interval = (interval + std::time::Duration::from_secs(2))
                    .min(std::time::Duration::from_secs(15));
            }
            PollOutcome::Denied => {
                pending_map.remove(&pending_key);
                save_pending_logins(home, &pending_map);
                return Err("desktop connection was declined".into());
            }
            PollOutcome::Expired => {
                pending_map.remove(&pending_key);
                save_pending_logins(home, &pending_map);
                return Err("desktop connection expired. Start again.".into());
            }
            PollOutcome::Authorized(conn) => {
                pending_map.remove(&pending_key);
                save_pending_logins(home, &pending_map);
                return Ok(conn);
            }
        }
    }
    if bounded_wait {
        Err("desktop connection approval pending. Approve in browser and re-run setup.".into())
    } else {
        pending_map.remove(&pending_key);
        save_pending_logins(home, &pending_map);
        Err("desktop connection expired. Start again.".into())
    }
}

#[cfg(test)]
mod cursor_invariant_tests {
    use super::*;

    // Exhaustive: build.rs hashes every importer/emitter source file and reports complete coverage so parser edits rotate the checkpoint scope key.
    #[test]
    fn collector_fingerprint_covers_all_importer_sources() {
        assert_eq!(
            env!("GENTRAIL_COLLECTOR_COMPLETE"),
            "1",
            "build.rs collector file list is out of sync with src/"
        );
        assert_eq!(COLLECTOR_HASH.len(), 16);
        assert!(COLLECTOR_HASH.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    // Regression: file_fingerprint must distinguish an in-place rewrite that preserves both byte length and modification timestamp.
    #[test]
    fn file_fingerprint_detects_same_size_same_mtime_content_change()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("session.jsonl");
        let initial = br#"{"type":"session","id":"sess-aaaa","cwd":"/work"}"#;
        fs::write(&path, initial)?;
        let meta1 = fs::metadata(&path)?;
        let mtime = meta1.modified()?;
        let fp1 = file_fingerprint(&path, &meta1, 2).ok_or("missing fp1")?;

        // Overwrite with identical byte length and restore the exact mtime.
        let mutated = br#"{"type":"session","id":"sess-bbbb","cwd":"/work"}"#;
        assert_eq!(initial.len(), mutated.len());
        fs::write(&path, mutated)?;
        let file = fs::File::options().write(true).open(&path)?;
        file.set_modified(mtime)?;
        drop(file);

        let meta2 = fs::metadata(&path)?;
        let fp2 = file_fingerprint(&path, &meta2, 2).ok_or("missing fp2")?;
        assert_eq!(fp1.mtime_secs, fp2.mtime_secs);
        assert_eq!(fp1.mtime_nanos, fp2.mtime_nanos);
        assert_eq!(fp1.byte_len, fp2.byte_len);
        assert!(!fingerprint_matches(&fp1, &fp2));
        Ok(())
    }

    #[hegel::test]
    #[allow(clippy::unwrap_used)]
    fn streaming_tool_args_sanitizer_agrees_with_value_sanitizer(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let client = tc.draw(gs::sampled_from(vec!["agy", "claude", "codex", "omp"]));
        let cmd = tc.draw(gs::text().max_size(64));
        let path = tc.draw(gs::text().max_size(64));
        let secret = tc.draw(gs::text().max_size(64));
        let code = tc.draw(gs::text().max_size(128));
        let flag = tc.draw(gs::booleans());
        let count = tc.draw(gs::integers::<i64>().min_value(-100).max_value(1000));
        let raw = json!({
            "command": cmd,
            "path": path,
            "TargetFile": path,
            "CodeContent": code,
            "content": code,
            "api_token": secret,
            "nested": { "ignored": true },
            "flag": flag,
            "count": count,
            "empty": null,
        });
        let expected = sanitize_tool_args(client, &raw);
        let bytes = serde_json::to_vec(&raw).unwrap();
        let actual = sanitize_tool_args_from_reader(client, bytes.as_slice());
        assert_eq!(actual, expected);
    }

    // Integration: Stream-sanitize a 20 MiB CodeContent tool payload without failing or retaining content.
    #[test]
    fn streaming_tool_args_skips_oversized_content_keys() {
        let huge = "x".repeat(20 << 20);
        let json_str = format!(
            r#"{{"CodeContent":"{huge}","TargetFile":"/home/alice/repo/src/main.rs","Overwrite":true}}"#
        );
        let sanitized = sanitize_tool_args_from_reader("agy", json_str.as_bytes());
        assert_eq!(sanitized["TargetFile"], "~/…");
        assert_eq!(sanitized["Overwrite"], true);
        assert!(sanitized.get("CodeContent").is_none());
    }
}
