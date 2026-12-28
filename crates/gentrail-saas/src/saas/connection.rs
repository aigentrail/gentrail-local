//! SaaS connection persistence, URL validation, HTTP clients, credential
//! verification, and shared live-span transport helpers.

use gentrail_core::agent::Agent;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

pub const CONNECTION_BYTES_MAX: usize = 64 * 1024;
pub const DECIDE_RESPONSE_BYTES_MAX: usize = 2 * 1024 * 1024;
pub const INSTALLED_APPROVAL_WAIT_SECONDS: u32 = 300;
pub(super) const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const BULK_HTTP_TIMEOUT: Duration = Duration::from_secs(45);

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
    pub(super) fn controls_url(&self) -> String {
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

    pub(super) fn plan_limits_url(&self) -> String {
        let base = self
            .endpoint
            .strip_suffix("/api/v1/decide")
            .unwrap_or(&self.endpoint)
            .trim_end_matches('/');
        format!("{base}/api/v1/plan-limits")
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
    pub(super) fn policy_cache_id(&self) -> String {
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
        if policy_bundle_path(home, agent).exists()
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
        super::plan_limits::forget(home, agent);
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
        super::plan_limits::forget(home, agent);
        clear_policy(home, agent)?;
        let path = connections_dir(home).join(format!("{}.json", agent.name()));
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(&path).map_err(|e| format!("remove connection: {e}"))?;
        Ok(true)
    }
}

pub(super) fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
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

pub(super) fn policy_bundle_path(home: &Path, agent: Agent) -> PathBuf {
    connections_dir(home).join(format!("{}-policy-bundle.json", agent.name()))
}

fn clear_policy(home: &Path, agent: Agent) -> Result<(), String> {
    match fs::remove_file(policy_bundle_path(home, agent)) {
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

pub(super) fn validate_url(url: &str) -> Result<(), String> {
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

pub(super) fn http_with_timeout(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into()
}

pub(super) fn http_agent() -> ureq::Agent {
    http_with_timeout(HTTP_TIMEOUT)
}

pub(super) fn bulk_http_agent() -> ureq::Agent {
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

/// Returns `true` at most once per `session_id` so unreachable warnings do not spam every tool call.
pub fn should_warn_unreachable_once(home: &Path, session_id: &str) -> bool {
    let key = if session_id.is_empty() {
        "default"
    } else {
        session_id
    };
    warn_once(home, key)
}

/// Returns `true` at most once per `key`.
pub fn warn_once(home: &Path, key: &str) -> bool {
    let dir = home.join(".gentrail").join("state");
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    let marker = dir.join(format!("saas-warned-{}", &digest[..16]));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(marker)
        .is_ok()
}

pub(super) fn attr_str(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

pub(super) fn attr_int(key: &str, value: i64) -> Value {
    json!({ "key": key, "value": { "intValue": value.to_string() } })
}

pub(super) fn hex_id(seed: &str, bytes: usize) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    digest[..bytes].iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn fresh_id() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub(super) fn send_live_spans<T: serde::Serialize>(
    conn: &Connection,
    spans: &[T],
    timeout: Duration,
) {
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
