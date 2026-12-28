//! Cached organization policy bundle fetch, validation, and ETag refresh.

use super::{Connection, WhenUnreachable, http_agent, policy_bundle_path, write_private_file};
use chrono::{DateTime, Utc};
use gentrail_core::agent::Agent;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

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
    pub fn is_current(&self) -> bool {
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
        policy_bundle_path(home, agent)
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

    pub fn load_for(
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
