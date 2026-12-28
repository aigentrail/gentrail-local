//! Hosted browser approval (device-code) desktop login flow and pending state.

use super::{
    CONNECTION_BYTES_MAX, Connection, DECIDE_RESPONSE_BYTES_MAX, WhenUnreachable, http_agent,
    validate_url,
};
use gentrail_core::agent::Agent;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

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

pub(super) fn unix_now_secs() -> u64 {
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
