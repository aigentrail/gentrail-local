//! The controls that an administrator turns on for a workspace: a cap on
//! identical calls in a row, a pause for a tool that keeps failing, and an
//! alert for an expensive task.
//!
//! They save time and money. They are not a security boundary, so they never
//! stop a call because something went wrong: without settings or state they do
//! nothing, and the call goes on to the normal decision.
mod rules;
mod task;

use super::{Connection, attr_str, fresh_id, hex_id, http_with_timeout, send_live_spans};
use rules::{Config, Mode, State, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use task::report as after_task;

const FRESH_SECONDS: u64 = 60;
const STALE_SECONDS: u64 = 24 * 60 * 60;
const FETCH_TIMEOUT: Duration = patient(800);
const REPORT_TIMEOUT: Duration = Duration::from_millis(750);
const SETTINGS_BYTES_MAX: u64 = 64 * 1024;
const STATE_BYTES_MAX: u64 = 1 << 20;
const LOCK_WAIT: Duration = patient(200);

/// A hook must not hold up the agent, so it gives up early and lets the call
/// go. A debug build waits longer: a busy test computer must not change what a
/// test sees.
const fn patient(millis: u64) -> Duration {
    Duration::from_millis(if cfg!(debug_assertions) {
        10 * millis
    } else {
        millis
    })
}

/// Gentrail Cloud and a server on this computer have the controls. Another
/// server is not asked for them.
pub fn available(conn: &Connection) -> bool {
    let Ok(uri) = conn.endpoint.parse::<ureq::http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    let address = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host == "gentrail.ai"
        || host.ends_with(".gentrail.ai")
        || address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// Counts a proposed call. Returns what to tell the agent if a control in
/// enforce mode stops it.
pub fn before_call(
    home: &Path,
    conn: &Connection,
    session: Option<&str>,
    tool: &str,
    arguments: &[u8],
) -> Option<String> {
    if !available(conn) || tool.is_empty() || tool.len() > 256 {
        return None;
    }
    let config = settings(home, conn)?;
    if !config.watches_calls() {
        return None;
    }
    let session_id = session.unwrap_or_default();
    let fingerprint = rules::fingerprint(tool, arguments);
    let verdict = update(home, conn, |state| {
        let now = now_ns();
        let verdict = rules::check(&config, state, session_id, tool, &fingerprint, now);
        rules::record(state, session_id, &fingerprint, now);
        verdict
    })?;
    report(conn, session_id, tool, &verdict);
    verdict.stop.map(|(_, reason)| reason)
}

/// Notes whether a call failed. Only agents that say so are counted.
pub fn after_call(home: &Path, conn: &Connection, tool: &str, failed: bool) {
    if !available(conn) || !reports_failures(&conn.client) || tool.is_empty() || tool.len() > 256 {
        return;
    }
    let Some(config) = settings(home, conn) else {
        return;
    };
    if config.controls.failing.mode() != Mode::Off {
        update(home, conn, |state| {
            rules::record_outcome(&config, state, tool, failed, now_ns());
        });
    }
}

/// Claude Code and the pi and omp extension mark a failed call. Codex and
/// Antigravity report a call without saying whether it failed.
pub fn reports_failures(client: &str) -> bool {
    matches!(client, "claude" | "pi" | "omp")
}

/// The controls that are on, from the settings the hook last read.
pub struct Summary {
    pub repeat: Option<(bool, i64)>,
    pub failing: Option<bool>,
    /// Whether it emails, and the amount in US dollars.
    pub task_alert: Option<(bool, f64)>,
}

/// Reads the saved settings. With `refresh`, asks the server first if they are
/// older than the hook would accept.
pub fn summary(home: &Path, conn: &Connection, refresh: bool) -> Option<Summary> {
    if !available(conn) {
        return None;
    }
    let config = if refresh {
        settings(home, conn)?
    } else {
        read_cache(&cache_path(home, conn, "settings"))?.config?
    };
    let on = |mode: Mode| (mode != Mode::Off).then_some(mode == Mode::Enforce);
    let summary = Summary {
        repeat: on(config.controls.repeat.mode())
            .map(|enforce| (enforce, config.controls.repeat.max())),
        failing: on(config.controls.failing.mode()),
        task_alert: on(config.task_alert.mode())
            .map(|enforce| (enforce, config.task_alert.threshold_usd)),
    };
    (summary.repeat.is_some() || summary.failing.is_some() || summary.task_alert.is_some())
        .then_some(summary)
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Cache {
    fetched_at: u64,
    /// The last attempt that got no answer.
    tried_at: u64,
    config: Option<Config>,
}

fn settings(home: &Path, conn: &Connection) -> Option<Config> {
    let path = cache_path(home, conn, "settings");
    let now = now_ns() / 1_000_000_000;
    let mut cache = read_cache(&path).unwrap_or_default();
    let age = now.checked_sub(cache.fetched_at);
    if age.is_some_and(|age| age < FRESH_SECONDS) {
        return cache.config;
    }
    let stale = age.is_some_and(|age| age < STALE_SECONDS);
    // A server that does not answer must not delay every call.
    let waiting = now
        .checked_sub(cache.tried_at)
        .is_some_and(|age| age < FRESH_SECONDS);
    if waiting {
        return cache.config.filter(|_| stale);
    }
    match fetch(conn) {
        Ok(config) => {
            cache = Cache {
                fetched_at: now,
                tried_at: 0,
                config: Some(config),
            };
        }
        Err(error) => {
            eprint_line(&format!("gentrail guard controls skipped: {error}"));
            cache.tried_at = now;
            cache.config = cache.config.filter(|_| stale);
        }
    }
    if let Ok(bytes) = serde_json::to_vec(&cache) {
        let _ = replace(&path, &bytes);
    }
    cache.config
}

fn fetch(conn: &Connection) -> Result<Config, String> {
    let mut response = http_with_timeout(FETCH_TIMEOUT)
        .get(&url(conn, "/api/v1/guard/controls"))
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .call()
        .map_err(|error| error.to_string())?;
    match response.status().as_u16() {
        200 => {
            let bytes = response
                .body_mut()
                .with_config()
                .limit(SETTINGS_BYTES_MAX)
                .read_to_vec()
                .map_err(|error| error.to_string())?;
            serde_json::from_slice(&bytes).map_err(|_| "invalid settings".into())
        }
        // An older server has no controls, and a refused key has none either.
        401 | 403 | 404 | 410 => Ok(Config::default()),
        status => Err(format!("HTTP {status}")),
    }
}

fn url(conn: &Connection, path: &str) -> String {
    let base = conn
        .endpoint
        .strip_suffix("/api/v1/decide")
        .unwrap_or(&conn.endpoint)
        .trim_end_matches('/');
    format!("{base}{path}")
}

/// Tells Gentrail what a control did, or would have done while it only watches.
fn report(conn: &Connection, session: &str, tool: &str, verdict: &Verdict) {
    let stopped = verdict
        .stop
        .iter()
        .map(|(control, reason)| (*control, "enforce", format!("Stopped: {reason}")));
    let watched = verdict.watched.iter().map(|(control, reason)| {
        let output =
            format!("Watch only, the call went ahead. When enforcing, the agent is told: {reason}");
        (*control, "watch", output)
    });
    let spans: Vec<_> = stopped
        .chain(watched)
        .filter_map(|(control, mode, output)| {
            let trace = fresh_id()?;
            let name = control.describe();
            let input = json!({"gentrail_control": control.name(), "mode": mode, "tool": tool});
            let at = now_ns().to_string();
            let session = if session.is_empty() { &trace } else { session };
            Some(json!({
                "name": name, "kind": 1, "traceId": trace,
                "spanId": hex_id(&format!("{trace}{name}"), 8),
                "startTimeUnixNano": at, "endTimeUnixNano": at,
                "attributes": [
                    attr_str("aigentrail.evidence.kind", "policy_check"),
                    attr_str("agent.name", &conn.agent_id),
                    attr_str("aigentrail.agent.id", &conn.agent_id),
                    attr_str("session.id", session),
                    attr_str("source", &conn.client),
                    attr_str("input.value", &input.to_string()),
                    attr_str("output.value", &output),
                    attr_str("aigentrail.invocation.status", "ok"),
                ]
            }))
        })
        .collect();
    if !spans.is_empty() {
        send_live_spans(conn, &spans, REPORT_TIMEOUT);
    }
}

/// Settings and state belong to one server and one key, so that another
/// workspace starts with neither.
fn cache_path(home: &Path, conn: &Connection, kind: &str) -> PathBuf {
    let key = hex_id(&format!("{}\0{}", conn.endpoint, conn.api_key), 8);
    directory(home).join(format!("{kind}-{key}.json"))
}

fn directory(home: &Path) -> PathBuf {
    home.join(".gentrail").join("guard-controls")
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from(now.as_nanos()).ok())
        .unwrap_or_default()
}

/// Never a panic, also when the agent closed the stream.
fn eprint_line(text: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{text}");
}

fn read_limited(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let file = fs::File::open(path).ok()?;
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

fn read_cache(path: &Path) -> Option<Cache> {
    serde_json::from_slice(&read_limited(path, 2 * SETTINGS_BYTES_MAX)?).ok()
}

fn private_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Replaces a file in one step, so that a reader never sees half of it. It is
/// not synced to disk: it can be lost, and a hook must not wait for that.
fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    create_private_directory(parent)?;
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let written = private_options()
        .truncate(true)
        .open(&temporary)
        .and_then(|mut file| file.write_all(bytes))
        .and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// Waits a short time for other hooks. The lock goes with the process, so a
/// hook that was killed leaves none behind.
fn lock(path: &Path) -> Option<fs::File> {
    create_private_directory(path.parent()?).ok()?;
    let file = private_options()
        .truncate(false)
        .open(path.with_extension("lock"))
        .ok()?;
    let deadline = Instant::now() + LOCK_WAIT;
    while file.try_lock().is_err() {
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Some(file)
}

/// `None` if the state can't be locked or saved. The controls then do nothing.
fn update<T>(home: &Path, conn: &Connection, apply: impl FnOnce(&mut State) -> T) -> Option<T> {
    let path = cache_path(home, conn, "state");
    let _lock = lock(&path)?;
    // A missing or damaged file starts afresh.
    let mut state: State = read_limited(&path, STATE_BYTES_MAX)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let result = apply(&mut state);
    let mut bytes = serde_json::to_vec(&state).ok()?;
    if bytes.len() as u64 > STATE_BYTES_MAX {
        bytes = serde_json::to_vec(&State::default()).ok()?;
    }
    replace(&path, &bytes).ok()?;
    Some(result)
}
