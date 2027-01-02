//! How much of a plan is used, as the agents themselves report it. Nothing here
//! asks a provider, reads a credential or keeps a balance.
use crate::agy_database::read_in_place;
use crate::codex_rollout::plan_limit;
use crate::source::{LimitWindow, PlanLimit};
use chrono::{DateTime, SubsecRound, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A session file can be large, and a tool call must not wait for all of it.
const TAIL_BYTES: u64 = 512 * 1024;
/// How many of the last records to read. One session rarely uses two limits.
const TAIL_RECORDS: usize = 16;
const STATE_BYTES_MAX: u64 = 64 * 1024;
const SESSIONS_MAX: usize = 32;
/// How many limits of one agent the server keeps.
pub const LIMITS_MAX: usize = 16;
/// Claude Code documents 0 to 100. Far above that is not a percentage.
const PERCENT_MAX: f64 = 10_000.0;
const CLAUDE_WINDOWS: [(&str, u64); 2] = [("five_hour", 300), ("seven_day", 10_080)];

/// The folder with the state of plan limits. It holds no session names.
pub fn folder(home: &Path) -> PathBuf {
    home.join(".gentrail").join("plan-limits")
}

/// The newest state of each limit at the end of an uncompressed Codex session file.
pub fn codex_newest(path: &Path) -> Vec<PlanLimit> {
    read_tail(path).map_or_else(Vec::new, |(tail, whole)| newest_in(&tail, whole))
}

fn read_tail(path: &Path) -> Option<(Vec<u8>, bool)> {
    let mut file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let start = metadata.len().saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut tail = Vec::new();
    file.take(TAIL_BYTES).read_to_end(&mut tail).ok()?;
    Some((tail, start == 0))
}

fn newest_in(tail: &[u8], whole: bool) -> Vec<PlanLimit> {
    let marker = memchr::memmem::Finder::new(b"\"token_count\"");
    // A tail that starts inside a record begins with the rest of that record.
    let first = if whole {
        0
    } else {
        memchr::memchr(b'\n', tail).map_or(tail.len(), |end| end + 1)
    };
    let mut newest: Vec<PlanLimit> = Vec::new();
    let found = tail[first..]
        .rsplit(|byte| *byte == b'\n')
        .filter(|line| marker.find(line).is_some())
        .take(TAIL_RECORDS)
        .filter_map(|line| {
            let record: Value = serde_json::from_slice(line).ok()?;
            let at = record["timestamp"].as_str()?.parse().ok()?;
            let event = record["type"] == "event_msg" && record["payload"]["type"] == "token_count";
            plan_limit(&record["payload"], at).filter(|_| event)
        });
    for limit in found {
        keep_newest(&mut newest, limit);
    }
    newest
}

/// A limit is a state and not a sum, so only the newest record of each ID counts.
pub fn keep_newest(limits: &mut Vec<PlanLimit>, limit: PlanLimit) {
    match limits.iter_mut().find(|known| known.limit == limit.limit) {
        Some(known) if known.recorded_at < limit.recorded_at => *known = limit,
        Some(_) => {}
        None => limits.push(limit),
    }
}

/// The plan windows in what Claude Code hands to a status line command. A window
/// that is missing is unknown, so it is left out. So is the spending limit.
pub fn claude_windows(status: &Value) -> Vec<LimitWindow> {
    CLAUDE_WINDOWS
        .into_iter()
        .filter_map(|(name, minutes)| {
            let window = &status["rate_limits"][name];
            let used = window["used_percentage"]
                .as_f64()
                .filter(|used| (0.0..=PERCENT_MAX).contains(used))?;
            Some(LimitWindow {
                window_minutes: Some(minutes),
                used_basis_points: (used * 100.0).round() as u64,
                resets_at: window["resets_at"]
                    .as_f64()
                    .and_then(|seconds| DateTime::from_timestamp(seconds as i64, 0)),
            })
        })
        .collect()
}

/// The newest values of each account that omp uses now. omp never deletes a row, so
/// only the last ones are read. It writes each value on its own, so some values of
/// the last report can still be missing.
///
/// omp asks for the limits of all accounts of a provider together. So an account is
/// no longer in use if it is an hour behind another, or if its reports end before
/// those of another begin. An account also gets a longer key when omp learns more
/// about it.
///
/// An account is only a number here: `account_key` has the ID and the e-mail
/// address, so it never leaves the query. Neither does anything from the other
/// tables, which also have the logins.
const OMP_LIMITS: &str = "
WITH history AS (
    SELECT * FROM usage_history
    WHERE id > (SELECT MAX(id) FROM usage_history) - 50000 AND recorded_at <= ?2
        AND provider IN ('openai-codex', 'anthropic', 'cursor', 'google-ai-ultra')
), seen AS (
    SELECT provider, account_key, MIN(recorded_at) AS since, MAX(recorded_at) AS last
    FROM history GROUP BY provider, account_key
), used AS (
    SELECT provider, account_key, last, (
        SELECT MIN(id) FROM usage_history AS every
        WHERE every.provider = seen.provider AND every.account_key = seen.account_key
    ) AS first
    FROM seen WHERE NOT EXISTS (
        SELECT 1 FROM seen AS other WHERE other.provider = seen.provider AND (
            other.last >= seen.last + 3600000 OR other.since > seen.last + 600000
            OR (other.last > seen.last + 60000
                AND substr(other.account_key, 1, length(seen.account_key) + 1)
                    = seen.account_key || '|')))
), accounts AS (
    SELECT provider, account_key, last,
        RANK() OVER (PARTITION BY provider ORDER BY first) AS number
    FROM used
), newest AS (
    SELECT provider, account_key, limit_id, window_label, used_fraction, resets_at,
        MAX(recorded_at) AS recorded_at
    FROM history GROUP BY provider, account_key, limit_id
)
SELECT provider, number, limit_id, window_label, used_fraction, resets_at, last
FROM accounts JOIN newest USING (provider, account_key)
WHERE last >= ?1 AND recorded_at > last - 600000 AND used_fraction IS NOT NULL
ORDER BY number, provider, limit_id
LIMIT 200";

/// The newest plan limits that omp recorded since then.
pub fn omp(home: &Path, since: DateTime<Utc>) -> Vec<PlanLimit> {
    let folder = || {
        let folder = home.join(".omp").join("agent").canonicalize().ok()?;
        folder
            .starts_with(home.canonicalize().ok()?)
            .then_some(folder)
    };
    let Some(folder) = folder() else {
        return Vec::new();
    };
    let limits = read_in_place(&folder.join("agent.db"), |database| {
        let mut statement = database.prepare(OMP_LIMITS)?;
        // A clock that was wrong once must not hide what came later.
        let end = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis() + 300_000;
        let mut rows = statement.query([since.timestamp_millis(), end])?;
        let mut limits: Vec<PlanLimit> = Vec::new();
        while let Some(row) = rows.next()? {
            let Ok(Some((name, recorded_at, window))) = omp_window(row) else {
                continue;
            };
            let known = limits
                .iter_mut()
                .find(|limit| limit.limit.as_ref() == Some(&name));
            match known {
                Some(limit) => limit.windows.push(window),
                None => limits.push(PlanLimit {
                    plan: None,
                    limit: Some(name),
                    recorded_at,
                    windows: vec![window],
                }),
            }
        }
        Ok(limits)
    });
    let mut limits = limits.unwrap_or_default();
    limits.truncate(LIMITS_MAX);
    limits
}

/// One row of `OMP_LIMITS`, with the name of its limit. A value of another type
/// than omp writes is an error.
fn omp_window(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Option<(String, DateTime<Utc>, LimitWindow)>> {
    let (provider, id): (String, String) = (row.get(0)?, row.get(2)?);
    let label: Option<String> = row.get(3)?;
    let used: f64 = row.get(4)?;
    let resets_at = row
        .get::<_, Option<f64>>(5)?
        .and_then(|at| DateTime::from_timestamp_millis(at as i64))
        .map(|at| at.trunc_subsecs(0));
    let (Some(name), Some(recorded_at), true) = (
        omp_limit(&provider, row.get(1)?, &id, label.as_deref()),
        DateTime::from_timestamp_millis(row.get(6)?),
        (0.0..=PERCENT_MAX / 100.0).contains(&used),
    ) else {
        return Ok(None);
    };
    let points = (used * 10_000.0).round() as u64;
    let window = LimitWindow {
        window_minutes: label.as_deref().and_then(omp_minutes),
        // Only a limit that is used up may read as one.
        used_basis_points: if used < 1.0 {
            points.min(9_999)
        } else {
            points
        },
        resets_at,
    };
    Ok(Some((name, recorded_at, window)))
}

/// A name for the limit that a window belongs to, such as `openai-codex`,
/// `anthropic.opus` or `openai-codex.account-2`. `None` for a spending limit and
/// for what isn't known to be a part of a plan.
fn omp_limit(provider: &str, account: u32, id: &str, label: Option<&str>) -> Option<String> {
    let id = id
        .strip_prefix(provider)
        .and_then(|id| id.strip_prefix(':'))
        .unwrap_or(id);
    let model = match (provider, id.split(':').collect::<Vec<_>>().as_slice()) {
        ("openai-codex", ["primary" | "secondary"])
        | ("anthropic", ["5h" | "7d"])
        | ("google-ai-ultra", ["monthly"]) => None,
        ("openai-codex", [model, "primary" | "secondary"]) | ("anthropic", ["7d", model]) => {
            Some(*model)
        }
        // Prepaid credit has the same ID, but not such a window.
        ("cursor", ["usd", pool]) if matches!(label, Some("Weekly" | "Monthly")) => match *pool {
            "individual-plan" | "individual-overall" => None,
            "individual-auto" => Some("auto"),
            "individual-api" => Some("api"),
            _ => return None,
        },
        _ => return None,
    };
    let mut name = provider.to_owned();
    if account > 1 {
        name.push_str(&format!(".account-{account}"));
    }
    if let Some(model) = model {
        name.push_str(&format!(".{model}"));
    }
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte);
    (name.len() <= 40 && name.bytes().all(plain)).then_some(name)
}

/// The length of a window that omp calls `5 Hour`, `7 days`, `Weekly` or
/// `Monthly`. Its reset doesn't say how long a month is: one that ends on the 28th
/// can begin on the 28th or on the last day of the month before.
fn omp_minutes(label: &str) -> Option<u64> {
    const DAY: u64 = 24 * 60;
    match label {
        "Weekly" => return Some(7 * DAY),
        "Monthly" => return Some(30 * DAY),
        _ => {}
    }
    let (count, unit) = label.split_once(' ')?;
    let unit = match unit.to_ascii_lowercase().trim_end_matches('s') {
        "hour" => 60,
        "day" => DAY,
        _ => return None,
    };
    count.parse::<u64>().ok()?.checked_mul(unit)
}

#[derive(Default, Serialize, Deserialize)]
struct ClaudeState {
    limit: Option<PlanLimit>,
    /// What each recent session last showed, by a hash of its ID.
    sessions: Vec<(String, Vec<LimitWindow>)>,
}

fn claude_file(home: &Path) -> PathBuf {
    folder(home).join("claude-status.json")
}

/// Keeps what a status line command was given, and returns the newest limits.
///
/// Claude Code repeats the last answer it got, also in a session that has been
/// idle for hours. A repeated value says nothing about now, so it must not
/// replace what another session learned since.
pub fn record_claude(home: &Path, status: &Value, now: DateTime<Utc>) -> Option<PlanLimit> {
    let windows = claude_windows(status);
    if windows.is_empty() {
        return None;
    }
    let session = status["session_id"].as_str().unwrap_or_default();
    let session = format!("{:x}", Sha256::digest(session.as_bytes()));
    let mut state = StateFile::<ClaudeState>::open(&claude_file(home))?;
    let known = &mut state.value.sessions;
    let shown = known
        .iter()
        .position(|(id, _)| *id == session)
        .map(|index| known.remove(index).1)
        .unwrap_or_default();
    let news = windows.iter().any(|window| !shown.contains(window));
    known.push((session, windows.clone()));
    if !news {
        return state.value.limit.clone();
    }
    let excess = known.len().saturating_sub(SESSIONS_MAX);
    known.drain(..excess);
    let limit = PlanLimit {
        plan: None,
        limit: None,
        recorded_at: now.trunc_subsecs(0),
        windows,
    };
    state.value.limit = Some(limit.clone());
    state.save()?;
    Some(limit)
}

/// The newest limits that a status line command kept on this machine.
pub fn claude(home: &Path) -> Option<PlanLimit> {
    let path = claude_file(home);
    // Opening it creates it, and a scan must not leave files behind.
    path.is_file()
        .then(|| StateFile::<ClaudeState>::open(&path))??
        .value
        .limit
        .clone()
}

/// A small private file that several short processes change. It is locked while
/// it is open and written in place. Content that can't be read counts as empty,
/// because everything in it can be learned again.
pub struct StateFile<T> {
    file: File,
    pub value: T,
}

impl<T: Default + Serialize + DeserializeOwned> StateFile<T> {
    /// `None` when the file can't be opened, or when another process keeps it.
    pub fn open(path: &Path) -> Option<Self> {
        create_private_folder(path.parent()?)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = options.open(path).ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        for attempt in 0..=10 {
            match file.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if attempt < 10 => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => return None,
            }
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(STATE_BYTES_MAX)
            .read_to_end(&mut bytes)
            .ok()?;
        let value = serde_json::from_slice(&bytes).unwrap_or_default();
        Some(Self { file, value })
    }

    pub fn save(mut self) -> Option<()> {
        let bytes = serde_json::to_vec(&self.value).ok()?;
        self.file.set_len(0).ok()?;
        self.file.seek(SeekFrom::Start(0)).ok()?;
        self.file.write_all(&bytes).ok()
    }
}

impl<T> Drop for StateFile<T> {
    // A process that starts at the same moment could otherwise keep the lock.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub fn create_private_folder(path: &Path) -> Option<()> {
    let mut folder = std::fs::DirBuilder::new();
    folder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        folder.mode(0o700);
    }
    folder.create(path).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn at(time: &str) -> DateTime<Utc> {
        time.parse().unwrap()
    }

    fn windows(status: Value) -> Vec<(Option<u64>, u64, Option<i64>)> {
        claude_windows(&status)
            .iter()
            .map(|window| {
                let reset = window.resets_at.map(|at| at.timestamp());
                (window.window_minutes, window.used_basis_points, reset)
            })
            .collect()
    }

    // Exhaustive: Each documented window, alone and together, and what isn't one.
    #[test]
    fn claude_windows_are_read_and_anything_else_is_left_out() {
        let five = json!({"used_percentage": 23.5, "resets_at": 1_800_000_000});
        let week = json!({"used_percentage": 41, "resets_at": 1_800_100_000.0});
        let read_five = (Some(300), 2350, Some(1_800_000_000));
        let read_week = (Some(10_080), 4100, Some(1_800_100_000));
        for (limits, expected) in [
            (
                json!({"five_hour": five, "seven_day": week}),
                vec![read_five, read_week],
            ),
            (json!({"five_hour": five}), vec![read_five]),
            (json!({"seven_day": week}), vec![read_week]),
            // An unknown end stays unknown. Zero is a value.
            (
                json!({"five_hour": {"used_percentage": 0}}),
                vec![(Some(300), 0, None)],
            ),
            (
                json!({"five_hour": {"used_percentage": 0, "resets_at": "soon"}}),
                vec![(Some(300), 0, None)],
            ),
            // A spending limit is never read.
            (
                json!({"spend_limit": {"used_percentage": 62.8, "used_usd": 314.12}}),
                vec![],
            ),
            (json!({"five_hour": {"used_percentage": -1}}), vec![]),
            (json!({"five_hour": {"used_percentage": 1e300}}), vec![]),
            (json!({"five_hour": {"used_percentage": "42"}}), vec![]),
            (json!({"five_hour": {"used_percentage": null}}), vec![]),
            (json!({"five_hour": {}, "seven_day": []}), vec![]),
            (json!({"five_hour": 42}), vec![]),
            (json!([five]), vec![]),
            (json!(null), vec![]),
        ] {
            assert_eq!(windows(json!({"rate_limits": limits})), expected);
        }
        for junk in [json!({}), json!(null), json!([1]), json!("rate_limits")] {
            assert_eq!(windows(junk), vec![]);
        }
    }

    #[hegel::test]
    fn a_session_that_repeats_itself_never_replaces_newer_limits(tc: hegel::TestCase) {
        use hegel::generators as gs;
        let home = tempfile::tempdir().unwrap();
        let status = |session: u8, used: u8| {
            json!({"session_id": format!("synthetic-{session}"), "rate_limits": {
                "seven_day": {"used_percentage": used, "resets_at": 1_800_000_000}}})
        };
        let mut shown = std::collections::BTreeMap::new();
        let mut newest = None;
        for step in 0..tc.draw(gs::integers::<i64>().min_value(1).max_value(12)) {
            let session = tc.draw(gs::integers::<u8>().max_value(2));
            let used = tc.draw(gs::integers::<u8>().max_value(3));
            let now = at("2026-12-25T00:00:00Z") + chrono::Duration::seconds(step);
            if shown.insert(session, used) != Some(used) {
                newest = Some((u64::from(used) * 100, now));
            }
            let limit = record_claude(home.path(), &status(session, used), now);
            assert_eq!(limit, claude(home.path()));
            let limit = limit.map(|limit| (limit.windows[0].used_basis_points, limit.recorded_at));
            assert_eq!(limit, newest);
        }
    }

    // Regression: Claude Code drops a window at its end, also in an idle session.
    #[test]
    fn a_window_that_ended_in_an_idle_session_is_not_news() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(claude(home.path()), None);
        assert!(!folder(home.path()).exists());
        let status =
            |session: &str, limits: Value| json!({"session_id": session, "rate_limits": limits});
        let five = json!({"used_percentage": 90, "resets_at": 1_800_000_000});
        let week = json!({"used_percentage": 10, "resets_at": 1_800_100_000});
        let both = json!({"five_hour": five, "seven_day": week});
        let first = at("2026-12-25T00:00:00Z");
        record_claude(home.path(), &status("idle", both), first).unwrap();
        let later = json!({"seven_day": {"used_percentage": 20, "resets_at": 1_800_100_000}});
        let newest = record_claude(
            home.path(),
            &status("busy", later),
            at("2026-12-25T06:00:00Z"),
        );
        let idle = status("idle", json!({"seven_day": week}));
        let now = at("2026-12-25T07:00:00Z");
        assert_eq!(record_claude(home.path(), &idle, now), newest);
        assert_eq!(newest.unwrap().windows[0].used_basis_points, 2000);
        // Nothing that names a session is kept.
        let kept = std::fs::read_to_string(claude_file(home.path())).unwrap();
        assert!(!kept.contains("idle") && !kept.contains("busy"));
        // Damaged content can be learned again.
        std::fs::write(claude_file(home.path()), "{\"limit\":").unwrap();
        assert_eq!(claude(home.path()), None);
        assert!(record_claude(home.path(), &idle, now).is_some());
    }

    fn count(time: &str, limit: &str, used: f64) -> String {
        let reset = at(time).timestamp() + 3600;
        json!({"timestamp": time, "type": "event_msg", "payload": {"type": "token_count",
            "info": null, "rate_limits": {"limit_id": limit, "plan_type": "pro",
            "primary": {"used_percent": used, "window_minutes": 300, "resets_at": reset}}}})
        .to_string()
    }

    // Integration: The end of real files, which can start inside a record.
    #[test]
    fn codex_limits_come_from_the_end_of_a_session_file() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("rollout.jsonl");
        let read = |text: &str| -> Vec<(Option<String>, u64)> {
            std::fs::write(&path, text).unwrap();
            codex_newest(&path)
                .into_iter()
                .map(|limit| (limit.limit, limit.windows[0].used_basis_points))
                .collect()
        };
        let codex = |used| (Some("codex".to_owned()), used);
        let old = count("2026-12-25T01:00:00Z", "codex", 1.0);
        let new = count("2026-12-25T02:00:00Z", "codex", 42.5);
        let other = count("2026-12-25T01:30:00Z", "codex_other", 7.0);
        assert_eq!(
            read(&format!("{old}\n{other}\n{new}\n")),
            [codex(4250), (Some("codex_other".to_owned()), 700)]
        );
        // A copy of an old record, and a record that is still being written.
        assert_eq!(
            read(&format!("{new}\n{old}\n{}", &new[..90])),
            [codex(4250)]
        );
        // Text in a tool output isn't a record.
        let quoted = json!({"timestamp": "2026-12-25T03:00:00Z", "type": "response_item",
            "payload": {"type": "token_count", "rate_limits": {"limit_id": "x", "plan_type": "x"}}});
        assert_eq!(read(&format!("{new}\n{quoted}\n")), [codex(4250)]);
        assert_eq!(read(&format!("{quoted}\nnot JSON\n")), []);
        assert_eq!(read(""), []);
        // Only the end is read, and never half a record.
        let filler = format!("{}\n", "x".repeat(TAIL_BYTES as usize));
        assert_eq!(read(&format!("{old}\n{filler}{new}\n")), [codex(4250)]);
        assert_eq!(read(&format!("{old}\n{filler}")), []);
        let cut = format!("{old}\n{}\n", "x".repeat(TAIL_BYTES as usize - 20));
        assert_eq!(read(&cut), []);
        assert!(codex_newest(folder.path()).is_empty());
    }
    // Exhaustive: Each limit that omp records for these plans, and what isn't one.
    #[test]
    fn omp_limits_are_named_and_spending_is_left_out() {
        for (provider, id, window, expected) in [
            (
                "openai-codex",
                "openai-codex:primary",
                "5 hours",
                "openai-codex",
            ),
            (
                "openai-codex",
                "openai-codex:secondary",
                "7 days",
                "openai-codex",
            ),
            (
                "openai-codex",
                "openai-codex:spark:primary",
                "5 hours",
                "openai-codex.spark",
            ),
            ("openai-codex", "openai-codex:spend-cap", "Monthly", ""),
            ("openai-codex", "openai-codex:a b:primary", "5 hours", ""),
            ("anthropic", "anthropic:5h", "5 Hour", "anthropic"),
            ("anthropic", "anthropic:7d", "7 Day", "anthropic"),
            ("anthropic", "anthropic:7d:opus", "7 Day", "anthropic.opus"),
            ("anthropic", "anthropic:extra", "Extra usage", ""),
            (
                "cursor",
                "cursor:usd:individual-overall",
                "Monthly",
                "cursor",
            ),
            ("cursor", "cursor:usd:individual-plan", "Weekly", "cursor"),
            (
                "cursor",
                "cursor:usd:individual-auto",
                "Monthly",
                "cursor.auto",
            ),
            (
                "cursor",
                "cursor:usd:individual-api",
                "Monthly",
                "cursor.api",
            ),
            ("cursor", "cursor:usd:individual-api", "Prepaid credit", ""),
            ("cursor", "cursor:usd:individual-ondemand", "Monthly", ""),
            ("cursor", "cursor:requests:gpt-4", "Monthly", ""),
            ("google-ai-ultra", "monthly", "Monthly", "google-ai-ultra"),
            ("anthropic", "", "", ""),
        ] {
            let name = omp_limit(provider, 1, id, Some(window));
            assert_eq!(name.as_deref().unwrap_or_default(), expected, "{id}");
        }
        assert_eq!(
            omp_limit("anthropic", 2, "anthropic:7d:opus", None).unwrap(),
            "anthropic.account-2.opus"
        );
        assert_eq!(
            omp_limit(
                "anthropic",
                1,
                &format!("anthropic:7d:{}", "x".repeat(40)),
                None
            ),
            None
        );
    }

    // Exhaustive: Each form of a label, and what has no known length.
    #[test]
    fn omp_windows_are_as_long_as_their_label_says() {
        for (label, minutes) in [
            ("5 Hour", Some(300)),
            ("1 hour", Some(60)),
            ("5 hours", Some(300)),
            ("7 Day", Some(10_080)),
            ("30 days", Some(43_200)),
            ("Weekly", Some(10_080)),
            ("Monthly", Some(43_200)),
            ("Primary window", None),
            ("90 minutes", None),
            ("99999999999999999999 days", None),
            ("18446744073709551615 days", None),
            ("", None),
        ] {
            assert_eq!(omp_minutes(label), minutes, "{label}");
        }
    }

    const HOUR: i64 = 3_600_000;

    /// The name, the time, and the length and use of each window.
    type Read = (String, i64, Vec<(Option<u64>, u64)>);

    struct Omp {
        home: tempfile::TempDir,
        database: rusqlite::Connection,
    }

    impl Omp {
        fn new() -> Self {
            let home = tempfile::tempdir().unwrap();
            let folder = home.path().join(".omp/agent");
            std::fs::create_dir_all(&folder).unwrap();
            let database = rusqlite::Connection::open(folder.join("agent.db")).unwrap();
            database
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                    CREATE TABLE auth_credentials (data TEXT);
                    CREATE TABLE usage_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT, recorded_at INTEGER NOT NULL,
                        provider TEXT NOT NULL, account_key TEXT NOT NULL, email TEXT,
                        account_id TEXT, limit_id TEXT NOT NULL, label TEXT NOT NULL,
                        window_label TEXT, used_fraction REAL, status TEXT, resets_at INTEGER);
                    CREATE INDEX idx_usage_history_series
                        ON usage_history(provider, account_key, limit_id, recorded_at);",
                )
                .unwrap();
            Self { home, database }
        }

        /// The end of each window is a day after the record.
        fn record(
            &self,
            time: i64,
            account: &str,
            id: &str,
            label: &str,
            used: impl rusqlite::ToSql,
        ) {
            let (provider, _) = id.split_once(':').unwrap();
            self.database
                .execute(
                    "INSERT INTO usage_history (recorded_at, provider, account_key, limit_id,
                        label, window_label, used_fraction, resets_at)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?1 + 86400123)",
                    rusqlite::params![time, provider, account, id, label, used],
                )
                .unwrap();
        }

        fn read(&self, since: i64) -> Vec<Read> {
            let since = DateTime::from_timestamp_millis(since).unwrap();
            omp(self.home.path(), since)
                .into_iter()
                .map(|limit| {
                    let windows = limit.windows.iter();
                    (
                        limit.limit.unwrap(),
                        limit.recorded_at.timestamp_millis(),
                        windows
                            .map(|window| (window.window_minutes, window.used_basis_points))
                            .collect(),
                    )
                })
                .collect()
        }
    }

    // Integration: Real databases, while omp has them open and after it closed them.
    #[test]
    fn omp_limits_come_from_the_newest_report_of_each_account_in_use() {
        let omp = Omp::new();
        let day = at("2026-12-25T00:00:00Z").timestamp_millis();
        let limit = |name: &str, time: i64, windows: &[(Option<u64>, u64)]| {
            (name.to_owned(), time, windows.to_vec())
        };
        assert_eq!(omp.read(0), []);
        for (time, used) in [(day, 0.1), (day + HOUR, 0.42)] {
            omp.record(time, "a", "anthropic:5h", "5 Hour", used);
            omp.record(time, "a", "anthropic:7d", "7 Day", used / 2.0);
        }
        let first = limit(
            "anthropic",
            day + HOUR,
            &[(Some(300), 4200), (Some(10_080), 2100)],
        );
        assert_eq!(omp.read(0), std::slice::from_ref(&first));
        assert_eq!(omp.read(day + HOUR), std::slice::from_ref(&first));
        assert_eq!(omp.read(day + HOUR + 1), []);

        // The second of two values isn't written yet, so the one before it counts.
        let next = day + HOUR + 300_000;
        omp.record(next, "a", "anthropic:5h", "5 Hour", 0.5);
        let half = limit(
            "anthropic",
            next,
            &[(Some(300), 5000), (Some(10_080), 2100)],
        );
        assert_eq!(omp.read(0), [half]);
        omp.record(next, "a", "anthropic:7d", "7 Day", 0.3);
        let whole = limit(
            "anthropic",
            next,
            &[(Some(300), 5000), (Some(10_080), 3000)],
        );
        assert_eq!(omp.read(0), std::slice::from_ref(&whole));

        // Another account in use gets its own number. Another provider starts at one.
        omp.record(next + 1, "b", "anthropic:5h", "5 Hour", 1.2);
        omp.record(next, "b", "openai-codex:primary", "5 hours", 0.999_99);
        let second = limit("anthropic.account-2", next + 1, &[(Some(300), 12_000)]);
        let codex = limit("openai-codex", next, &[(Some(300), 9_999)]);
        assert_eq!(omp.read(0), [whole, codex.clone(), second]);
        // An account that is no longer in use gives its number away.
        let later = next + 2 * HOUR;
        omp.record(later, "b", "anthropic:5h", "5 Hour", 0.0);
        let only = limit("anthropic", later, &[(Some(300), 0)]);
        assert_eq!(omp.read(0), [only.clone(), codex.clone()]);

        // A time in the future, from a clock that was wrong.
        let now = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
        omp.record(now + HOUR, "c", "anthropic:5h", "5 Hour", 0.9);
        assert_eq!(omp.read(0), [only.clone(), codex.clone()]);

        // Unknown and impossible values, and other providers.
        omp.record(
            later,
            "b",
            "openai-codex:primary",
            "5 hours",
            Option::<f64>::None,
        );
        omp.record(later, "b", "openai-codex:secondary", "7 days", -0.1);
        omp.record(later, "b", "openai-codex:spark:primary", "5 hours", "much");
        omp.record(later, "b", "openai-codex:spend-cap", "Monthly", 0.5);
        omp.record(later, "b", "other:monthly", "Monthly", 0.5);
        assert_eq!(omp.read(0), std::slice::from_ref(&only));

        let Omp { home, database } = omp;
        database.close().unwrap();
        let folder = home.path().join(".omp/agent");
        let files = || {
            let mut names: Vec<_> = std::fs::read_dir(&folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        assert_eq!(files(), ["agent.db"]);
        let database = rusqlite::Connection::open_in_memory().unwrap();
        let omp = Omp { home, database };
        assert_eq!(omp.read(0), [only]);
        // Reading leaves nothing behind.
        assert_eq!(files(), ["agent.db"]);

        std::fs::write(folder.join("agent.db"), "not a database").unwrap();
        assert_eq!(omp.read(0), []);
        std::fs::remove_file(folder.join("agent.db")).unwrap();
        assert_eq!(omp.read(0), []);
        assert!(files().is_empty());
    }

    // Regression: One account was shown as two after its key changed or after
    // another login.
    #[test]
    fn omp_accounts_that_replaced_another_are_not_a_second_one() {
        const MINUTE: i64 = 60_000;
        for (old, new, minutes, names) in [
            ("oauth|account:a", "oauth|account:a|email:b", 1, 2),
            ("oauth|account:a", "oauth|account:a|email:b", 2, 1),
            ("oauth|account:a", "oauth|account:ab", 2, 2),
            ("oauth|account:a", "oauth|account:b", 10, 2),
            ("oauth|account:a", "oauth|account:b", 11, 1),
        ] {
            let omp = Omp::new();
            omp.record(0, old, "anthropic:5h", "5 Hour", 0.9);
            omp.record(minutes * MINUTE, new, "anthropic:5h", "5 Hour", 0.95);
            let limits = omp.read(0);
            assert_eq!(limits.len(), names, "{old} {new} {minutes}");
            assert_eq!(limits[names - 1].2, [(Some(300), 9_500)]);
        }
    }

    // Regression: A long history gave no limits, and a number must not depend on
    // how much of it is read.
    #[test]
    fn omp_accounts_keep_their_number_in_a_long_history() {
        let omp = Omp::new();
        let report = |time: i64| {
            omp.record(time, "a", "anthropic:5h", "5 Hour", 0.1);
            omp.record(time, "b", "anthropic:5h", "5 Hour", 0.2);
        };
        report(0);
        omp.database
            .execute_batch(
                "WITH RECURSIVE row(number) AS (
                    SELECT 2 UNION ALL SELECT number + 1 FROM row WHERE number < 300000)
                INSERT INTO usage_history (recorded_at, provider, account_key, limit_id, label)
                SELECT number * 1000, 'anthropic', iif(number % 2, 'a', 'b'), 'anthropic:7d', ''
                FROM row;",
            )
            .unwrap();
        for hour in [100, 101] {
            report(hour * HOUR);
            omp.record(hour * HOUR, "b", "anthropic:7d:opus", "7 Day", 0.3);
            let limits = omp.read(0);
            let used: Vec<_> = limits
                .iter()
                .map(|(name, _, windows)| (name.as_str(), windows[0].1))
                .collect();
            assert_eq!(
                used,
                [
                    ("anthropic", 1_000),
                    ("anthropic.account-2", 2_000),
                    ("anthropic.account-2.opus", 3_000)
                ]
            );
        }
    }

    #[cfg(unix)]
    // Integration: The agent's folder can be a link, but not to another home.
    #[test]
    fn omp_limits_of_another_home_are_not_read() {
        let omp = Omp::new();
        omp.record(HOUR, "a", "anthropic:5h", "5 Hour", 0.1);
        let other = tempfile::tempdir().unwrap();
        let link = other.path().join(".omp");
        std::os::unix::fs::symlink(omp.home.path().join(".omp"), &link).unwrap();
        let epoch = DateTime::<Utc>::UNIX_EPOCH;
        assert_eq!(super::omp(omp.home.path(), epoch).len(), 1);
        assert_eq!(super::omp(other.path(), epoch), []);
    }
}
