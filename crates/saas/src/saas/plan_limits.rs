//! Shows a person on their own Home how much of their agent's plan is used.
//!
//! Only the used share, the length and the end of each plan window leave this
//! machine, with the plan's name if the agent records one. A report is never
//! worth a wait or a message: whatever goes wrong, the next one tries again.
use super::{
    CollectTarget, Connection, HistoryCoverage, collect_jsonl_paths, conversations,
    http_with_timeout, live_usage, unix_now_secs,
};
use chrono::{DateTime, Datelike, SecondsFormat, Utc};
use engine::{
    agent::Agent,
    plan_limits::{
        LIMITS_MAX, StateFile, codex_newest, create_private_folder, folder, keep_newest, omp,
        record_claude,
    },
    report::{LimitWindow, PlanLimit, Source},
    scope::Scope,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

/// The agents that report plan limits.
pub const AGENTS: [Agent; 3] = [Agent::Codex, Agent::Claude, Agent::Omp];

/// Whether hooks and status lines can report. A process that they start on
/// Windows would keep the pipes of the agent open, and the agent could wait for
/// them. An import still sends the limits of Codex and omp there.
pub const LIVE: bool = cfg!(unix);

/// How long a live report can keep a finished hook or a status line. Tests need
/// each report, also on a busy machine, so a debug build waits longer.
const PATIENCE: Duration = Duration::from_millis(if cfg!(debug_assertions) { 3_000 } else { 100 });
/// Live reports of one agent are at least this far apart.
const INTERVAL_SECONDS: u64 = 60;
/// An unchanged limit is sent again after this, because Home says from when the
/// report is and shows one from an hour ago as old.
const REFRESH: chrono::Duration = chrono::Duration::minutes(30);
/// How long after a failed response omp can take to record its limits.
const OMP_WAIT: Duration = Duration::from_secs(10);
/// omp asks for its limits every few minutes, so older ones are not from now.
const OMP_AGE_MAX: chrono::Duration = chrono::Duration::days(1);
/// A separate process waits for a live report, so an agent never does.
const LIVE_TIMEOUT: Duration = Duration::from_secs(5);
/// The import itself waits for this one.
const IMPORT_TIMEOUT: Duration = Duration::from_secs(3);
/// The newest limits are in one of the last sessions.
const IMPORT_FILES: usize = 20;
const HEADER_BYTES_MAX: u64 = 1 << 20;
const REPORT_BYTES_MAX: u64 = 16 * 1024;
/// The server takes this many limits at once.
const REPORT_LIMITS_MAX: usize = 8;
const WINDOWS_MAX: usize = 4;

/// The server refuses a record from further in the future, in case a clock is off.
const CLOCK_SKEW_MAX: chrono::Duration = chrono::Duration::minutes(5);

/// What the server last accepted from this machine.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Reported {
    tried_at: u64,
    sent_at: Option<DateTime<Utc>>,
    sent: Vec<PlanLimit>,
    /// What the last live reports had, also if the server refused them.
    tried: Vec<PlanLimit>,
    /// The server doesn't know whose key it is.
    no_owner: bool,
}

/// How the reports of an agent went so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    NotConnected,
    NothingYet,
    Sent(DateTime<Utc>),
    /// Only a key from a sign-in belongs to a person, so there is no Home to show
    /// the limits on.
    NeedsSignIn,
}

fn state_file(home: &Path, agent: Agent) -> PathBuf {
    folder(home).join(format!("{}.json", agent.name()))
}

fn switch_file(home: &Path) -> PathBuf {
    folder(home).join("off")
}

/// Whether plan limits of connected agents are sent. They are unless the person
/// turned it off.
pub fn enabled(home: &Path) -> bool {
    !switch_file(home).exists()
}

pub fn set_enabled(home: &Path, enabled: bool) -> Result<(), String> {
    let path = switch_file(home);
    if enabled {
        return match fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("turn on plan limits: {error}"))
            }
            _ => Ok(()),
        };
    }
    create_private_folder(&folder(home)).ok_or("cannot create the plan limits folder")?;
    fs::write(path, b"").map_err(|error| format!("turn off plan limits: {error}"))
}

pub fn delivery(home: &Path, agent: Agent) -> Delivery {
    if !Connection::saved(home, agent.name()) {
        return Delivery::NotConnected;
    }
    let state = reported(home, agent);
    match (state.no_owner, state.sent_at) {
        (true, _) => Delivery::NeedsSignIn,
        (false, Some(at)) => Delivery::Sent(at),
        _ => Delivery::NothingYet,
    }
}

fn reported(home: &Path, agent: Agent) -> Reported {
    let path = state_file(home, agent);
    let state = path
        .is_file()
        .then(|| StateFile::<Reported>::open(&path))
        .flatten();
    state.map_or_else(Reported::default, |mut state| {
        std::mem::take(&mut state.value)
    })
}

/// Limits that an agent recorded and the server doesn't have.
pub struct Unsent {
    pub recorded_at: DateTime<Utc>,
    /// A hook has tried to send something since then.
    pub tried: bool,
    /// Working hooks would have sent them by now. omp also records limits while
    /// it waits for its user, so there this is only a guess.
    pub overdue: bool,
}

/// Compares what an agent recorded itself with what was sent.
pub fn unsent(home: &Path, agent: Agent) -> Option<Unsent> {
    let state = reported(home, agent);
    let last = state.sent.iter().map(|sent| sent.recorded_at).max();
    let since = last.unwrap_or_default();
    let since = match agent {
        Agent::Omp => since.max(omp_since()),
        _ => since,
    };
    let newest = newest(home, agent, &Scope::User, since.into())?
        .into_iter()
        .filter(|limit| acceptable(limit) && !state.sent.iter().any(|sent| covers(sent, limit)))
        .map(|limit| limit.recorded_at)
        .max()?;
    Some(Unsent {
        recorded_at: newest,
        tried: i64::try_from(state.tried_at).is_ok_and(|at| at > 0 && at >= newest.timestamp()),
        overdue: last.is_none_or(|last| newest - last >= REFRESH),
    })
}

/// Another account has not received anything yet.
pub(super) fn forget(home: &Path, agent: Agent) {
    let _ = fs::remove_file(state_file(home, agent));
}

/// Reports what Codex wrote to the session file of a finished hook call.
pub fn after_hook(home: &Path, event: Vec<u8>) {
    #[derive(Deserialize)]
    struct Event {
        #[serde(default)]
        hook_event_name: String,
        transcript_path: PathBuf,
    }
    let home = home.to_owned();
    within_patience(move || {
        let event: Event = serde_json::from_slice(&event).ok()?;
        let last = event.hook_event_name == "SessionEnd";
        offer(&home, Agent::Codex, last, || {
            let file = event.transcript_path.canonicalize().ok()?;
            let (_, path) = live_usage::as_listed(&home, Agent::Codex, &file)?;
            // The last record is the newest one.
            codex_newest(&path)
                .into_iter()
                .next()
                .map(|limit| vec![limit])
        })
    });
}

/// Reports what omp recorded, once it has a response. This runs in a process that
/// omp doesn't wait for, and any response can be the last one. `found` says that
/// the response has usage. One without can mean that a limit was reached. Then omp
/// asks for its limits again, which takes it some seconds.
pub fn after_response(home: &Path, started: Instant, found: bool) {
    if !found && LIVE && Connection::saved(home, Agent::Omp.name()) && enabled(home) {
        std::thread::sleep(OMP_WAIT.saturating_sub(started.elapsed()));
    }
    offer(home, Agent::Omp, true, || Some(omp(home, omp_since())));
}

fn omp_since() -> DateTime<Utc> {
    DateTime::<Utc>::from(SystemTime::now()) - OMP_AGE_MAX
}

/// Keeps and reports what Claude Code handed to its status line command.
pub fn after_status(home: &Path, status: Value) {
    let home = home.to_owned();
    within_patience(move || {
        let limit = record_claude(&home, &status, SystemTime::now().into())?;
        offer(&home, Agent::Claude, false, || Some(vec![limit]))
    });
}

/// The process ends or becomes another program after this, and with it the
/// thread. So not even a stuck disk can hold up an agent.
fn within_patience(work: impl FnOnce() -> Option<()> + Send + 'static) {
    let (done, finished) = std::sync::mpsc::channel();
    let started = std::thread::Builder::new().spawn(move || {
        work();
        let _ = done.send(());
    });
    if started.is_ok() {
        let _ = finished.recv_timeout(PATIENCE);
    }
}

/// `last` says that nothing may come after this. Then a limit that was just reached
/// can't wait for the next report.
fn offer(
    home: &Path,
    agent: Agent,
    last: bool,
    find: impl FnOnce() -> Option<Vec<PlanLimit>>,
) -> Option<()> {
    if !LIVE || !Connection::saved(home, agent.name()) || !enabled(home) {
        return None;
    }
    let mut state = StateFile::<Reported>::open(&state_file(home, agent))?;
    let now = unix_now_secs();
    let age = now.checked_sub(state.value.tried_at);
    let early = age.is_some_and(|age| age < INTERVAL_SECONDS);
    if early && !last {
        return None;
    }
    let mut limits = find()?;
    let Reported { sent, tried, .. } = &state.value;
    limits.retain(|limit| {
        acceptable(limit)
            && match early {
                true => newly_reached(sent.iter().chain(tried), limit),
                false => !sent.iter().any(|sent| covers(sent, limit)),
            }
    });
    if limits.is_empty() {
        return None;
    }
    state.value.tried_at = now;
    keep(&mut state.value.tried, &limits);
    state.save()?;
    send_detached(home, agent, &limits)
}

/// The server refuses a whole report for one value that it can't use, so a limit
/// with such a value is left out.
fn acceptable(limit: &PlanLimit) -> bool {
    let year = |at: DateTime<Utc>| (1970..=9999).contains(&at.year());
    let now = DateTime::<Utc>::from(SystemTime::now());
    year(limit.recorded_at)
        && limit.recorded_at <= now + CLOCK_SKEW_MAX
        && limit.windows.iter().all(|window| {
            window
                .window_minutes
                .is_none_or(|minutes| (1..=i32::MAX as u64).contains(&minutes))
                && window.resets_at.is_none_or(year)
        })
}

/// Whether a limit says the same as the sent one, and not much later.
fn covers(sent: &PlanLimit, limit: &PlanLimit) -> bool {
    let same = |(known, window): (&LimitWindow, &LimitWindow)| {
        known.used_basis_points == window.used_basis_points && same_window(known, window)
    };
    (&sent.limit, &sent.plan) == (&limit.limit, &limit.plan)
        && sent.windows.len() == limit.windows.len()
        && sent.windows.iter().zip(&limit.windows).all(same)
        && limit.recorded_at < sent.recorded_at + REFRESH
}

/// A provider can give the time until the reset, and then the reset itself moves
/// by some seconds with each answer.
fn same_window(known: &LimitWindow, window: &LimitWindow) -> bool {
    known.window_minutes == window.window_minutes
        && match (known.resets_at, window.resets_at) {
            (Some(known), Some(reset)) => (known - reset).abs() < chrono::Duration::minutes(1),
            (known, reset) => known == reset,
        }
}

/// Whether a window is used up that isn't in any known state of the limit.
fn newly_reached<'a>(known: impl Iterator<Item = &'a PlanLimit>, limit: &PlanLimit) -> bool {
    let reached = |window: &&LimitWindow| window.used_basis_points >= 10_000;
    let known: Vec<_> = known
        .filter(|known| known.limit == limit.limit)
        .flat_map(|known| known.windows.iter().filter(reached))
        .collect();
    let mut windows = limit.windows.iter().filter(reached);
    windows.any(|window| !known.iter().any(|known| same_window(known, window)))
}

/// Puts the new state of each limit first, and leaves the other limits.
fn keep(known: &mut Vec<PlanLimit>, limits: &[PlanLimit]) {
    known.retain(|known| !limits.iter().any(|limit| limit.limit == known.limit));
    known.splice(0..0, limits.iter().cloned());
    known.truncate(LIMITS_MAX);
}

/// Starts a process that outlives this one, in a group of its own so that an
/// agent which stops its hook doesn't stop the report.
#[cfg(unix)]
fn send_detached(home: &Path, agent: Agent, limits: &[PlanLimit]) -> Option<()> {
    use std::{
        io::Write,
        os::unix::process::CommandExt,
        process::{Command, Stdio},
    };
    let mut child = Command::new(std::env::current_exe().ok()?)
        .args(["plan-limits", "send", "--agent", agent.name(), "--home"])
        .arg(home)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .ok()?;
    // Far less than a pipe holds, so this never waits for the reader.
    let limits = serde_json::to_vec(limits).ok()?;
    child.stdin.take()?.write_all(&limits).ok()
}

#[cfg(not(unix))]
fn send_detached(_: &Path, _: Agent, _: &[PlanLimit]) -> Option<()> {
    None
}

/// The work of the separate process.
pub fn send(home: &Path, agent: Agent, input: impl Read) -> Option<()> {
    let mut bytes = Vec::new();
    input.take(REPORT_BYTES_MAX).read_to_end(&mut bytes).ok()?;
    let limits: Vec<PlanLimit> = serde_json::from_slice(&bytes).ok()?;
    if !enabled(home) {
        return None;
    }
    let conn = Connection::load(home, agent).ok()??;
    deliver(home, &conn, agent, limits, LIVE_TIMEOUT)
}

/// Reports the newest limits that the agent recorded in the time of an import.
pub(super) fn after_import(
    home: &Path,
    conn: &Connection,
    agent: Agent,
    scope: &Scope,
    since: SystemTime,
) {
    if enabled(home)
        && let Some(limits) = newest(home, agent, scope, since)
    {
        deliver(home, conn, agent, limits, IMPORT_TIMEOUT);
    }
}

/// `None` for an agent that doesn't record limits itself. Those of omp don't say
/// where they are from, so they are the same for each scope.
fn newest(home: &Path, agent: Agent, scope: &Scope, since: SystemTime) -> Option<Vec<PlanLimit>> {
    match agent {
        Agent::Codex => newest_codex(home, scope, since),
        Agent::Omp => Some(omp(home, since.into())),
        _ => None,
    }
}

fn newest_codex(home: &Path, scope: &Scope, since: SystemTime) -> Option<Vec<PlanLimit>> {
    let (mut paths, mut unused) = (Vec::new(), HistoryCoverage::default());
    for (root, _) in live_usage::session_roots(home, Agent::Codex)? {
        let target = CollectTarget::Builtin(Agent::Codex);
        collect_jsonl_paths(&root, target, 0, &mut paths, &mut unused);
    }
    // Codex compresses only sessions that ended long ago.
    let mut files: Vec<_> = paths
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "jsonl")
        })
        .filter_map(|path| Some((conversations::modified(&path)?, path)))
        .filter(|(modified, _)| *modified >= since)
        .collect();
    files.sort_by(|a, b| b.cmp(a));
    let mut newest = Vec::new();
    for (_, path) in files
        .into_iter()
        .filter(|(_, path)| in_scope(path, scope))
        .take(IMPORT_FILES)
    {
        for limit in codex_newest(&path) {
            if limit.recorded_at >= DateTime::<Utc>::from(since) {
                keep_newest(&mut newest, limit);
            }
        }
    }
    Some(newest)
}

fn in_scope(path: &Path, scope: &Scope) -> bool {
    if *scope == Scope::User {
        return true;
    }
    let header = || {
        let mut line = Vec::new();
        let file = fs::File::open(path).ok()?.take(HEADER_BYTES_MAX);
        BufReader::new(file).read_until(b'\n', &mut line).ok()?;
        scope.includes_session(&line, Source::Codex).ok()?
    };
    header() == Some(true)
}

fn deliver(
    home: &Path,
    conn: &Connection,
    agent: Agent,
    mut limits: Vec<PlanLimit>,
    timeout: Duration,
) -> Option<()> {
    limits.retain(acceptable);
    limits.sort_by_key(|limit| std::cmp::Reverse(limit.recorded_at));
    limits.truncate(LIMITS_MAX);
    for limits in limits.chunks(REPORT_LIMITS_MAX) {
        post(home, conn, agent, limits, timeout)?;
    }
    Some(())
}

/// `None` if the server didn't keep the limits.
fn post(
    home: &Path,
    conn: &Connection,
    agent: Agent,
    limits: &[PlanLimit],
    timeout: Duration,
) -> Option<()> {
    let body = serde_json::to_vec(&body(agent, limits)).ok()?;
    let response = http_with_timeout(timeout)
        .post(&conn.plan_limits_url())
        .header("Content-Type", "application/json")
        .header("Authorization", &format!("Bearer {}", conn.api_key))
        .send(body)
        .ok()?;
    let mut state = StateFile::<Reported>::open(&state_file(home, agent))?;
    let reported = &mut state.value;
    reported.tried_at = unix_now_secs();
    reported.no_owner = response.status().as_u16() == 403;
    // An older server answers 404. Anything but 204 means that nothing was kept.
    if response.status().as_u16() != 204 {
        let _ = state.save();
        return None;
    }
    reported.sent_at = Some(SystemTime::now().into());
    keep(&mut reported.sent, limits);
    state.save()
}

fn body(agent: Agent, limits: &[PlanLimit]) -> Value {
    // The server keeps the newest record, and two can be from the same second.
    let time = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::AutoSi, true);
    let window = |window: &LimitWindow| {
        // A whole number stays one, as in `12` and not `12.0`.
        let used = match (window.used_basis_points, window.used_basis_points % 100) {
            (points, 0) => json!(points / 100),
            (points, _) => json!(points as f64 / 100.0),
        };
        json!({
            "window_minutes": window.window_minutes,
            "used_percent": used,
            "resets_at": window.resets_at.map(time),
        })
    };
    let limit = |limit: &PlanLimit| {
        json!({
            "limit": limit.limit,
            "plan": limit.plan,
            "recorded_at": time(limit.recorded_at),
            "windows": limit.windows.iter().take(WINDOWS_MAX).map(window).collect::<Vec<_>>(),
        })
    };
    json!({
        "agent": agent.name(),
        "limits": limits.iter().map(limit).collect::<Vec<_>>(),
    })
}
