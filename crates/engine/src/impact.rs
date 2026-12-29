//! Scope-local observed rates. These comparisons do not estimate causal effects.
use crate::comparison::{COMPARE_DAYS, Comparison, Measure, Reason, Window, compare};
use crate::history::History;
use crate::report::{Report, Source};
use crate::scope::{Scope, scope_key};
use crate::taxonomy::Recommendation;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const ERROR: &str = "cannot read or update local recommendation tracking";
const SNAPSHOT_BYTES_MAX: usize = 262_144;
/// Goes up when the same sessions can give another count. Stored numbers without
/// it are from before the words that explain a call to a person were left out.
///
/// Rule 2 counts a run of failures also across a line that can't be read or has no
/// date, and across a copied request. A scan with such lines is incomplete and never
/// compared. A copied request between failures of the same call is rare, so numbers
/// of rules 1 and 2 are still compared.
const COUNT_RULE: u32 = 2;
/// Numbers from this rule on compare with each other.
const COMPARED_RULE: u32 = 1;
/// The suggestions that compare calls with each other, which the changes affect.
const RECOUNTED: [&str; 6] = [
    "unchanged-retries",
    "context-repeated-read",
    "context-repeated-search",
    "recovery-tests",
    "recovery-build",
    "recovery-shell-retries",
];

/// One agent's complete scan observations, including sessions with no matches
/// and pattern counts below the recommendation's two-session display threshold.
pub struct Sample {
    pub matched_sessions: Option<BTreeMap<String, u32>>,
    pub source: Source,
    /// Whether the scan could read and judge everything of this agent. The files
    /// of another agent don't change it.
    pub complete: bool,
    pub sessions: u32,
    pub matches: BTreeMap<String, u64>,
}

impl Sample {
    /// Adds the agents that were scanned but had no session in the window, and
    /// says of each whether its scan was complete.
    pub(crate) fn of_covered(
        mut samples: Vec<Self>,
        covered: &BTreeMap<Source, bool>,
    ) -> Vec<Self> {
        for (&source, &complete) in covered {
            match samples.iter_mut().find(|sample| sample.source == source) {
                Some(sample) => sample.complete = complete,
                None => samples.push(Self {
                    matched_sessions: Some(BTreeMap::new()),
                    source,
                    complete,
                    sessions: 0,
                    matches: BTreeMap::new(),
                }),
            }
        }
        samples
    }
}

#[derive(Serialize, Deserialize)]
struct AgentSample {
    #[serde(default)]
    matched_sessions: Option<BTreeMap<String, u32>>,
    sessions: u32,
    matches: BTreeMap<String, u64>,
    /// `None` in a snapshot from before each agent had its own.
    #[serde(default)]
    complete: Option<bool>,
    /// The [`COUNT_RULE`] of the version that counted.
    #[serde(default)]
    rule: u32,
}

/// The last scan of a scope.
#[derive(Serialize, Deserialize)]
struct Snapshot {
    #[serde(default)]
    follow_up: BTreeMap<String, FollowUp>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    /// Whether every agent on this computer was scanned completely.
    complete: bool,
    agents: BTreeMap<String, AgentSample>,
    /// What an earlier scan saw of the agents that the last one left out.
    /// Versions without this field ignore it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    earlier: BTreeMap<String, Earlier>,
}

/// The numbers of one agent with the dates of the scan that counted them.
#[derive(Serialize, Deserialize)]
struct Earlier {
    #[serde(default)]
    follow_up: BTreeMap<String, FollowUp>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    sample: AgentSample,
}

/// What the last scan of one agent saw, with its own dates.
struct Seen<'a> {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    complete: bool,
    follow_up: &'a BTreeMap<String, FollowUp>,
    /// `None` when the scan found no session of the agent.
    sample: Option<&'a AgentSample>,
}

impl Snapshot {
    /// `None` when no known scan looked at this agent.
    fn seen(&self, agent: &str) -> Option<Seen<'_>> {
        let sample = self.agents.get(agent);
        if sample.is_none()
            && let Some(earlier) = self.earlier.get(agent)
        {
            return Some(Seen {
                start: earlier.start,
                end: earlier.end,
                complete: earlier.sample.complete == Some(true),
                follow_up: &earlier.follow_up,
                sample: Some(&earlier.sample),
            });
        }
        // A complete scan leaves out only agents that aren't on this computer.
        let complete = sample
            .and_then(|sample| sample.complete)
            .unwrap_or(self.complete);
        (sample.is_some() || complete).then_some(Seen {
            start: self.start,
            end: self.end,
            complete,
            follow_up: &self.follow_up,
            sample,
        })
    }

    /// Keeps the numbers of an earlier scan for the agents that this one left out, or
    /// that an older version counted here.
    fn keep_earlier(&mut self, last: Self) {
        let mut known = last.earlier;
        for (agent, mut sample) in last.agents {
            sample.complete = Some(sample.complete.unwrap_or(last.complete));
            let follow_up = last
                .follow_up
                .iter()
                .filter(|(id, _)| id.split('-').next() == Some(&agent))
                .map(|(id, &row)| (id.clone(), row))
                .collect();
            let row = Earlier {
                follow_up,
                start: last.start,
                end: last.end,
                sample,
            };
            known.insert(agent, row);
        }
        for (agent, row) in known {
            let is_kept = if let Some(have) = self.agents.get(&agent) {
                row.is_recount_of(self.end, have.rule)
            } else if let Some(have) = self.earlier.get(&agent) {
                row.is_recount_of(have.end, have.sample.rule)
                    || (row.end >= have.end && !have.is_recount_of(row.end, row.sample.rule))
            } else {
                // A complete scan looked at every agent, so an older number adds nothing.
                !self.complete
            };
            if is_kept {
                self.agents.remove(&agent);
                self.earlier.insert(agent, row);
            }
        }
    }
}

impl Earlier {
    /// Whether a newer version counted this for about the same time as numbers with
    /// this end and rule. After an update, that happens in a scan with a fixed end
    /// just before the end of the last one.
    fn is_recount_of(&self, end: DateTime<Utc>, rule: u32) -> bool {
        self.sample.rule > rule && end - self.end <= Duration::days(1)
    }
}

/// Counts are rebuilt from this scan, never added to a prior snapshot.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct FollowUp {
    pub started: DateTime<Utc>,
    pub sessions: u32,
    pub matched_sessions: u32,
    pub matches: u64,
}

#[derive(Serialize, Deserialize)]
struct Baseline {
    #[serde(default)]
    matched_sessions: Option<u32>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    sessions: u32,
    matches: u64,
    /// The [`COUNT_RULE`] of the version that counted.
    #[serde(default)]
    rule: u32,
}

/// Called once after a scan commits, before recommendation reconciliation.
/// An older scan cannot replace the latest numbers of an agent. A sample replaces only the numbers
/// of its own agent. A partial one invalidates the comparison of that agent rather
/// than reusing earlier complete evidence. `complete` is for the whole scan.
pub fn record(
    history: &mut History,
    scope: &Scope,
    report: &Report,
    samples: &[Sample],
    follow_up: BTreeMap<String, FollowUp>,
    complete: bool,
) -> Result<(), String> {
    if report
        .window_end_exclusive
        .signed_duration_since(report.window_start)
        != Duration::days(30)
        || samples.len() > crate::report::AGENT_COUNT
    {
        return Err(ERROR.into());
    }
    let coverage = &report.coverage;
    let mut snapshot = Snapshot {
        follow_up,
        start: report.window_start,
        end: report.window_end_exclusive,
        complete: complete && !coverage.has_read_gaps(),
        agents: BTreeMap::new(),
        earlier: BTreeMap::new(),
    };
    for sample in samples {
        let agent = sample.source.identity().0;
        if sample.matches.len() > 256 {
            return Err(ERROR.into());
        }
        for (id, count) in &sample.matches {
            check_id(id)?;
            if id.split('-').next() != Some(agent)
                || *count > i64::MAX as u64
                || (*count > 0 && sample.sessions == 0)
            {
                return Err(ERROR.into());
            }
        }
        if snapshot
            .agents
            .insert(
                agent.into(),
                AgentSample {
                    matched_sessions: sample.matched_sessions.clone(),
                    sessions: sample.sessions,
                    matches: sample.matches.clone(),
                    complete: Some(sample.complete),
                    rule: COUNT_RULE,
                },
            )
            .is_some()
        {
            return Err(ERROR.into());
        }
    }
    // Another scan must not store its numbers between the read and the write.
    let transaction = history
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ERROR)?;
    initialize(&transaction)?;
    // A row that can't be read has nothing to keep.
    if let Ok(Some(mut last)) = self::snapshot(&transaction, scope) {
        // A scan that ends later can be stored first.
        if last.end > snapshot.end {
            std::mem::swap(&mut last, &mut snapshot);
        }
        snapshot.keep_earlier(last);
    }
    let serialized = serde_json::to_string(&snapshot).map_err(|_| ERROR)?;
    if serialized.len() > SNAPSHOT_BYTES_MAX {
        return Err(ERROR.into());
    }
    transaction.execute(
        "INSERT INTO recommendation_observations VALUES(?,?,?,?) ON CONFLICT(scope) DO UPDATE SET
         seconds=excluded.seconds,nanos=excluded.nanos,snapshot=excluded.snapshot
         WHERE (excluded.seconds,excluded.nanos)>=(seconds,nanos)",
        params![scope_key(scope), snapshot.end.timestamp(), snapshot.end.timestamp_subsec_nanos(), serialized],
    ).map_err(|_| ERROR)?;
    transaction.commit().map_err(|_| ERROR.into())
}

/// Tracking starts now, not at the date of a potentially historical scan.
/// Tracking again after an undo starts a new time after the change. The first
/// baseline stays: a later one could include days with the change.
pub fn track(
    home: &Path,
    scope: &Scope,
    item: &Recommendation,
    end: DateTime<Utc>,
) -> Result<(), String> {
    track_at(home, scope, item, end, std::time::SystemTime::now().into())
}

pub fn track_at(
    home: &Path,
    scope: &Scope,
    item: &Recommendation,
    end: DateTime<Utc>,
    started: DateTime<Utc>,
) -> Result<(), String> {
    check_id(&item.id)?;
    if end > started || item.count > i64::MAX as u64 {
        return Err("cannot track a future scan or an oversized count".into());
    }
    let mut history = History::open(home)?;
    let last = snapshot(&history.connection, scope)?;
    let baseline = last
        .as_ref()
        .and_then(|last| last.seen(agent_of(&item.id)))
        // The last scan can have left this agent out. The baseline shows its own
        // dates, but numbers that are a whole window older say too little.
        .filter(|seen| {
            seen.complete && seen.end <= end && end - seen.end < Duration::days(COMPARE_DAYS)
        })
        .and_then(|seen| {
            let agent = seen.sample?;
            Some(Baseline {
                matched_sessions: agent
                    .matched_sessions
                    .as_ref()
                    .map(|counts| counts.get(&item.id).copied().unwrap_or(0)),
                start: seen.start,
                end: seen.end,
                sessions: agent.sessions,
                matches: agent.matches.get(&item.id).copied().unwrap_or(0),
                rule: agent.rule,
            })
        });
    let baseline_end = baseline.as_ref().map(|baseline| baseline.end);
    let baseline = baseline
        .map(|value| serde_json::to_string(&value))
        .transpose()
        .map_err(|_| ERROR)?;
    let transaction = history.connection.transaction().map_err(|_| ERROR)?;
    initialize(&transaction)?;
    let tracked_before: bool = transaction
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM recommendation_progress WHERE scope=? AND id=?)",
            params![scope_key(scope), item.id],
            |row| row.get(0),
        )
        .map_err(|_| ERROR)?;
    // Keep the original table and counts intact, including on legacy databases.
    // Legacy rows deliberately do not acquire a fabricated session denominator.
    let started_now = transaction
        .execute(
            "INSERT INTO recommendation_impact VALUES(?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET
             seconds=excluded.seconds,nanos=excluded.nanos
             WHERE EXISTS(SELECT 1 FROM recommendation_progress p
              WHERE p.scope=excluded.scope AND p.id=excluded.id AND p.active=0)",
            params![
                scope_key(scope),
                item.id,
                item.count as i64,
                started.timestamp(),
                started.timestamp_subsec_nanos()
            ],
        )
        .map_err(|_| ERROR)?;
    transaction.execute(
        "INSERT INTO recommendation_progress VALUES(?,?,?,1) ON CONFLICT(scope,id) DO UPDATE SET active=1",
        params![scope_key(scope), item.id, if started_now == 1 { baseline } else { None }],
    ).map_err(|_| ERROR)?;
    // Only with the first baseline, which is the one that stays.
    if started_now == 1
        && !tracked_before
        && let Some(end) = baseline_end
    {
        crate::side_check::keep_before(&transaction, scope, &item.id, end)?;
    }
    transaction.commit().map_err(|_| ERROR.into())
}

/// What the last scan of its agent saw of one suggestion. `sessions` counts the
/// sessions with a match and is unknown when the scan did not record it.
pub struct Observed {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub complete: bool,
    /// Whether the agent had any session in this time.
    pub has_sessions: bool,
    /// An earlier version counted, and it can have missed matches.
    pub is_outdated: bool,
    pub count: u64,
    pub sessions: Option<u32>,
}

/// Also has counts below the threshold for showing a suggestion. `None` when no
/// scan looked at the agent. The dates can be older than the last scan, if that
/// one left the agent out.
pub fn observed(history: &History, scope: &Scope, id: &str) -> Result<Option<Observed>, String> {
    let last = snapshot(&history.connection, scope)?;
    let seen = last.as_ref().and_then(|last| last.seen(agent_of(id)));
    Ok(seen.map(|seen| Observed {
        start: seen.start,
        end: seen.end,
        complete: seen.complete,
        is_outdated: (is_affected(id) || id.ends_with("-unchanged-retries"))
            && seen.sample.is_some_and(|sample| sample.rule != COUNT_RULE),
        has_sessions: seen.sample.is_some_and(|sample| sample.sessions > 0),
        count: seen
            .sample
            .map_or(0, |sample| sample.matches.get(id).copied().unwrap_or(0)),
        sessions: match seen.sample {
            None => Some(0),
            Some(sample) => sample
                .matched_sessions
                .as_ref()
                .map(|counts| counts.get(id).copied().unwrap_or(0)),
        },
    }))
}

/// When tracking of a suggestion last started, also after an undo.
pub fn started(
    history: &History,
    scope: &Scope,
    id: &str,
) -> Result<Option<DateTime<Utc>>, String> {
    if !table_exists(history, "recommendation_impact")? {
        return Ok(None);
    }
    let row: Option<(i64, u32)> = history
        .connection
        .query_row(
            "SELECT seconds,nanos FROM recommendation_impact WHERE scope=? AND id=?",
            params![scope_key(scope), id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| ERROR)?;
    Ok(row.and_then(|(seconds, nanos)| DateTime::from_timestamp(seconds, nanos)))
}

pub fn applied(history: &History, scope: &Scope) -> Result<BTreeSet<String>, String> {
    Ok(tracking(history, scope)?.into_keys().collect())
}

pub(crate) fn tracking(
    history: &History,
    scope: &Scope,
) -> Result<BTreeMap<String, DateTime<Utc>>, String> {
    if !table_exists(history, "recommendation_impact")? {
        return Ok(Default::default());
    }
    let progress = table_exists(history, "recommendation_progress")?;
    let sql = if progress {
        "SELECT i.id,i.seconds,i.nanos FROM recommendation_impact i LEFT JOIN recommendation_progress p USING(scope,id)
         WHERE i.scope=? AND COALESCE(p.active,1)=1 ORDER BY i.id LIMIT 256"
    } else {
        "SELECT id,seconds,nanos FROM recommendation_impact WHERE scope=? ORDER BY id LIMIT 256"
    };
    let mut query = history.connection.prepare(sql).map_err(|_| ERROR)?;
    let mut rows = query.query(params![scope_key(scope)]).map_err(|_| ERROR)?;
    let mut result = BTreeMap::new();
    while let Some(row) = rows.next().map_err(|_| ERROR)? {
        let id: String = row.get(0).map_err(|_| ERROR)?;
        let started = DateTime::from_timestamp(
            row.get(1).map_err(|_| ERROR)?,
            row.get(2).map_err(|_| ERROR)?,
        )
        .ok_or(ERROR)?;
        result.insert(id, started);
    }
    Ok(result)
}

/// The numbers before and after a tracked change, as the scan that ended at `end`
/// saw them. `None` while the suggestion is not tracked.
pub fn comparison(
    history: &History,
    scope: &Scope,
    id: &str,
    end: DateTime<Utc>,
) -> Result<Option<Comparison>, String> {
    check_id(id)?;
    let Some(&started) = tracking(history, scope)?.get(id) else {
        return Ok(None);
    };
    let before = match baseline(history, scope, id)? {
        Ok((before, _)) if before.end > started => return Err(ERROR.into()),
        Ok((_, rule)) if is_recounted(history, scope, id, rule)? => Err(Reason::CountedDifferently),
        before => before.map(|(before, _)| before),
    };
    let after = after(history, scope, id, started, end)?;
    let mut comparison = compare(Measure::Matches, started, end, before, after);
    let agent = agent_of(id);
    let agents: Vec<_> = Source::ALL
        .into_iter()
        .filter(|source| source.identity().0 == agent)
        .collect();
    // Without an agent there is no telling which sessions count.
    if !agents.is_empty() {
        comparison.add_side(&history.connection, scope, id, &agents);
    }
    Ok(Some(comparison))
}

/// Whether the last scan counted this suggestion in another way than `rule`.
fn is_recounted(history: &History, scope: &Scope, id: &str, rule: u32) -> Result<bool, String> {
    if !is_affected(id) {
        return Ok(false);
    }
    let last = snapshot(&history.connection, scope)?;
    let seen = last.as_ref().and_then(|last| last.seen(agent_of(id)));
    Ok(seen
        .and_then(|seen| seen.sample)
        .is_some_and(|sample| (sample.rule < COMPARED_RULE) != (rule < COMPARED_RULE)))
}

/// Whether versions with another rule can count this suggestion in another way.
fn is_affected(id: &str) -> bool {
    let kind = id.split_once('-').map_or("", |(_, kind)| kind);
    matches!(agent_of(id), "claude" | "codex" | "omp") && RECOUNTED.contains(&kind)
}

/// The numbers from before the change, with the rule that counted them.
fn baseline(
    history: &History,
    scope: &Scope,
    id: &str,
) -> Result<Result<(Window, u32), Reason>, String> {
    if !table_exists(history, "recommendation_progress")? {
        return Ok(Err(Reason::NoBaseline));
    }
    let stored: Option<String> = history
        .connection
        .query_row(
            "SELECT baseline FROM recommendation_progress WHERE scope=? AND id=?",
            params![scope_key(scope), id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ERROR)?
        .flatten();
    let Some(stored) = stored else {
        return Ok(Err(Reason::NoBaseline));
    };
    if stored.len() > 1024 {
        return Err(ERROR.into());
    }
    let stored: Baseline = serde_json::from_str(&stored).map_err(|_| ERROR)?;
    if stored.end.signed_duration_since(stored.start) != Duration::days(COMPARE_DAYS) {
        return Err(ERROR.into());
    }
    // Early versions counted matches, not the sessions that had one.
    let Some(matched) = stored.matched_sessions else {
        return Ok(Err(Reason::NoBaseline));
    };
    if matched > stored.sessions
        || u64::from(matched) > stored.matches
        || (matched == 0 && stored.matches != 0)
    {
        return Err(ERROR.into());
    }
    let window = Window::sessions(stored.start, stored.end, matched, stored.sessions);
    Ok(Ok((window, stored.rule)))
}

/// The time since the change, or the last 30 days once they are all after it.
fn after(
    history: &History,
    scope: &Scope,
    id: &str,
    started: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<Result<Window, Reason>, String> {
    let last = snapshot(&history.connection, scope)?;
    let Some(sample) = last
        .as_ref()
        .and_then(|last| last.seen(agent_of(id)))
        .filter(|seen| seen.end == end)
    else {
        return Ok(Err(Reason::NotScanned));
    };
    if end <= started {
        return Ok(Err(Reason::NotScanned));
    }
    if !sample.complete {
        return Ok(Err(Reason::IncompleteScan));
    }
    if sample.start < started {
        return Ok(sample
            .follow_up
            .get(id)
            .filter(|row| row.started == started)
            .map(|row| Window::sessions(started, end, row.matched_sessions, row.sessions))
            .ok_or(Reason::NotScanned));
    }
    let (matched, sessions) = match sample.sample {
        None => (0, 0),
        Some(agent) => match &agent.matched_sessions {
            None => return Ok(Err(Reason::NotScanned)),
            Some(counts) => (counts.get(id).copied().unwrap_or(0), agent.sessions),
        },
    };
    Ok(Ok(Window::sessions(sample.start, end, matched, sessions)))
}

/// Undo stops tracking without destroying the original baseline or its counts.
pub fn untrack(home: &Path, scope: &Scope, item: &Recommendation) -> Result<(), String> {
    check_id(&item.id)?;
    let mut history = History::open(home)?;
    let transaction = history.connection.transaction().map_err(|_| ERROR)?;
    initialize(&transaction)?;
    transaction.execute(
        "INSERT INTO recommendation_progress SELECT scope,id,NULL,0 FROM recommendation_impact WHERE scope=? AND id=? ON CONFLICT(scope,id) DO UPDATE SET active=0",
        params![scope_key(scope), item.id],
    ).map_err(|_| ERROR)?;
    transaction.commit().map_err(|_| ERROR.into())
}

pub fn initialize(connection: &rusqlite::Connection) -> Result<(), String> {
    connection
        .execute_batch(
            "
        CREATE TABLE IF NOT EXISTS recommendation_impact (
            scope TEXT NOT NULL, id TEXT NOT NULL, baseline INTEGER CHECK(baseline>=0),
            seconds INTEGER NOT NULL, nanos INTEGER NOT NULL CHECK(nanos BETWEEN 0 AND 999999999),
            PRIMARY KEY(scope,id)
        );
        CREATE TABLE IF NOT EXISTS recommendation_progress (
            scope TEXT NOT NULL, id TEXT NOT NULL, baseline TEXT,
            active INTEGER NOT NULL CHECK(active IN (0,1)), PRIMARY KEY(scope,id)
        );
        CREATE TABLE IF NOT EXISTS recommendation_observations (
            scope TEXT PRIMARY KEY, seconds INTEGER NOT NULL, nanos INTEGER NOT NULL,
            snapshot TEXT NOT NULL
        );
    ",
        )
        .map_err(|_| ERROR.into())
}

pub(crate) fn sessions_by_agent(
    history: &History,
    scope: &Scope,
    report: &Report,
) -> Result<BTreeMap<Source, u32>, String> {
    let Some(sample) = snapshot(&history.connection, scope)?
        .filter(|sample| sample.end == report.window_end_exclusive)
    else {
        return Ok(BTreeMap::new());
    };
    Ok(report
        .sources()
        .into_iter()
        .filter_map(|(source, _)| {
            sample
                .agents
                .get(source.identity().0)
                .filter(|agent| agent.sessions > 0)
                .map(|agent| (source, agent.sessions))
        })
        .collect())
}

fn snapshot(db: &Connection, scope: &Scope) -> Result<Option<Snapshot>, String> {
    if !has_table(db, "recommendation_observations")? {
        return Ok(None);
    }
    let value: Option<String> = db
        .query_row(
            "SELECT snapshot FROM recommendation_observations WHERE scope=?",
            [scope_key(scope)],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ERROR)?;
    value
        .map(|value| {
            if value.len() > SNAPSHOT_BYTES_MAX {
                return Err(ERROR.into());
            }
            let snapshot: Snapshot = serde_json::from_str(&value).map_err(|_| ERROR)?;
            let is_valid = is_window(snapshot.start, snapshot.end)
                && are_valid(&snapshot.follow_up)
                && snapshot.agents.len() <= crate::report::AGENT_COUNT
                && snapshot.agents.values().all(AgentSample::is_valid)
                && snapshot.earlier.len() <= crate::report::AGENT_COUNT
                && snapshot.earlier.values().all(|earlier| {
                    is_window(earlier.start, earlier.end)
                        && earlier.end <= snapshot.end
                        && are_valid(&earlier.follow_up)
                        && earlier.sample.is_valid()
                });
            is_valid.then_some(snapshot).ok_or_else(|| ERROR.into())
        })
        .transpose()
}

fn is_window(start: DateTime<Utc>, end: DateTime<Utc>) -> bool {
    end.signed_duration_since(start) == Duration::days(30)
}

fn are_valid(follow_up: &BTreeMap<String, FollowUp>) -> bool {
    follow_up.len() <= 256
        && follow_up.iter().all(|(id, row)| {
            check_id(id).is_ok()
                && row.matched_sessions <= row.sessions
                && u64::from(row.matched_sessions) <= row.matches
                && row.matches <= i64::MAX as u64
                && (row.matches == 0 || row.matched_sessions > 0)
        })
}

impl AgentSample {
    fn is_valid(&self) -> bool {
        self.matches.len() <= 256
            && self
                .matches
                .values()
                .all(|&count| count <= i64::MAX as u64 && (count == 0 || self.sessions > 0))
            && self.matched_sessions.as_ref().is_none_or(|counts| {
                counts.len() == self.matches.len()
                    && self.matches.iter().all(|(id, &matches)| {
                        counts.get(id).is_some_and(|&n| {
                            n <= self.sessions && u64::from(n) <= matches && (n > 0 || matches == 0)
                        })
                    })
            })
    }
}

/// The agent that a suggestion is for.
fn agent_of(id: &str) -> &str {
    id.split('-').next().unwrap_or_default()
}

fn table_exists(history: &History, name: &str) -> Result<bool, String> {
    has_table(&history.connection, name)
}

fn has_table(db: &Connection, name: &str) -> Result<bool, String> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |row| row.get(0),
    )
    .map_err(|_| ERROR.into())
}

fn check_id(id: &str) -> Result<(), String> {
    if id.len() > 128
        || !id.contains('-')
        || id.split('-').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
    {
        return Err("invalid recommendation tracking identifier".into());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::analysis::{Evidence, Observations, State};
    use crate::comparison::State as CompareState;
    use hegel::{TestCase, generators as gs};

    fn end() -> DateTime<Utc> {
        "2026-02-01T00:00:00Z".parse().unwrap()
    }

    fn item() -> Recommendation {
        Recommendation {
            id: "pi-corrections-tests".into(),
            title: "Check tests".into(),
            agent: "pi".into(),
            count: 15,
            sessions: 2,
            evidence: Vec::<Evidence>::new(),
            action: "Run tests".into(),
            state: State::Open,
        }
    }

    fn record_sample(
        home: &Path,
        scope: &Scope,
        end: DateTime<Utc>,
        sessions: u32,
        matched: u32,
        complete: bool,
    ) {
        let follow_up = tracking(&History::open(home).unwrap(), scope).unwrap();
        let report = crate::scan::scan(home, end).unwrap();
        record(
            &mut History::open(home).unwrap(),
            scope,
            &report,
            &[Sample {
                matched_sessions: Some(BTreeMap::from([(item().id, matched)])),
                source: Source::Pi,
                complete,
                sessions,
                matches: BTreeMap::from([(item().id, u64::from(matched))]),
            }],
            follow_up
                .into_iter()
                .filter(|(_, started)| *started < end)
                .map(|(id, started)| {
                    let row = FollowUp {
                        started,
                        sessions,
                        matched_sessions: matched,
                        matches: u64::from(matched),
                    };
                    (id, row)
                })
                .collect(),
            complete,
        )
        .unwrap();
    }

    fn result(home: &Path, scope: &Scope, end: DateTime<Utc>) -> Comparison {
        comparison(&History::open(home).unwrap(), scope, &item().id, end)
            .unwrap()
            .unwrap()
    }

    // Integration: The state and the numbers come from what earlier scans stored.
    #[test]
    fn a_change_goes_from_collecting_to_a_comparison() {
        let home = tempfile::tempdir().unwrap();
        let (home, scope) = (home.path(), &Scope::User);
        record_sample(home, scope, end(), 20, 15, true);
        track_at(home, scope, &item(), end(), end()).unwrap();
        let day = |days| end() + Duration::days(days);
        assert_eq!(
            result(home, scope, day(3)).text(),
            "Collecting: no scan since the change\n\
             Early result from 2026-02-08, comparison from 2026-03-03."
        );
        record_sample(home, scope, day(3), 4, 1, true);
        assert_eq!(
            result(home, scope, day(3)).headline(),
            "Collecting: day 3 of 30, 4 sessions so far"
        );
        record_sample(home, scope, day(12), 8, 2, true);
        assert_eq!(
            result(home, scope, day(12)).text(),
            "Early result: 2 of 8 sessions had a match\n\
             Before: 15 of 20 sessions had a match, 2026-01-02 to 2026-02-01\n\
             After: 2 of 8 sessions had a match, 2026-02-01 to 2026-02-13\n\
             Too early to compare. Rescan from 2026-03-03 on.\n\
             Other things may have changed too."
        );
        record_sample(home, scope, day(30), 20, 4, true);
        let ready = result(home, scope, day(30));
        assert_eq!((ready.state, ready.reason), (CompareState::Ready, None));
        assert_eq!(
            ready.text(),
            "After the change: 75% → 20% of sessions\n\
             Before: 15 of 20 sessions had a match, 2026-01-02 to 2026-02-01\n\
             After: 4 of 20 sessions had a match, 2026-02-01 to 2026-03-03\n\
             Other things may have changed too."
        );
        // An older scan can't replace it, and an incomplete one is no number.
        record_sample(home, scope, end(), 2, 2, true);
        assert_eq!(result(home, scope, day(30)), ready);
        record_sample(home, scope, day(30), 20, 0, false);
        assert_eq!(
            result(home, scope, day(30)).headline(),
            "Unknown: the last scan was incomplete"
        );
        record_sample(home, scope, day(30), 6, 0, true);
        assert_eq!(
            result(home, scope, day(30)).headline(),
            "Unknown: 6 sessions after, 10 needed"
        );
        let other = Scope::Repo(home.into());
        let history = History::open(home).unwrap();
        assert_eq!(
            comparison(&history, &other, &item().id, day(30)).unwrap(),
            None
        );
    }

    fn sample(source: Source, complete: bool, matched: u32) -> Sample {
        let id = format!("{}-unchanged-retries", source.identity().0);
        Sample {
            source,
            complete,
            sessions: 20,
            matches: BTreeMap::from([(id.clone(), u64::from(matched))]),
            matched_sessions: Some(BTreeMap::from([(id, matched)])),
        }
    }

    // Regression: One snapshot held all agents, so a scan of one agent erased the
    // numbers of the others, and a gap in one agent made all of them unknown.
    #[test]
    fn the_numbers_of_an_agent_depend_on_its_own_scan() {
        let home = tempfile::tempdir().unwrap();
        let (home, scope) = (home.path(), &Scope::User);
        let store = |end, samples: &[Sample], complete| {
            let report = crate::scan::scan(home, end).unwrap();
            let mut history = History::open(home).unwrap();
            record(
                &mut history,
                scope,
                &report,
                samples,
                BTreeMap::new(),
                complete,
            )
            .unwrap();
        };
        let look = |id: &str| {
            let seen = observed(&History::open(home).unwrap(), scope, id).unwrap();
            seen.map(|seen| (seen.end, seen.complete, seen.count, seen.sessions))
        };
        let (claude, codex) = ("claude-unchanged-retries", "codex-unchanged-retries");
        let day = |days| end() + Duration::days(days);

        store(day(0), &[sample(Source::Codex, true, 1)], false);
        assert_eq!(look(claude), None);
        let both = [
            sample(Source::Claude, true, 3),
            sample(Source::Codex, false, 0),
        ];
        store(day(1), &both, false);
        assert_eq!(look(claude), Some((day(1), true, 3, Some(3))));
        assert_eq!(look(codex), Some((day(1), false, 0, Some(0))));

        // Two scans without Claude Code keep its numbers and their date.
        for days in [2, 3] {
            store(day(days), &[sample(Source::Codex, true, 2)], false);
            assert_eq!(look(claude), Some((day(1), true, 3, Some(3))));
            assert_eq!(look(codex), Some((day(days), true, 2, Some(2))));
        }

        // They are the baseline of a change, still with their own dates. A baseline
        // that is too old is none.
        for (end, expected) in [(day(3), Some(day(1))), (day(31), None)] {
            let id = if expected.is_some() {
                claude
            } else {
                "claude-corrections-tests"
            };
            let item = Recommendation {
                id: id.into(),
                ..item()
            };
            track_at(home, scope, &item, end, end).unwrap();
            let history = History::open(home).unwrap();
            let result = comparison(&history, scope, id, end).unwrap().unwrap();
            assert_eq!(result.before.map(|before| before.end), expected, "{id}");
        }

        // A new scan of Claude Code replaces them, also when it finds less.
        store(day(4), &[sample(Source::Claude, false, 0)], false);
        assert_eq!(look(claude), Some((day(4), false, 0, Some(0))));
        assert_eq!(look(codex), Some((day(3), true, 2, Some(2))));

        // A scan with an earlier end can be stored later. It adds what is missing
        // and replaces nothing newer.
        let pi = "pi-unchanged-retries";
        let late = [
            sample(Source::Claude, true, 9),
            sample(Source::Codex, true, 9),
            sample(Source::Pi, true, 4),
        ];
        store(day(2), &late, false);
        assert_eq!(look(claude), Some((day(4), false, 0, Some(0))));
        assert_eq!(look(codex), Some((day(3), true, 2, Some(2))));
        assert_eq!(look(pi), Some((day(2), true, 4, Some(4))));
    }

    // Regression: The same sessions can have more matches since the description of a
    // command is left out. Numbers from before that must not look like a change.
    #[test]
    fn numbers_that_were_counted_in_another_way_are_not_compared() {
        for (id, rule, is_comparable) in [
            ("claude-unchanged-retries", "", false),
            ("codex-recovery-build", "", false),
            ("claude-corrections-tests", "", true),
            ("pi-unchanged-retries", "", true),
            // A baseline of rule 1 stays useful.
            ("claude-unchanged-retries", ",\"rule\":1", true),
            ("claude-unchanged-retries", ",\"rule\":2", true),
        ] {
            let home = tempfile::tempdir().unwrap();
            let (home, scope) = (home.path(), &Scope::User);
            let item = Recommendation {
                id: id.into(),
                ..item()
            };
            let source = Source::ALL
                .into_iter()
                .find(|source| source.identity().0 == agent_of(id))
                .unwrap();
            let store = |end| {
                let report = crate::scan::scan(home, end).unwrap();
                let mut history = History::open(home).unwrap();
                let samples = [Sample {
                    matches: BTreeMap::from([(id.into(), 12)]),
                    matched_sessions: Some(BTreeMap::from([(id.into(), 12)])),
                    ..sample(source, true, 0)
                }];
                record(
                    &mut history,
                    scope,
                    &report,
                    &samples,
                    BTreeMap::new(),
                    true,
                )
                .unwrap();
            };
            let look = |end| {
                let history = History::open(home).unwrap();
                comparison(&history, scope, id, end).unwrap().unwrap()
            };
            store(end());
            // As an earlier version stored it.
            let history = History::open(home).unwrap();
            history
                .connection
                .execute(
                    "UPDATE recommendation_observations SET snapshot=replace(snapshot,',\"rule\":2',?)",
                    [rule],
                )
                .unwrap();
            drop(history);
            track_at(home, scope, &item, end(), end()).unwrap();
            assert_eq!(look(end()).reason, Some(Reason::NotScanned), "{id}");
            let later = end() + Duration::days(30);
            store(later);
            let result = look(later);
            if is_comparable {
                assert_eq!(result.state, CompareState::Ready, "{id}");
            } else {
                assert_eq!(
                    result.headline(),
                    "Unknown: an older version counted the numbers before the change in another way",
                    "{id}"
                );
            }
        }
    }

    // Regression: After an update, a scan with a fixed end just before the end of the
    // last one stored nothing, so the number of the old version stayed.
    #[test]
    fn a_new_count_replaces_one_of_an_older_version_for_about_the_same_time() {
        let id = "claude-unchanged-retries";
        for (hours, expected) in [(0, 3), (1, 3), (24, 3), (25, 0)] {
            let home = tempfile::tempdir().unwrap();
            let (home, scope) = (home.path(), &Scope::User);
            let store = |end, samples: &[Sample]| {
                let report = crate::scan::scan(home, end).unwrap();
                let mut history = History::open(home).unwrap();
                record(
                    &mut history,
                    scope,
                    &report,
                    samples,
                    BTreeMap::new(),
                    false,
                )
                .unwrap();
            };
            let look = || {
                let seen = observed(&History::open(home).unwrap(), scope, id).unwrap();
                seen.map(|seen| (seen.end, seen.count, seen.is_outdated))
                    .unwrap()
            };
            store(end(), &[sample(Source::Claude, false, 0)]);
            History::open(home)
                .unwrap()
                .connection
                .execute(
                    "UPDATE recommendation_observations SET snapshot=replace(snapshot,',\"rule\":2',',\"rule\":1')",
                    [],
                )
                .unwrap();
            assert_eq!(look(), (end(), 0, true));
            let earlier = end() - Duration::hours(hours);
            store(earlier, &[sample(Source::Claude, false, 3)]);
            let is_new = expected == 3;
            let kept = if is_new { earlier } else { end() };
            assert_eq!(look(), (kept, expected, !is_new), "{hours}");
            // The same scan again replaces its own numbers. A scan of another agent
            // keeps them.
            if is_new {
                store(earlier, &[sample(Source::Claude, false, 4)]);
                store(earlier, &[sample(Source::Codex, true, 1)]);
                assert_eq!(look(), (earlier, 4, false), "{hours}");
            }
        }
    }

    // Regression: The number of an old version that an agent-only scan kept stayed
    // after a new count, and a new count of one agent made another one incomplete.
    #[test]
    fn a_new_count_replaces_only_the_old_numbers_of_its_agent() {
        let id = "claude-unchanged-retries";
        let home = tempfile::tempdir().unwrap();
        let (home, scope) = (home.path(), &Scope::User);
        let store = |hours, samples: &[Sample], complete| {
            let end = end() - Duration::hours(hours);
            let report = crate::scan::scan(home, end).unwrap();
            let mut history = History::open(home).unwrap();
            let none = BTreeMap::new();
            record(&mut history, scope, &report, samples, none, complete).unwrap();
        };
        // As an earlier version stored it.
        let make_old = || {
            let history = History::open(home).unwrap();
            let sql = "UPDATE recommendation_observations SET snapshot=
                replace(replace(snapshot,',\"rule\":2',''),'\"complete\":true}','\"complete\":null}')";
            history.connection.execute(sql, []).unwrap();
        };
        let look = |id| {
            observed(&History::open(home).unwrap(), scope, id)
                .unwrap()
                .unwrap()
        };
        let both = [
            sample(Source::Claude, true, 0),
            sample(Source::Codex, true, 0),
        ];
        store(1, &both, true);
        make_old();
        store(2, &[sample(Source::Claude, true, 3)], false);
        assert_eq!(look(id).count, 3);
        let codex = look("codex-unchanged-retries");
        assert!(codex.complete && codex.is_outdated);
        // It isn't on this computer, and a complete scan said so.
        assert!(look("pi-unchanged-retries").complete);

        // Now the old number is one that a scan of another agent kept.
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let store = |hours, samples: &[Sample], complete| {
            let end = end() - Duration::hours(hours);
            let report = crate::scan::scan(home, end).unwrap();
            let mut history = History::open(home).unwrap();
            let none = BTreeMap::new();
            record(&mut history, scope, &report, samples, none, complete).unwrap();
        };
        store(1, &both, true);
        let history = History::open(home).unwrap();
        let sql =
            "UPDATE recommendation_observations SET snapshot=replace(snapshot,',\"rule\":2','')";
        history.connection.execute(sql, []).unwrap();
        drop(history);
        store(0, &[sample(Source::Codex, true, 0)], false);
        let look = || {
            observed(&History::open(home).unwrap(), scope, id)
                .unwrap()
                .unwrap()
        };
        assert!(look().is_outdated);
        store(2, &[sample(Source::Claude, true, 3)], false);
        assert_eq!((look().count, look().is_outdated), (3, false));
        assert_eq!(look().end, end() - Duration::hours(2));
    }

    // Regression: Snapshots of earlier versions have one flag for all agents. They
    // must open, and their numbers must survive the next scan of another agent.
    #[test]
    fn a_snapshot_of_an_earlier_version_keeps_its_numbers() {
        for complete in [true, false] {
            let home = tempfile::tempdir().unwrap();
            let (home, scope) = (home.path(), &Scope::User);
            let mut history = History::open(home).unwrap();
            initialize(&history.connection).unwrap();
            let old = serde_json::json!({
                "follow_up": {}, "start": end() - Duration::days(30), "end": end(),
                "complete": complete,
                "agents": {"claude": {"sessions": 5, "matches": {"claude-unchanged-retries": 3},
                    "matched_sessions": {"claude-unchanged-retries": 2}}}
            });
            history
                .connection
                .execute(
                    "INSERT INTO recommendation_observations VALUES(?,?,0,?)",
                    params![scope_key(scope), end().timestamp(), old.to_string()],
                )
                .unwrap();
            let look = |history: &History, id| {
                let seen = observed(history, scope, id).unwrap();
                seen.map(|seen| (seen.end, seen.complete, seen.count, seen.has_sessions))
            };
            let claude = Some((end(), complete, 3, true));
            assert_eq!(look(&history, "claude-unchanged-retries"), claude);
            // The old snapshot doesn't say why an agent is not in it.
            assert_eq!(
                look(&history, "codex-unchanged-retries"),
                complete.then_some((end(), true, 0, false))
            );
            let later = end() + Duration::days(2);
            let report = crate::scan::scan(home, later).unwrap();
            let codex = [sample(Source::Codex, true, 1)];
            record(&mut history, scope, &report, &codex, BTreeMap::new(), false).unwrap();
            assert_eq!(look(&history, "claude-unchanged-retries"), claude);
        }
    }

    // Integration: Undo keeps the row, so a second apply has to move its date.
    #[test]
    fn applying_again_after_an_undo_starts_again_with_the_first_baseline() {
        let home = tempfile::tempdir().unwrap();
        let (home, scope) = (home.path(), &Scope::User);
        record_sample(home, scope, end(), 20, 15, true);
        track_at(home, scope, &item(), end(), end()).unwrap();
        let later = end() + Duration::days(40);
        record_sample(home, scope, later, 20, 3, true);
        // Tracking what is tracked already changes nothing.
        track_at(home, scope, &item(), later, later).unwrap();
        let first = result(home, scope, later);
        assert_eq!((first.state, first.started), (CompareState::Ready, end()));

        untrack(home, scope, &item()).unwrap();
        assert!(
            applied(&History::open(home).unwrap(), scope)
                .unwrap()
                .is_empty()
        );
        let again = later + Duration::days(1);
        track_at(home, scope, &item(), later, again).unwrap();
        let second = result(home, scope, again + Duration::days(2));
        assert_eq!(
            (second.state, second.started),
            (CompareState::Collecting, again)
        );
        assert_eq!(second.before, first.before);
        record_sample(home, scope, again + Duration::days(30), 20, 16, true);
        assert_eq!(
            result(home, scope, again + Duration::days(30)).headline(),
            "No clear change: 75% → 80% of sessions"
        );
    }

    // Integration: A database of an earlier version opens, and its missing numbers stay unknown.
    #[test]
    fn an_old_database_opens_without_a_comparison() {
        let home = tempfile::tempdir().unwrap();
        let (home, scope) = (home.path(), &Scope::User);
        let history = History::open(home).unwrap();
        initialize(&history.connection).unwrap();
        let row = params![scope_key(scope), item().id, end().timestamp()];
        history
            .connection
            .execute("INSERT INTO recommendation_impact VALUES(?,?,15,?,0)", row)
            .unwrap();
        drop(history);
        let later = end() + Duration::days(30);
        record_sample(home, scope, later, 20, 3, true);
        track_at(home, scope, &item(), later, later).unwrap();
        let old = result(home, scope, later);
        assert_eq!(old.started, end());
        assert_eq!(old.headline(), "Unknown: no numbers from before the change");
        // The next version counted matches, but not the sessions that had one.
        let baseline = serde_json::json!({
            "start": end() - Duration::days(30), "end": end(), "sessions": 10, "matches": 15
        });
        History::open(home)
            .unwrap()
            .connection
            .execute(
                "UPDATE recommendation_progress SET baseline=?",
                [baseline.to_string()],
            )
            .unwrap();
        assert_eq!(result(home, scope, later).reason, Some(Reason::NoBaseline));
        untrack(home, scope, &item()).unwrap();
        let count = "SELECT baseline FROM recommendation_impact";
        let history = History::open(home).unwrap();
        let kept: i64 = history
            .connection
            .query_row(count, [], |row| row.get(0))
            .unwrap();
        assert_eq!(kept, 15);
    }

    #[hegel::test]
    fn denominator_counts_all_observed_sessions_and_retains_subthreshold_matches(tc: TestCase) {
        let home = tempfile::tempdir().unwrap();
        let report = crate::scan::scan(home.path(), end()).unwrap();
        let sessions = tc.draw(gs::vecs(gs::integers::<u8>()).min_size(2).max_size(20));
        let mut observations = Observations::default();
        let started = end() - Duration::days(1);
        observations.begin_tracking(&report, &BTreeMap::from([(item().id, started)]));
        let mut expected_sessions = 0;
        let mut expected_matched = 0;
        let mut expected_matches = 0u64;
        for (index, bits) in sessions.iter().enumerate() {
            let matched = bits & 1 != 0;
            expected_matches += u64::from(matched);
            let mut event = crate::history::Event::delta(
                end() - Duration::days(1),
                &Default::default(),
                &Default::default(),
            );
            if matched {
                event.patterns.push(crate::analysis::Pattern::Tests);
            }
            let mut old = event.clone();
            old.timestamp = started - Duration::seconds(1);
            let active = bits & 2 != 0;
            expected_sessions += u32::from(active);
            expected_matched += u32::from(active && matched);
            if !active {
                event.timestamp = old.timestamp;
            }
            let mut events = [old, event];
            if bits & 4 != 0 {
                events.reverse();
            }
            observations.session(Source::Pi, &format!("{index:064x}"), &report, &events);
        }
        let samples = observations.impact_samples();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].sessions, sessions.len() as u32);
        assert_eq!(
            u64::from(
                samples[0]
                    .matched_sessions
                    .as_ref()
                    .unwrap()
                    .get(&item().id)
                    .copied()
                    .unwrap_or_default()
            ),
            expected_matches
        );
        assert_eq!(
            samples[0].matches.get(&item().id).copied().unwrap_or(0),
            expected_matches * 2
        );
        // Neither out-of-window sessions nor another agent's sessions enter pi's denominator.
        let event = crate::history::Event::delta(end(), &Default::default(), &Default::default());
        observations.session(Source::Pi, &"f".repeat(64), &report, &[event]);
        let event = crate::history::Event::delta(
            end() - Duration::days(1),
            &Default::default(),
            &Default::default(),
        );
        observations.session(Source::Codex, &"e".repeat(64), &report, &[event]);
        let early = observations.follow_up()[&item().id];
        assert_eq!(early.sessions, expected_sessions);
        assert_eq!(early.matched_sessions, expected_matched);
        assert_eq!(early.matches, u64::from(expected_matched));
        let samples = observations.impact_samples();
        assert_eq!(
            samples
                .iter()
                .find(|sample| sample.source == Source::Pi)
                .unwrap()
                .sessions,
            sessions.len() as u32
        );
    }

    // Integration: Compare cold and cached transcript scans against stored observations.
    #[test]
    fn real_scan_records_denominators_including_nonmatching_and_cached_sessions() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(".claude/projects/project");
        std::fs::create_dir_all(&root).unwrap();
        for (index, prompt) in ["No, run tests", "Thanks", "Thanks"]
            .into_iter()
            .enumerate()
        {
            let record = serde_json::json!({"timestamp":"2026-01-10T00:00:00Z","type":"user","message":{"content":prompt}});
            let content = if index == 0 {
                let first = serde_json::json!({"timestamp":"2026-01-09T23:59:57Z","type":"user","message":{"content":"Fix it"}});
                let call = serde_json::json!({"timestamp":"2026-01-09T23:59:58Z","type":"assistant","message":{"content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"cargo test"}}]}});
                let fail = serde_json::json!({"timestamp":"2026-01-09T23:59:59Z","type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","is_error":true,"content":"failed"}]}});
                format!("{first}\n{call}\n{fail}\n{record}\n")
            } else {
                format!("{record}\n")
            };
            std::fs::write(root.join(format!("{index}.jsonl")), content).unwrap();
        }
        for _ in 0..2 {
            let analysis = crate::scan::analyze(home.path(), end(), &Scope::User).unwrap();
            assert!(analysis.recommendations.is_empty());
            let history = History::open(home.path()).unwrap();
            let sample = snapshot(&history.connection, &Scope::User)
                .unwrap()
                .unwrap();
            assert!(sample.complete);
            assert_eq!(sample.agents["claude"].sessions, 3);
            assert_eq!(
                sample.agents["claude"].matches["claude-corrections-tests"],
                1
            );
        }
    }
}
