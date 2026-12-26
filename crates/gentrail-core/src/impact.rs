//! Scope-local observed rates. These comparisons do not estimate causal effects.
use crate::analysis::Recommendation;
use crate::comparison::{COMPARE_DAYS, Comparison, Measure, Reason, Window, compare};
use crate::history::History;
use crate::recommendation_state::scope_key;
use crate::report::{Report, Source};
use crate::scope::Scope;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const ERROR: &str = "cannot read or update local recommendation tracking";
const SNAPSHOT_BYTES_MAX: usize = 262_144;

/// One agent's complete scan observations, including sessions with no matches
/// and pattern counts below the recommendation's two-session display threshold.
pub struct Sample {
    pub matched_sessions: Option<BTreeMap<String, u32>>,
    pub source: Source,
    pub sessions: u32,
    pub matches: BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize)]
struct AgentSample {
    #[serde(default)]
    matched_sessions: Option<BTreeMap<String, u32>>,
    sessions: u32,
    matches: BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    #[serde(default)]
    follow_up: BTreeMap<String, FollowUp>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    complete: bool,
    agents: BTreeMap<String, AgentSample>,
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
}

/// Called once after a scan commits, before recommendation reconciliation.
/// Old scans cannot replace the latest sample. Partial samples invalidate the
/// current comparison rather than reusing earlier complete evidence.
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
                },
            )
            .is_some()
        {
            return Err(ERROR.into());
        }
    }
    let serialized = serde_json::to_string(&snapshot).map_err(|_| ERROR)?;
    if serialized.len() > SNAPSHOT_BYTES_MAX {
        return Err(ERROR.into());
    }
    let transaction = history.connection.transaction().map_err(|_| ERROR)?;
    initialize(&transaction)?;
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
    let baseline = snapshot(&history, scope)?
        .filter(|sample| sample.end == end && sample.complete)
        .and_then(|sample| {
            let agent = sample.agents.get(item.id.split('-').next()?)?;
            Some(Baseline {
                matched_sessions: agent
                    .matched_sessions
                    .as_ref()
                    .map(|counts| counts.get(&item.id).copied().unwrap_or(0)),
                start: sample.start,
                end: sample.end,
                sessions: agent.sessions,
                matches: agent.matches.get(&item.id).copied().unwrap_or(0),
            })
        });
    let has_baseline = baseline.is_some();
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
    if started_now == 1 && has_baseline && !tracked_before {
        crate::side_check::keep_before(&transaction, scope, &item.id, end)?;
    }
    transaction.commit().map_err(|_| ERROR.into())
}

/// What the last scan of this scope saw of one suggestion. `sessions` counts the
/// sessions with a match and is unknown when the scan did not record it.
pub struct Observed {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub complete: bool,
    pub count: u64,
    pub sessions: Option<u32>,
}

/// Also has counts below the threshold for showing a suggestion.
pub fn observed(history: &History, scope: &Scope, id: &str) -> Result<Option<Observed>, String> {
    let agent = id.split('-').next().unwrap_or_default();
    Ok(snapshot(history, scope)?.map(|snapshot| {
        let sample = snapshot.agents.get(agent);
        Observed {
            start: snapshot.start,
            end: snapshot.end,
            complete: snapshot.complete,
            count: sample.map_or(0, |sample| sample.matches.get(id).copied().unwrap_or(0)),
            sessions: match sample {
                None => Some(0),
                Some(sample) => sample
                    .matched_sessions
                    .as_ref()
                    .map(|counts| counts.get(id).copied().unwrap_or(0)),
            },
        }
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
    let before = baseline(history, scope, id)?;
    if let Ok(before) = &before
        && before.end > started
    {
        return Err(ERROR.into());
    }
    let after = after(history, scope, id, started, end)?;
    let mut comparison = compare(Measure::Matches, started, end, before, after);
    let agent = id.split('-').next().unwrap_or_default();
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

fn baseline(history: &History, scope: &Scope, id: &str) -> Result<Result<Window, Reason>, String> {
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
    Ok(Ok(Window::sessions(
        stored.start,
        stored.end,
        matched,
        stored.sessions,
    )))
}

/// The time since the change, or the last 30 days once they are all after it.
fn after(
    history: &History,
    scope: &Scope,
    id: &str,
    started: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<Result<Window, Reason>, String> {
    let Some(sample) = snapshot(history, scope)?.filter(|sample| sample.end == end) else {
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
    let agent = sample.agents.get(id.split('-').next().ok_or(ERROR)?);
    let (matched, sessions) = match agent {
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
    let Some(sample) =
        snapshot(history, scope)?.filter(|sample| sample.end == report.window_end_exclusive)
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
                .map(|agent| (source, agent.sessions))
        })
        .collect())
}

fn snapshot(history: &History, scope: &Scope) -> Result<Option<Snapshot>, String> {
    if !table_exists(history, "recommendation_observations")? {
        return Ok(None);
    }
    let value: Option<String> = history
        .connection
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
            if snapshot.end.signed_duration_since(snapshot.start) != Duration::days(30)
                || snapshot.follow_up.len() > 256
                || snapshot.follow_up.iter().any(|(id, row)| {
                    check_id(id).is_err()
                        || row.matched_sessions > row.sessions
                        || u64::from(row.matched_sessions) > row.matches
                        || row.matches > i64::MAX as u64
                        || (row.matches > 0 && row.matched_sessions == 0)
                })
                || snapshot.agents.len() > crate::report::AGENT_COUNT
                || snapshot.agents.values().any(|agent| {
                    agent.matches.len() > 256
                        || agent.matched_sessions.as_ref().is_some_and(|counts| {
                            counts.len() != agent.matches.len()
                                || agent.matches.iter().any(|(id, &matches)| {
                                    counts.get(id).is_none_or(|&n| {
                                        n > agent.sessions
                                            || u64::from(n) > matches
                                            || (n == 0 && matches != 0)
                                    })
                                })
                        })
                        || agent.matches.values().any(|count| {
                            *count > i64::MAX as u64 || (*count > 0 && agent.sessions == 0)
                        })
                })
            {
                return Err(ERROR.into());
            }
            Ok(snapshot)
        })
        .transpose()
}

fn table_exists(history: &History, name: &str) -> Result<bool, String> {
    history
        .connection
        .query_row(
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
            let analysis = crate::analysis::scan(home.path(), end(), &Scope::User).unwrap();
            assert!(analysis.recommendations.is_empty());
            let history = History::open(home.path()).unwrap();
            let sample = snapshot(&history, &Scope::User).unwrap().unwrap();
            assert!(sample.complete);
            assert_eq!(sample.agents["claude"].sessions, 3);
            assert_eq!(
                sample.agents["claude"].matches["claude-corrections-tests"],
                1
            );
        }
    }
}
