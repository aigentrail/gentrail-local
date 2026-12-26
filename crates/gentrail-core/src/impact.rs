//! Scope-local observed rates. These comparisons do not estimate causal effects.
use crate::analysis::Recommendation;
use crate::history::History;
use crate::recommendation_state::scope_key;
use crate::report::{Report, Source, format_count};
use crate::scope::Scope;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const ERROR: &str = "cannot read or update local recommendation tracking";
const SESSIONS_MIN: u32 = 2;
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
/// Repeated tracking, including after undo, never overwrites the first baseline.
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
    let baseline = baseline
        .map(|value| serde_json::to_string(&value))
        .transpose()
        .map_err(|_| ERROR)?;
    let transaction = history.connection.transaction().map_err(|_| ERROR)?;
    initialize(&transaction)?;
    // Keep the original table and counts intact, including on legacy databases.
    // Legacy rows deliberately do not acquire a fabricated session denominator.
    let inserted = transaction
        .execute(
            "INSERT INTO recommendation_impact VALUES(?,?,?,?,?) ON CONFLICT(scope,id) DO NOTHING",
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
        params![scope_key(scope), item.id, if inserted == 1 { baseline } else { None }],
    ).map_err(|_| ERROR)?;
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

/// When tracking of a suggestion first started, also after an undo.
pub fn first_started(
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

/// A resolved recommendation's old count is never interpreted as zero. Exact sub-threshold counts come only
/// from a complete observation sample with a real agent-session denominator.
pub struct Comparison {
    pub summary: Option<String>,
    pub text: String,
    pub started: DateTime<Utc>,
    pub trend: Option<std::cmp::Ordering>,
}

pub fn status(
    history: &History,
    scope: &Scope,
    item: &Recommendation,
    end: DateTime<Utc>,
) -> Result<Option<String>, String> {
    Ok(comparison(history, scope, item, end)?.map(|result| result.text))
}

pub fn comparison(
    history: &History,
    scope: &Scope,
    item: &Recommendation,
    end: DateTime<Utc>,
) -> Result<Option<Comparison>, String> {
    check_id(&item.id)?;
    let Some(&started) = tracking(history, scope)?.get(&item.id) else {
        return Ok(None);
    };
    let pending = |text: &str| {
        Ok(Some(Comparison {
            started,
            summary: None,
            text: text.into(),
            trend: None,
        }))
    };
    if end < started {
        return pending("No sessions scanned since this change. Run a new session, then rescan.");
    }
    let elapsed = end.signed_duration_since(started).num_days();
    if elapsed < 30
        && let Some(sample) = snapshot(history, scope)?.filter(|s| s.end == end)
    {
        if !sample.complete {
            return pending("Incomplete scan. Rescan before comparing results.");
        }
        if let Some(counts) = sample
            .follow_up
            .get(&item.id)
            .filter(|row| row.started == started)
        {
            if counts.sessions == 0 {
                return pending("No new sessions found. Rescan after your next session.");
            }
            let summary = format!(
                "Early results · {} of {} new sessions with matches",
                counts.matched_sessions, counts.sessions
            );
            return Ok(Some(Comparison {
                started,
                trend: None,
                text: format!("{summary}\nToo early to compare. Rescan after 30 days of tracking."),
                summary: Some(summary),
            }));
        }
    }
    let baseline: Option<String> = if table_exists(history, "recommendation_progress")? {
        history
            .connection
            .query_row(
                "SELECT baseline FROM recommendation_progress WHERE scope=? AND id=?",
                params![scope_key(scope), item.id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ERROR)?
            .flatten()
    } else {
        None
    };
    let Some(baseline) = baseline else {
        return pending(
            "Baseline rate unavailable: session count was not recorded.\nOriginal baseline retained. No comparable rate.",
        );
    };
    if baseline.len() > 1024 {
        return Err(ERROR.into());
    }
    let baseline: Baseline = serde_json::from_str(&baseline).map_err(|_| ERROR)?;
    if baseline.end > started
        || baseline.end.signed_duration_since(baseline.start) != Duration::days(30)
        || baseline.matches > i64::MAX as u64
    {
        return Err(ERROR.into());
    }
    if baseline.sessions < SESSIONS_MIN {
        return pending(
            "Before window has fewer than 2 observed agent sessions.\nBaseline retained. No comparable rate.",
        );
    }
    if elapsed < 30 {
        return Ok(Some(Comparison {
            summary: None,
            text: format!(
                "Collecting: {elapsed} of 30 days since tracking began.\nAt least 2 observed agent sessions required per window."
            ),
            started,
            trend: None,
        }));
    }
    let Some(current) = snapshot(history, scope)?
        .filter(|sample| sample.end == end && sample.complete && sample.start >= started)
    else {
        return pending("Collecting: refresh a complete scan for this window.");
    };
    let agent_id = item.id.split('-').next().ok_or(ERROR)?;
    let Some(agent) = current
        .agents
        .get(agent_id)
        .filter(|agent| agent.sessions >= SESSIONS_MIN)
    else {
        return pending("Collecting: need 2 agent sessions in the after window.");
    };
    let matches = agent.matches.get(&item.id).copied().unwrap_or(0);
    if let (Some(previous), Some(counts)) = (baseline.matched_sessions, &agent.matched_sessions) {
        let current_count = counts.get(&item.id).copied().unwrap_or(0);
        if previous > baseline.sessions
            || u64::from(previous) > baseline.matches
            || (previous == 0 && baseline.matches != 0)
        {
            return Err(ERROR.into());
        }
        let before = (100. * f64::from(previous) / f64::from(baseline.sessions)).round();
        let after = (100. * f64::from(current_count) / f64::from(agent.sessions)).round();
        let trend = after.total_cmp(&before);
        let direction = match trend {
            std::cmp::Ordering::Less => "Less frequent",
            std::cmp::Ordering::Greater => "More frequent",
            std::cmp::Ordering::Equal => "Same rounded rate",
        };
        let summary = format!("{direction} · {before}% → {after}% of sessions");
        return Ok(Some(Comparison {
            started,
            trend: Some(trend),
            text: format!(
                "{summary}\nBefore: {previous} of {} sessions\nAfter: {current_count} of {} sessions\nEach period covers 30 days. Other factors may affect the results.",
                baseline.sessions, agent.sessions
            ),
            summary: Some(summary),
        }));
    }
    let before = baseline.matches as f64 / f64::from(baseline.sessions);
    let after = matches as f64 / f64::from(agent.sessions);
    Ok(Some(Comparison {
        summary: Some(format!("Matches per session    {before:.2} → {after:.2}")),
        started,
        trend: Some((after * 100.).round().total_cmp(&(before * 100.).round())),
        text: format!(
            "{:.2} → {:.2} matches per session (30 days each)\nBefore: {:.2} ({} matches / {} sessions)\n  {} → {} UTC, end exclusive\nAfter: {:.2} ({} matches / {} sessions)\n  {} → {} UTC, end exclusive\nObservations only. Not a causal estimate.",
            before,
            after,
            before,
            format_count(baseline.matches),
            baseline.sessions,
            baseline.start.format("%Y-%m-%d"),
            baseline.end.format("%Y-%m-%d"),
            after,
            format_count(matches),
            agent.sessions,
            current.start.format("%Y-%m-%d"),
            current.end.format("%Y-%m-%d"),
        ),
    }))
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
        matches: u64,
        complete: bool,
    ) {
        let report = crate::scan::scan(home, end).unwrap();
        let mut history = History::open(home).unwrap();
        record(
            &mut history,
            scope,
            &report,
            &[Sample {
                matched_sessions: None,
                source: Source::Pi,
                sessions,
                matches: BTreeMap::from([(item().id, matches)]),
            }],
            BTreeMap::new(),
            complete,
        )
        .unwrap();
    }

    fn label(home: &Path, scope: &Scope, end: DateTime<Utc>) -> String {
        status(&History::open(home).unwrap(), scope, &item(), end)
            .unwrap()
            .unwrap()
    }

    // Integration: Retracking must preserve the baseline across database writes.
    #[test]
    fn non_overlapping_rates_keep_baseline_across_retracking_and_hide_partial_data() {
        let home = tempfile::tempdir().unwrap();
        let scope = Scope::User;
        let after = end() + Duration::days(30);
        record_sample(home.path(), &scope, end(), 10, 15, true);
        track_at(home.path(), &scope, &item(), end(), end()).unwrap();
        assert!(
            label(home.path(), &scope, after - Duration::nanoseconds(1))
                .starts_with("Collecting: 29 of 30 days")
        );
        record_sample(home.path(), &scope, after, 10, 4, true);
        let expected = "1.50 → 0.40 matches per session (30 days each)\nBefore: 1.50 (15 matches / 10 sessions)\n  2026-01-02 → 2026-02-01 UTC, end exclusive\nAfter: 0.40 (4 matches / 10 sessions)\n  2026-02-01 → 2026-03-03 UTC, end exclusive\nObservations only. Not a causal estimate.";
        assert_eq!(label(home.path(), &scope, after), expected);
        assert_eq!(
            comparison(&History::open(home.path()).unwrap(), &scope, &item(), after)
                .unwrap()
                .unwrap()
                .trend,
            Some(std::cmp::Ordering::Less)
        );
        assert!(expected.lines().all(|line| line.chars().count() <= 70));
        untrack(home.path(), &scope, &item()).unwrap();
        assert!(
            applied(&History::open(home.path()).unwrap(), &scope)
                .unwrap()
                .is_empty()
        );
        track_at(home.path(), &scope, &item(), after, after).unwrap();
        assert_eq!(label(home.path(), &scope, after), expected);
        record_sample(home.path(), &scope, end(), 2, 99, true);
        assert_eq!(label(home.path(), &scope, after), expected);
        record_sample(home.path(), &scope, after, 10, 0, false);
        assert_eq!(
            label(home.path(), &scope, after),
            "Collecting: refresh a complete scan for this window."
        );
        record_sample(home.path(), &scope, after, 1, 1, true);
        assert_eq!(
            label(home.path(), &scope, after),
            "Collecting: need 2 agent sessions in the after window."
        );
        record_sample(home.path(), &scope, after, 10, 1, true);
        let mut resolved = item();
        resolved.state = State::Resolved;
        resolved.count = 999;
        assert!(
            status(
                &History::open(home.path()).unwrap(),
                &scope,
                &resolved,
                after
            )
            .unwrap()
            .unwrap()
            .starts_with("1.50 → 0.10")
        );
        record_sample(home.path(), &scope, after, 10, 0, true);
        assert!(label(home.path(), &scope, after).starts_with("1.50 → 0.00"));
        let other = Scope::Repo(home.path().into());
        assert_eq!(
            status(&History::open(home.path()).unwrap(), &other, &item(), after).unwrap(),
            None
        );
    }

    // Integration: Read legacy baselines without starting a new collection window.
    #[test]
    fn historical_apply_is_immediately_active_and_legacy_baseline_is_not_collecting() {
        let home = tempfile::tempdir().unwrap();
        let scope = Scope::User;
        record_sample(home.path(), &scope, end(), 10, 15, true);
        let started = end() + Duration::days(1);
        track_at(home.path(), &scope, &item(), end(), started).unwrap();
        assert!(
            applied(&History::open(home.path()).unwrap(), &scope)
                .unwrap()
                .contains(&item().id)
        );
        assert_eq!(
            label(home.path(), &scope, end()),
            "No sessions scanned since this change. Run a new session, then rescan."
        );
        let legacy = Scope::Repo(home.path().into());
        let history = History::open(home.path()).unwrap();
        history
            .connection
            .execute(
                "INSERT INTO recommendation_impact VALUES(?,?,15,?,0)",
                params![scope_key(&legacy), item().id, end().timestamp()],
            )
            .unwrap();
        drop(history);
        track_at(home.path(), &legacy, &item(), end(), started).unwrap();
        assert_eq!(
            label(home.path(), &legacy, started),
            "Baseline rate unavailable: session count was not recorded.\nOriginal baseline retained. No comparable rate."
        );
        untrack(home.path(), &legacy, &item()).unwrap();
        let history = History::open(home.path()).unwrap();
        assert_eq!(
            history
                .connection
                .query_row(
                    "SELECT baseline FROM recommendation_impact WHERE scope=?",
                    [scope_key(&legacy)],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            15
        );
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
