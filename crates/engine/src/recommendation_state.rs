//! Scope-local recommendation lifecycle. Only generated summaries enter this store.
use crate::history::History;
use crate::scope::Scope;
pub(crate) use crate::scope::scope_key;
use crate::taxonomy::{Evidence, Recommendation, State};
use chrono::{DateTime, NaiveDate, Utc};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const ITEMS_MAX: usize = 256;
// The store keeps the sessions with the most matches. A fresh scan lists all.
const EVIDENCE_MAX: usize = 64;
const ERROR: &str = "cannot read or update local recommendation state";

#[derive(Default, Serialize, Deserialize)]
struct CountEnrichments {
    #[serde(default)]
    tool_stats: BTreeMap<String, crate::report::ToolStats>,
    #[serde(default)]
    failure_categories: BTreeMap<String, u64>,
    #[serde(default)]
    internal_advisor_messages: u64,
    #[serde(default)]
    turns_with_errors: u64,
    #[serde(default)]
    turns_with_three_plus_errors: u64,
    #[serde(default)]
    turns_with_fifty_plus_calls: u64,
    #[serde(default)]
    repeated_tool_approaches: u64,
}

impl CountEnrichments {
    fn from_counts(counts: &crate::report::Counts) -> Self {
        Self {
            tool_stats: counts.tool_stats.clone(),
            failure_categories: counts.failure_categories.clone(),
            internal_advisor_messages: counts.internal_advisor_messages,
            turns_with_errors: counts.turns_with_errors,
            turns_with_three_plus_errors: counts.turns_with_three_plus_errors,
            turns_with_fifty_plus_calls: counts.turns_with_fifty_plus_calls,
            repeated_tool_approaches: counts.repeated_tool_approaches,
        }
    }

    fn apply_to(self, counts: &mut crate::report::Counts) {
        counts.tool_stats = self.tool_stats;
        counts.failure_categories = self.failure_categories;
        counts.internal_advisor_messages = self.internal_advisor_messages;
        counts.turns_with_errors = self.turns_with_errors;
        counts.turns_with_three_plus_errors = self.turns_with_three_plus_errors;
        counts.turns_with_fifty_plus_calls = self.turns_with_fifty_plus_calls;
        counts.repeated_tool_approaches = self.repeated_tool_approaches;
    }
}

#[derive(Default, Serialize, Deserialize)]
struct ReportEnrichments {
    #[serde(default)]
    claude: CountEnrichments,
    #[serde(default)]
    codex: CountEnrichments,
    #[serde(default)]
    pi: CountEnrichments,
    #[serde(default)]
    omp: CountEnrichments,
    #[serde(default)]
    agy: CountEnrichments,
    #[serde(default)]
    projects: BTreeMap<String, crate::report::ProjectMetrics>,
    #[serde(default)]
    problems: Vec<crate::report::Problem>,
    #[serde(default)]
    verification: Option<crate::verification::Summary>,
    #[serde(default)]
    about: BTreeMap<String, crate::about::About>,
}

impl ReportEnrichments {
    fn from_report(report: &crate::report::Report) -> Self {
        Self {
            claude: CountEnrichments::from_counts(&report.claude),
            codex: CountEnrichments::from_counts(&report.codex),
            pi: CountEnrichments::from_counts(&report.pi),
            omp: CountEnrichments::from_counts(&report.omp),
            agy: CountEnrichments::from_counts(&report.agy),
            projects: report.projects.clone(),
            problems: report.problems.clone(),
            verification: report.verification.clone(),
            about: BTreeMap::new(),
        }
    }

    fn apply_to(self, report: &mut crate::report::Report) -> BTreeMap<String, crate::about::About> {
        self.claude.apply_to(&mut report.claude);
        self.codex.apply_to(&mut report.codex);
        self.pi.apply_to(&mut report.pi);
        self.omp.apply_to(&mut report.omp);
        self.agy.apply_to(&mut report.agy);
        report.projects = self.projects;
        report.problems = self.problems;
        report.verification = self.verification;
        self.about
    }
}

/// Supply fresh observations, not the output of an earlier reconciliation.
/// Historical scans apply dismissal for display only and never write latest state.
pub(crate) fn reconcile(
    history: &mut History,
    scope: &Scope,
    items: &mut Vec<Recommendation>,
    report: &crate::report::Report,
    about: &BTreeMap<String, crate::about::About>,
    complete: bool,
) -> Result<crate::preferences::Ranking, String> {
    let end = report.window_end_exclusive;
    let mut ranking = crate::preferences::Ranking::default();
    ranking.priorities = crate::preferences::load(history)?;
    ranking.work = crate::preferences::load_work(history)?;
    ranking.applied = crate::impact::applied(history, scope)?;
    ranking.changes = crate::problem_changes::list(history, scope, end)?;
    let incoming = checked_items(items)?;
    let observed: BTreeSet<_> = incoming.keys().cloned().collect();
    let scope = scope_key(scope);
    let transaction = history
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ERROR)?;
    initialize(&transaction).map_err(|_| ERROR)?;
    let mut stored = load(&transaction, &scope)?;
    let latest: Option<(i64, u32)> = transaction
        .query_row(
            "SELECT seconds,nanos FROM recommendation_scans WHERE scope=?",
            [&scope],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|_| ERROR)?;
    let historical =
        latest.is_some_and(|latest| (end.timestamp(), end.timestamp_subsec_nanos()) < latest);
    let mut result = Vec::new();
    for (id, mut item) in incoming {
        item.state = match stored.get(&id).map(|previous| previous.state) {
            Some(State::Dismissed) => State::Dismissed,
            Some(State::Open | State::Resolved) | None => State::Open,
        };
        if historical {
            result.push(item);
        } else {
            stored.insert(id, item);
        }
    }
    if !historical {
        if stored.len() > ITEMS_MAX {
            return Err("local recommendation limit exceeded".into());
        }
        for item in stored.values_mut() {
            if complete && !observed.contains(&item.id) {
                item.state = State::Resolved;
                item.evidence.clear();
            }
            save(&transaction, &scope, item)?;
        }
        transaction.execute("INSERT INTO recommendation_scans VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET seconds=excluded.seconds,nanos=excluded.nanos",
            params![scope,end.timestamp(),end.timestamp_subsec_nanos()]).map_err(|_| ERROR)?;
        result = stored
            .into_values()
            .filter(|item| complete || observed.contains(&item.id) || item.state == State::Resolved)
            .collect();
        // Partial scans can leave older items in recommendation_state. Only reopen
        // the visible IDs, with any dismissals made since this report was saved.
        let ids: Vec<_> = result.iter().map(|item| &item.id).collect();
        let snapshot =
            serde_json::to_string(&(report, &report.diagnostics, ids)).map_err(|_| ERROR)?;
        transaction
            .execute(
                "INSERT OR REPLACE INTO scan_reports(scope, snapshot) VALUES(?, ?)",
                params![scope, snapshot],
            )
            .map_err(|_| ERROR)?;
        let mut enrichments = ReportEnrichments::from_report(report);
        enrichments.about = about.clone();
        let enrichments = serde_json::to_string(&enrichments).map_err(|_| ERROR)?;
        transaction
            .execute(
                "INSERT OR REPLACE INTO scan_report_enrichments(scope, payload) VALUES(?, ?)",
                params![scope, enrichments],
            )
            .map_err(|_| ERROR)?;
    }
    ranking.learn(&result);
    result.sort_by(|left, right| {
        rank(left.state)
            .cmp(&rank(right.state))
            .then_with(|| ranking.compare(left, right))
    });
    debug_assert!(result.iter().all(|item| match item.state {
        State::Resolved => item.evidence.is_empty() && !observed.contains(&item.id),
        State::Open | State::Dismissed => observed.contains(&item.id),
    }));
    transaction.commit().map_err(|_| ERROR)?;
    *items = result;
    Ok(ranking)
}

pub(crate) fn set_dismissed(
    history: &mut History,
    scope: &Scope,
    item: &Recommendation,
    dismissed: bool,
) -> Result<(), String> {
    check_item(item)?;
    let scope = scope_key(scope);
    let transaction = history
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ERROR)?;
    initialize(&transaction).map_err(|_| ERROR)?;
    let mut stored = load(&transaction, &scope)?;
    let mut current = stored.remove(&item.id).unwrap_or_else(|| item.clone());
    if current.state == State::Resolved {
        return Err("resolved recommendations cannot be dismissed or reopened manually".into());
    }
    if stored.len() == ITEMS_MAX {
        return Err("local recommendation limit exceeded".into());
    }
    current.state = if dismissed {
        State::Dismissed
    } else {
        State::Open
    };
    save(&transaction, &scope, &current)?;
    transaction.commit().map_err(|_| ERROR.into())
}

pub fn set_dismissed_at_home(
    home: &Path,
    scope: &Scope,
    item: &Recommendation,
    dismissed: bool,
) -> Result<(), String> {
    set_dismissed(&mut History::open(home)?, scope, item, dismissed)
}

impl crate::presidio::Settings {
    pub fn save(&self, tx: &rusqlite::Transaction<'_>) -> Result<(), String> {
        crate::presidio::Client::endpoint(&self.origin)?;
        let previous = Self::load(tx)?;
        if previous == *self {
            return Ok(());
        }
        if previous.scan_origin() != self.scan_origin() {
            invalidate_reports(tx)?;
            tx.execute("UPDATE sessions SET fingerprint=''", [])
                .map_err(|_| crate::presidio::SETTINGS_ERROR)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO local_presidio(id,origin,scans,text_checks,hooks) VALUES(1,?,?,?,?)",
            rusqlite::params![self.origin, self.scans, self.text_checks, self.hooks],
        )
        .map_err(|_| crate::presidio::SETTINGS_ERROR)?;
        Ok(())
    }
}

pub fn previous_scan(
    history: &History,
    scope: &Scope,
    end: Option<DateTime<Utc>>,
) -> Result<Option<crate::analysis::Analysis>, String> {
    let db = &history.connection;
    initialize(db).map_err(|_| ERROR)?;
    let Some(mut analysis) = saved_report(db, scope, end)? else {
        return Ok(None);
    };
    analysis.sessions_by_agent =
        crate::impact::sessions_by_agent(history, scope, &analysis.report)?;
    analysis.ranking.priorities = crate::preferences::load(history)?;
    analysis.ranking.work = crate::preferences::load_work(history)?;
    analysis.ranking.applied = crate::impact::applied(history, scope)?;
    analysis.ranking.changes =
        crate::problem_changes::list(history, scope, analysis.report.window_end_exclusive)?;
    analysis.ranking.learn(&analysis.recommendations);
    crate::analysis::withhold(&mut analysis);
    Ok(Some(analysis))
}

pub fn saved_report(
    db: &Connection,
    scope: &Scope,
    end: Option<DateTime<Utc>>,
) -> Result<Option<crate::analysis::Analysis>, String> {
    let key = scope_key(scope);
    let row: Option<(i64, u32, Option<String>)> = db
        .query_row(
            "SELECT seconds, nanos, snapshot FROM recommendation_scans
             LEFT JOIN scan_reports USING(scope) WHERE scope=?",
            [&key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| ERROR)?;
    let Some((seconds, nanos, snapshot)) = row else {
        return Ok(None);
    };
    let date = DateTime::<Utc>::from_timestamp(seconds, nanos).ok_or(ERROR)?;
    if end.is_some_and(|requested| requested != date) {
        return Ok(None);
    }
    let Some(snapshot) = snapshot else {
        return Err(format!(
            "Scan from {} has no saved report. Press r to refresh.",
            date.format("%d %b %Y")
        ));
    };
    let (mut report, diagnostics, ids): (
        crate::report::Report,
        crate::agent::Diagnostics,
        Vec<String>,
    ) = serde_json::from_str(&snapshot).map_err(|_| ERROR)?;
    if report.window_end_exclusive != date || report.schema_version != 1 || ids.len() > ITEMS_MAX {
        return Err(ERROR.into());
    }
    report.diagnostics = diagnostics;
    let mut about = BTreeMap::new();
    if let Ok(Some(payload)) = db
        .query_row(
            "SELECT payload FROM scan_report_enrichments WHERE scope=?",
            [&key],
            |row| row.get::<_, String>(0),
        )
        .optional()
        && let Ok(enrichments) = serde_json::from_str::<ReportEnrichments>(&payload)
    {
        about = enrichments.apply_to(&mut report);
    }
    let mut analysis = crate::analysis::Analysis::from(report);
    analysis.about = about;

    let mut stored = load(db, &key)?;
    for id in ids {
        analysis
            .recommendations
            .push(stored.remove(&id).ok_or(ERROR)?);
    }
    Ok(Some(analysis))
}

pub(crate) fn invalidate_reports(tx: &rusqlite::Transaction<'_>) -> Result<(), String> {
    initialize(tx).map_err(|_| ERROR)?;
    tx.execute_batch(
        "DELETE FROM scan_reports; DELETE FROM scan_report_enrichments; DELETE FROM recommendation_scans;",
    )
    .map_err(|_| ERROR.into())
}

pub fn initialize(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch("
        CREATE TABLE IF NOT EXISTS scan_reports (scope TEXT PRIMARY KEY, snapshot TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scan_report_enrichments (scope TEXT PRIMARY KEY, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS recommendation_scans (
            scope TEXT PRIMARY KEY, seconds INTEGER NOT NULL, nanos INTEGER NOT NULL CHECK(nanos BETWEEN 0 AND 999999999)
        );
        CREATE TABLE IF NOT EXISTS recommendation_state (
            scope TEXT NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL, agent TEXT NOT NULL,
            count INTEGER NOT NULL CHECK(count>=0), sessions INTEGER NOT NULL CHECK(sessions>=0),
            evidence TEXT NOT NULL, action TEXT NOT NULL, state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 2),
            PRIMARY KEY(scope,id)
        );
    ")
}

fn checked_items(items: &[Recommendation]) -> Result<BTreeMap<String, Recommendation>, String> {
    if items.len() > ITEMS_MAX {
        return Err("local recommendation limit exceeded".into());
    }
    let mut result = BTreeMap::new();
    for item in items {
        check_item(item)?;
        if result.insert(item.id.clone(), item.clone()).is_some() {
            return Err("duplicate local recommendation identifier".into());
        }
    }
    Ok(result)
}

fn check_item(item: &Recommendation) -> Result<(), String> {
    if item.id.len() > 128
        || !item.id.contains('-')
        || item.id.split('-').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
        || item.title.is_empty()
        || item.title.len() > 512
        || item.agent.is_empty()
        || item.agent.len() > 64
        || item.action.is_empty()
        || item.action.len() > 512
        || item.count > i64::MAX as u64
        || [&item.title, &item.agent, &item.action]
            .iter()
            .any(|label| label.chars().any(char::is_control))
    {
        return Err("invalid generated recommendation summary".into());
    }
    for evidence in &item.evidence {
        if evidence.session.is_empty()
            || evidence.session.len() > 64
            || !evidence
                .session
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || evidence.date.len() != 10
            || NaiveDate::parse_from_str(&evidence.date, "%Y-%m-%d").is_err()
            || evidence.count > i64::MAX as u64
        {
            return Err("invalid redacted recommendation evidence".into());
        }
    }
    Ok(())
}

fn rank(state: State) -> u32 {
    match state {
        State::Open => 0,
        State::Dismissed => 1,
        State::Resolved => 2,
    }
}

fn save(connection: &Connection, scope: &str, item: &Recommendation) -> Result<(), String> {
    let evidence = if item.state == State::Resolved {
        "[]".into()
    } else {
        let kept = item.evidence.len().min(EVIDENCE_MAX);
        serde_json::to_string(&item.evidence[..kept]).map_err(|_| ERROR)?
    };
    connection.execute("INSERT INTO recommendation_state VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET title=excluded.title,agent=excluded.agent,count=excluded.count,sessions=excluded.sessions,evidence=excluded.evidence,action=excluded.action,state=excluded.state",
        params![scope,item.id,item.title,item.agent,item.count as i64,item.sessions,evidence,item.action,rank(item.state)])
        .map_err(|_| ERROR)?;
    Ok(())
}

#[derive(Deserialize)]
struct StoredEvidence {
    session: String,
    date: String,
    count: u64,
}

fn load(connection: &Connection, scope: &str) -> Result<BTreeMap<String, Recommendation>, String> {
    let mut query = connection.prepare("SELECT id,title,agent,count,sessions,evidence,action,state FROM recommendation_state WHERE scope=? ORDER BY id LIMIT ?").map_err(|_| ERROR)?;
    let rows = query
        .query_map(params![scope, ITEMS_MAX as i64 + 1], |row| {
            Ok((
                Recommendation {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    agent: row.get(2)?,
                    count: u64::try_from(row.get::<_, i64>(3)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    sessions: row.get(4)?,
                    evidence: Vec::new(),
                    action: row.get(6)?,
                    state: match row.get::<_, u32>(7)? {
                        0 => State::Open,
                        1 => State::Dismissed,
                        2 => State::Resolved,
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    },
                },
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(|_| ERROR)?;
    let mut result = BTreeMap::new();
    for row in rows {
        if result.len() == ITEMS_MAX {
            return Err("local recommendation limit exceeded".into());
        }
        let (mut item, evidence) = row.map_err(|_| ERROR)?;
        if evidence.len() > 32_768 {
            return Err(ERROR.into());
        }
        let evidence: Vec<StoredEvidence> = serde_json::from_str(&evidence).map_err(|_| ERROR)?;
        if evidence.len() > EVIDENCE_MAX {
            return Err(ERROR.into());
        }
        item.evidence = evidence
            .into_iter()
            .map(|e| Evidence {
                session: e.session,
                date: e.date,
                count: e.count,
            })
            .collect();
        check_item(&item)?;
        if item.state == State::Resolved {
            item.evidence.clear();
        }
        result.insert(item.id.clone(), item);
    }
    Ok(result)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod properties {
    use super::*;
    use hegel::{TestCase, generators as gs};
    fn item(id: &str) -> Recommendation {
        Recommendation {
            id: id.into(),
            title: "Review tool retries".into(),
            agent: "pi".into(),
            count: 5,
            sessions: 2,
            evidence: vec![Evidence {
                session: "012345abcdef".into(),
                date: "2026-01-02".into(),
                count: 5,
            }],
            action: "Review the repeated tool failures before retrying.".into(),
            state: State::Open,
        }
    }

    fn time(seconds: i64) -> DateTime<Utc> {
        DateTime::UNIX_EPOCH + chrono::Duration::seconds(seconds)
    }

    #[hegel::test]
    fn only_complete_current_scans_resolve_and_dismissals_stay_scoped(tc: TestCase) {
        let home = tempfile::tempdir().unwrap();
        let mut history = History::open(home.path()).unwrap();
        let scopes = [Scope::User, Scope::Repo(home.path().into())];
        let mut expected = [None; 2];
        let mut latest = [0; 2];
        let steps = tc.draw(gs::vecs(gs::integers::<u8>()).min_size(1).max_size(18));
        for (index, step) in steps.into_iter().enumerate() {
            let slot = usize::from(step & 1);
            let scope = &scopes[slot];
            let observed = step & 2 != 0;
            let complete = step & 4 != 0;
            let end = if step & 8 == 0 { index as i64 + 1 } else { 0 };
            let historical = end < latest[slot];
            let mut items = if observed {
                vec![item("pi-recovery-tests")]
            } else {
                Vec::new()
            };
            let report = crate::scan::scan(home.path(), time(end)).unwrap();
            reconcile(
                &mut history,
                scope,
                &mut items,
                &report,
                &Default::default(),
                complete,
            )
            .unwrap();
            let visible = if observed {
                Some(if expected[slot] == Some(State::Dismissed) {
                    State::Dismissed
                } else {
                    State::Open
                })
            } else if !historical
                && expected[slot].is_some()
                && (complete || expected[slot] == Some(State::Resolved))
            {
                Some(State::Resolved)
            } else {
                None
            };
            assert_eq!(items.first().map(|r| r.state), visible);
            let saved = previous_scan(&history, scope, None).unwrap().unwrap();
            assert_eq!(saved.window_end_exclusive, time(latest[slot].max(end)));
            if !historical {
                assert_eq!(saved.recommendations, items);
            }
            if historical {
                continue;
            }
            latest[slot] = end;
            if observed || complete {
                expected[slot] = visible;
            }
            if observed && step & 16 != 0 {
                let dismiss = step & 32 == 0;
                set_dismissed(&mut history, scope, &items[0], dismiss).unwrap();
                expected[slot] = Some(if dismiss {
                    State::Dismissed
                } else {
                    State::Open
                });
            }
        }
    }
}
