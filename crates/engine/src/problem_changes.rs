//! What a person did about a named problem, and the numbers before and after.
//!
//! There is nothing to apply for these. The person changes a setting of the agent
//! and says so here. The names stay in the local history and on the screen.

use crate::comparison::{Comparison, Reason, Window, compare};
use crate::findings::{Facts, Problem, calls_of, plain_name};
use crate::history::History;
use crate::priced_late::priced_late;
use crate::report::{CallOutcomes, Report, Source};
use crate::scope::{Scope, scope_key};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const ERROR: &str = "cannot read or update the changes to named problems";
const ROW_BYTES_MAX: usize = 524_288;

type Counted = Result<Window, Reason>;

/// A named problem that the person says they did something about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// As it was when they said so.
    pub problem: Problem,
    pub comparison: Comparison,
}

#[derive(Serialize, Deserialize)]
struct Row {
    problem: Problem,
    /// The end of the last scan, and what it counted.
    end: DateTime<Utc>,
    counted: Counted,
    /// What was counted before the first change.
    before: Option<Counted>,
    /// `None` while the person has not made the change.
    started: Option<DateTime<Utc>>,
}

/// What the problem is measured by, in the sessions that started in this time.
/// `before` is what it is compared with.
fn count(
    facts: &Facts,
    problem: &Problem,
    (start, end): (DateTime<Utc>, DateTime<Utc>),
    before: Option<&Counted>,
) -> Counted {
    let mut window = Window::new(start, end);
    let agents = problem.agents();
    let sessions = || {
        facts.sessions.iter().filter_map(|session| {
            let ours = agents.is_empty() || agents.contains(&session.agent);
            Some((session, session.first.filter(|&at| ours && at >= start)?))
        })
    };
    match problem {
        Problem::FailingModel { model, .. } => {
            for (session, _) in sessions() {
                let mut calls = CallOutcomes::default();
                for (name, seen) in &session.calls {
                    if plain_name(name) == *model {
                        calls.merge(seen);
                    }
                }
                window.add_share(calls.failed, calls.calls);
            }
        }
        Problem::FailingTool { tool, .. } => {
            for (agent, first, tools) in &facts.tools {
                if agents.contains(agent) && first.is_some_and(|first| first >= start) {
                    let calls = calls_of(tools, tool);
                    window.add_share(calls.failed, calls.calls);
                }
            }
        }
        Problem::BackgroundSpend { purpose, .. } => {
            let mut days = BTreeMap::<_, u64>::new();
            for (session, first) in sessions() {
                let cost = days.entry(first.date_naive()).or_default();
                for (name, usage) in &session.supporting {
                    if plain_name(name) != *purpose {
                        continue;
                    }
                    if usage.unpriced_tokens > 0 {
                        return Err(Reason::CostUnknown);
                    }
                    *cost += usage.cost_micros;
                    window.prices.extend(session.prices());
                }
            }
            days.into_values().for_each(|cost| window.add_cost(cost));
        }
        Problem::ApprovalDeadEnd { tool, .. } => {
            for (agent, first, tools) in &facts.approvals {
                if let Some(seen) = tools.get(tool)
                    && agents.contains(agent)
                    && *first >= start
                {
                    window.add_share(seen.denied_no_ui, seen.requests);
                }
            }
        }
        Problem::SessionCosts { .. } => {
            // The costs of more agents would look like the result of the change.
            let old = before
                .is_some_and(|before| matches!(before, Ok(before) if !before.reads_antigravity));
            window.reads_antigravity = !old;
            for (session, _) in sessions() {
                let known = !(old && session.agent == Source::Agy);
                match session.cost_micros.filter(|_| known) {
                    Some(cost) => window.add_cost(cost),
                    None => window.unknown += 1,
                }
                if known {
                    window.prices.extend(session.compared_prices());
                }
            }
            window.use_median();
        }
        Problem::Repeated {
            what,
            name,
            project,
            ..
        } => {
            let matched: BTreeSet<_> = crate::repeats::seen(facts)
                .into_iter()
                .filter(|item| {
                    item.what == *what
                        && item.name == name
                        && (project.is_empty() || item.project == project)
                })
                .map(|item| item.session)
                .collect();
            let owners = crate::verification::sessions_of(&facts.checks);
            for (session, _) in sessions() {
                // The files of subagents belong to the session above them.
                if let Some(place) = session.check.filter(|&place| owners[place] == place)
                    && (project.is_empty() || session.project == *project)
                {
                    window.add_share(u64::from(matched.contains(&place)), 1);
                }
            }
        }
    }
    Ok(window)
}

/// Adds to costs from before, which an older version saved without the names of the
/// models that had no price, those that have one since. The sessions of this scan
/// tell which: some are still from before, and some are the ones to compare with.
fn name_unpriced(facts: &Facts, row: &mut Row) {
    let Some(Ok(before)) = &mut row.before else {
        return;
    };
    let costs = matches!(row.problem, Problem::SessionCosts { .. });
    if !costs || before.names_unpriced || before.unknown == 0 {
        return;
    }
    for session in &facts.sessions {
        // Without the costs of Antigravity, both numbers leave its sessions out.
        if before.reads_antigravity || session.agent != Source::Agy {
            let late = session.models.iter().filter(|model| priced_late(model));
            let late = late.map(|model| (model.clone(), String::new()));
            before.prices.extend(late);
        }
    }
}

fn load(db: &Connection, scope: &Scope) -> Result<BTreeMap<String, Row>, String> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS problem_changes (
            scope TEXT NOT NULL, id TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY(scope,id))",
    )
    .map_err(|_| ERROR)?;
    let mut query = db
        .prepare("SELECT id,state FROM problem_changes WHERE scope=?")
        .map_err(|_| ERROR)?;
    let rows = query
        .query_map([scope_key(scope)], |row| {
            Ok((row.get(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|_| ERROR)?;
    let mut changes = BTreeMap::new();
    for row in rows {
        let (id, state) = row.map_err(|_| ERROR)?;
        // A later version can write what this one can't read. That is no change here.
        if let Ok(state) = serde_json::from_str(&state) {
            changes.insert(id, state);
        }
    }
    Ok(changes)
}

fn save(db: &Connection, scope: &Scope, id: &str, row: &Row) -> Result<(), String> {
    let state = serde_json::to_string(row).map_err(|_| ERROR)?;
    // Too many sessions to keep. The old row then says that it wasn't scanned.
    if state.len() <= ROW_BYTES_MAX {
        db.execute(
            "INSERT OR REPLACE INTO problem_changes VALUES(?,?,?)",
            params![scope_key(scope), id, state],
        )
        .map_err(|_| ERROR)?;
    }
    Ok(())
}

/// Keeps what this scan counted, for each problem it found and for each change.
/// An older scan changes nothing.
pub(crate) fn record(
    history: &mut History,
    scope: &Scope,
    report: &Report,
    complete: bool,
) -> Result<(), String> {
    let end = report.window_end_exclusive;
    let db = history
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ERROR)?;
    let mut rows = load(&db, scope)?;
    if rows.values().any(|row| row.end > end) {
        return Ok(());
    }
    for (id, _) in rows.extract_if(.., |_, row| row.started.is_none() && row.before.is_none()) {
        db.execute(
            "DELETE FROM problem_changes WHERE scope=? AND id=?",
            params![scope_key(scope), id],
        )
        .map_err(|_| ERROR)?;
    }
    for problem in &report.problems {
        let row = rows
            .entry(problem.id())
            .or_insert_with(|| Row::new(problem));
        if row.started.is_none() {
            row.problem = problem.clone();
        }
    }
    for (id, mut row) in rows {
        let start = row.started.map_or(report.window_start, |started| {
            started.max(report.window_start)
        });
        name_unpriced(&report.facts, &mut row);
        row.end = end;
        row.counted = if complete {
            count(
                &report.facts,
                &row.problem,
                (start, end),
                row.before.as_ref(),
            )
        } else {
            Err(Reason::IncompleteScan)
        };
        save(&db, scope, &id, &row)?;
    }
    db.commit().map_err(|_| ERROR.into())
}

impl Row {
    fn new(problem: &Problem) -> Self {
        Self {
            problem: problem.clone(),
            end: DateTime::UNIX_EPOCH,
            counted: Err(Reason::NotScanned),
            before: None,
            started: None,
        }
    }
}

/// "I did this". `end` is the end of the scan that the person looks at. The first
/// numbers from before stay, as for a suggestion that is applied again.
pub fn mark(
    home: &Path,
    scope: &Scope,
    problem: &Problem,
    end: DateTime<Utc>,
    started: DateTime<Utc>,
) -> Result<(), String> {
    if end > started {
        return Err("cannot track a future scan".into());
    }
    update(home, scope, problem, |db, row| {
        if row.started.is_some() {
            return Ok(());
        }
        if row.before.is_none() && row.end == end {
            row.before = Some(row.counted.clone());
            crate::side_check::keep_before(db, scope, &problem.id(), end)?;
        }
        row.started = Some(started);
        Ok(())
    })
}

/// "I changed it back". When it was a slip, corrected before the next scan, a
/// later change takes new numbers from before.
pub fn unmark(
    home: &Path,
    scope: &Scope,
    problem: &Problem,
    now: DateTime<Utc>,
) -> Result<(), String> {
    update(home, scope, problem, |_, row| {
        let slip = row
            .started
            .is_some_and(|started| row.end <= started && now - started < Duration::days(1));
        if slip {
            row.before = None;
        }
        row.started = None;
        Ok(())
    })
}

fn update(
    home: &Path,
    scope: &Scope,
    problem: &Problem,
    change: impl FnOnce(&Connection, &mut Row) -> Result<(), String>,
) -> Result<(), String> {
    let mut history = History::open(home)?;
    // A scan can finish at the same time.
    let db = history
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| ERROR)?;
    let id = problem.id();
    let mut row = load(&db, scope)?
        .remove(&id)
        .unwrap_or_else(|| Row::new(problem));
    change(&db, &mut row)?;
    save(&db, scope, &id, &row)?;
    db.commit().map_err(|_| ERROR.into())
}

/// The changes that the person has made, by the ID of the problem.
pub fn list(
    history: &History,
    scope: &Scope,
    end: DateTime<Utc>,
) -> Result<BTreeMap<String, Change>, String> {
    let rows = load(&history.connection, scope)?.into_iter();
    Ok(rows
        .filter_map(|(id, row)| {
            let started = row.started?;
            let before = row.before.unwrap_or(Err(Reason::NoBaseline));
            let after = if row.end == end && end > started {
                row.counted
            } else {
                Err(Reason::NotScanned)
            };
            let mut comparison = compare(
                row.problem.measure(),
                started,
                end,
                before.map_err(|reason| match reason {
                    Reason::CostUnknown => reason,
                    _ => Reason::NoBaseline,
                }),
                after,
            );
            let problem = row.problem;
            comparison.add_side(&history.connection, scope, &id, &problem.agents());
            Some((
                id,
                Change {
                    problem,
                    comparison,
                },
            ))
        })
        .collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::report::{ProjectMetrics, Projects};
    use crate::usage::{Response, Tokens};

    // Regression: numbers from before that a version without the costs of Antigravity
    // saved would show its cheap sessions as the result of the change.
    #[test]
    fn numbers_from_before_are_compared_with_the_same_agents() {
        let start = DateTime::UNIX_EPOCH;
        let mut facts = Facts::default();
        for agent in [Source::Claude, Source::Agy] {
            let mut metrics = ProjectMetrics {
                sessions: 1,
                span: Some((start, start)),
                ..ProjectMetrics::default()
            };
            Response {
                model: Some("claude-sonnet-5-6".into()),
                tokens: Tokens {
                    input: 1_000,
                    ..Tokens::default()
                },
                ..Response::default()
            }
            .add_to(&mut metrics);
            facts.add(agent, &Projects::from([("other".to_owned(), metrics)]));
        }
        let problem = Problem::SessionCosts {
            priced: 0,
            unknown: 0,
            total_micros: 0,
            top_sessions: 0,
            top_micros: 0,
            sessions: Vec::new(),
        };
        let count = |before: Option<&Counted>| {
            let window = count(&facts, &problem, (start, start), before).unwrap();
            (window.of, window.unknown, window.reads_antigravity)
        };
        assert_eq!(count(None), (2, 0, true));
        let new = Window::new(start, start);
        let mut old = serde_json::to_value(&new).unwrap();
        old.as_object_mut().unwrap().remove("reads_antigravity");
        assert_eq!(count(Some(&Ok(new))), (2, 0, true));
        assert_eq!(
            count(Some(&Ok(serde_json::from_value(old).unwrap()))),
            (1, 1, false)
        );
    }
}
