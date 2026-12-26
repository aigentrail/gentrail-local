//! Did something else get worse? The cost, the active time and the tests of the
//! sessions before and after a change.
//!
//! Like the main number, it never says that the change is the reason, and what
//! can't be counted is unknown with a reason. It has its own tables, so it can't
//! push the main number out of its row. Projects are kept only as a hash, to
//! compare like with like. They are never shown and never uploaded.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[path = "side_check_tests.rs"]
mod tests;

use crate::comparison::{Comparison, Measure, State, Trend, Window, cost, trend};
use crate::history::History;
use crate::recommendation_state::scope_key;
use crate::report::{Report, Source, format_count};
use crate::scope::Scope;
use crate::verification;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const ERROR: &str = "cannot read or update the local history";
/// Sessions with a known cost, and sessions, that each window needs.
const SESSIONS_MIN: u64 = 20;
/// Sessions with a known test state that each window needs.
const TESTED_MIN: u64 = 10;
/// A project is compared when both windows have this many of its sessions.
const PROJECT_SESSIONS_MIN: u32 = 5;
/// Room for about 12,000 sessions, below the size limit of the database.
const STORE_BYTES_MAX: usize = 786_432;
/// The name that a scan gives to sessions without a project.
const NO_PROJECT: &str = "other";

/// One session, as short as it can be stored.
#[derive(Serialize, Deserialize)]
struct Row(
    Source,
    /// A hash of the project name.
    Option<u32>,
    /// The first event, in milliseconds.
    i64,
    /// Micro-dollars.
    Option<u64>,
    /// Active seconds.
    u64,
    /// `None` without an edit.
    Option<verification::State>,
    /// The places of its models in [`Sample::prices`].
    Vec<u16>,
);

/// The sessions that one scan saw.
#[derive(Default, Serialize, Deserialize)]
struct Sample {
    /// Models with their list prices.
    prices: Vec<(String, String)>,
    /// `None` when there were too many to keep.
    rows: Option<Vec<Row>>,
}

fn initialize(db: &Connection) -> Result<(), String> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS side_scans (
            scope TEXT PRIMARY KEY, ended INTEGER NOT NULL, data TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS side_baselines (
            scope TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(scope,id));",
    )
    .map_err(|_| ERROR.into())
}

fn project_key(name: &str) -> Option<u32> {
    let hash = Sha256::digest(name.as_bytes());
    (name != NO_PROJECT).then(|| u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]))
}

fn sample(report: &Report) -> Sample {
    let checks = report.facts.checks.iter();
    let states = verification::states(checks.map(|(agent, checks)| (*agent, checks)));
    let mut prices = Vec::new();
    let mut places = BTreeMap::new();
    let mut rows = Vec::new();
    for session in &report.facts.sessions {
        let Some(first) = session.first else {
            continue;
        };
        let models = session
            .prices()
            .filter_map(|price| {
                let place = *places.entry(price.0.clone()).or_insert_with(|| {
                    prices.push(price);
                    prices.len() - 1
                });
                u16::try_from(place).ok()
            })
            .collect();
        rows.push(Row(
            session.agent,
            project_key(&session.project),
            first.timestamp_millis(),
            session.cost_micros,
            session.active_ms / 1000,
            session.check.and_then(|check| states.get(&check)).copied(),
            models,
        ));
    }
    Sample {
        prices,
        rows: Some(rows),
    }
}

/// Keeps the sessions of a complete scan. An older scan changes nothing.
pub(crate) fn record(history: &History, scope: &Scope, report: &Report) -> Result<(), String> {
    let db = &history.connection;
    initialize(db)?;
    let mut data = serde_json::to_string(&sample(report)).map_err(|_| ERROR)?;
    if data.len() > STORE_BYTES_MAX {
        data = serde_json::to_string(&Sample::default()).map_err(|_| ERROR)?;
    }
    db.execute(
        "INSERT INTO side_scans VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET
         ended=excluded.ended,data=excluded.data WHERE excluded.ended>=ended",
        params![
            scope_key(scope),
            report.window_end_exclusive.timestamp_millis(),
            data
        ],
    )
    .map_err(|_| ERROR)?;
    Ok(())
}

/// Keeps the sessions of the scan that ended at `end` as the ones from before
/// the change `id`.
pub(crate) fn keep_before(
    db: &Connection,
    scope: &Scope,
    id: &str,
    end: DateTime<Utc>,
) -> Result<(), String> {
    initialize(db)?;
    let scope = scope_key(scope);
    db.execute(
        "DELETE FROM side_baselines WHERE scope=? AND id=?",
        params![scope, id],
    )
    .map_err(|_| ERROR)?;
    db.execute(
        "INSERT INTO side_baselines SELECT scope,?,data FROM side_scans WHERE scope=? AND ended=?",
        params![id, scope, end.timestamp_millis()],
    )
    .map_err(|_| ERROR)?;
    Ok(())
}

fn load(db: &Connection, sql: &str, params: impl rusqlite::Params) -> Option<Sample> {
    let data: Option<String> = db
        .query_row(sql, params, |row| row.get(0))
        .optional()
        .ok()?;
    serde_json::from_str(&data?).ok()
}

impl Comparison {
    /// Fills [`Comparison::side`]. It stays empty when it can't be read, so that
    /// the main number always shows.
    pub(crate) fn add_side(&mut self, db: &Connection, scope: &Scope, id: &str, agents: &[Source]) {
        if !matches!(self.state, State::Early | State::Ready) {
            return;
        }
        let scope = scope_key(scope);
        let before = load(
            db,
            "SELECT data FROM side_baselines WHERE scope=? AND id=?",
            params![scope, id],
        );
        let after = load(
            db,
            "SELECT data FROM side_scans WHERE scope=? AND ended=?",
            params![scope, self.end.timestamp_millis()],
        );
        if let (Some(before), Some(after)) = (before, after) {
            self.side = lines(self, &before, &after, agents);
        }
    }
}

/// The sessions of one window that are compared.
struct Side<'a> {
    prices: &'a [(String, String)],
    rows: Vec<&'a Row>,
}

impl Side<'_> {
    fn sessions(&self) -> u64 {
        self.rows.len() as u64
    }

    fn projects(&self) -> BTreeMap<u32, u32> {
        let mut projects = BTreeMap::new();
        for project in self.rows.iter().filter_map(|row| row.1) {
            *projects.entry(project).or_default() += 1;
        }
        projects
    }

    /// The median of a number of each session.
    fn median(&self, start: DateTime<Utc>, value: impl Fn(&Row) -> Option<u64>) -> Window {
        let mut window = Window::new(start, start);
        for row in &self.rows {
            if let Some(value) = value(row) {
                window.add_cost(value);
            }
        }
        window.use_median();
        window
    }

    /// The prices of the models in the sessions with a known cost.
    fn used_prices(&self) -> BTreeMap<&str, &str> {
        let used: BTreeSet<u16> = self
            .rows
            .iter()
            .filter(|row| row.3.is_some())
            .flat_map(|row| row.6.iter().copied())
            .collect();
        used.into_iter()
            .filter_map(|place| self.prices.get(usize::from(place)))
            .map(|(model, price)| (model.as_str(), price.as_str()))
            .collect()
    }
}

/// Keeps the sessions of the projects that both windows have enough of. An error
/// is the line to show when they are too few to stand for the windows.
fn same_work<'a>(before: &mut Side<'a>, after: &mut Side<'a>) -> Result<(), &'static str> {
    let (earlier, later) = (before.projects(), after.projects());
    let shared: BTreeSet<u32> = earlier
        .iter()
        .filter(|(project, sessions)| {
            **sessions >= PROJECT_SESSIONS_MIN
                && later.get(project).copied().unwrap_or(0) >= PROJECT_SESSIONS_MIN
        })
        .map(|(&project, _)| project)
        .collect();
    for side in [before, after] {
        let all = side.sessions();
        let unnamed = side.rows.iter().filter(|row| row.1.is_none()).count() as u64;
        side.rows
            .retain(|row| row.1.is_some_and(|project| shared.contains(&project)));
        if side.sessions() * 2 < all {
            return Err(if unnamed * 2 > all {
                "Also in these sessions: unknown. Most have no project, so they can't be compared."
            } else {
                "The work was too different to compare the rest."
            });
        }
    }
    Ok(())
}

/// Why a window holds too few for a line.
fn too_few(before: u64, after: u64, minimum: u64) -> Option<String> {
    let count = format_count;
    if before < minimum {
        Some(format!(
            "Not enough sessions before the change ({} of {minimum})",
            count(before)
        ))
    } else if after < minimum {
        Some(format!(
            "Not enough sessions yet ({} of {minimum})",
            count(after)
        ))
    } else {
        None
    }
}

/// Both values. Only a finished comparison says when they don't differ.
fn values(
    comparison: &Comparison,
    measure: Measure,
    before: &Window,
    after: &Window,
) -> &'static str {
    if comparison.state == State::Ready && trend(measure, before, after) == Trend::NoClearChange {
        "no clear change, "
    } else {
        ""
    }
}

fn cost_line(comparison: &Comparison, before: &Side, after: &Side) -> String {
    let start = comparison.started;
    let earlier = before.median(start, |row| row.3);
    let later = after.median(start, |row| row.3);
    let left_out = |side: &Side, window: &Window| side.sessions() - window.of;
    let (first, second) = (left_out(before, &earlier), left_out(after, &later));
    let repriced = {
        let now = after.used_prices();
        let mut then = before.used_prices().into_iter();
        then.any(|(model, price)| now.get(model).is_some_and(|&now| now != price))
    };
    let mut line = match too_few(earlier.of, later.of, SESSIONS_MIN) {
        Some(why) => format!("Cost: {why}"),
        None if repriced => return "Cost: unknown. The list price of a model changed.".into(),
        None => format!(
            "Cost: {}{} → {} per session (median)",
            values(comparison, Measure::SessionCosts, &earlier, &later),
            cost(earlier.amount),
            cost(later.amount)
        ),
    };
    if first + second > 0 {
        line.push_str(&format!(
            ". Left out without a known cost: {} and {}",
            format_count(first),
            format_count(second)
        ));
    }
    line
}

fn minutes(seconds: u64) -> String {
    if seconds < 60 {
        "under 1 min".into()
    } else {
        format!("{} min", format_count((seconds + 30) / 60))
    }
}

fn time_line(comparison: &Comparison, before: &Side, after: &Side) -> String {
    if let Some(why) = too_few(before.sessions(), after.sessions(), SESSIONS_MIN) {
        return format!("Active time: {why}");
    }
    let start = comparison.started;
    let earlier = before.median(start, |row| Some(row.4));
    let later = after.median(start, |row| Some(row.4));
    format!(
        "Active time: {}{} → {} per session (median)",
        values(comparison, Measure::SessionCosts, &earlier, &later),
        minutes(earlier.amount),
        minutes(later.amount)
    )
}

/// Verified sessions, sessions with a known state, unknown ones, and the reasons.
fn tested(side: &Side) -> (u32, u32, u32, BTreeMap<verification::Reason, u32>) {
    let (mut verified, mut known, mut unknown) = (0, 0, 0);
    let mut reasons = BTreeMap::new();
    for state in side.rows.iter().filter_map(|row| row.5) {
        match state {
            verification::State::Verified => (verified, known) = (verified + 1, known + 1),
            verification::State::NotVerified => known += 1,
            verification::State::Unknown(reason) => {
                unknown += 1;
                *reasons.entry(reason).or_default() += 1;
            }
        }
    }
    (verified, known, unknown, reasons)
}

fn tested_line(comparison: &Comparison, before: &Side, after: &Side) -> String {
    let (verified, known, unknown, mut reasons) = tested(before);
    let (verified_after, known_after, unknown_after, more) = tested(after);
    for (reason, sessions) in more {
        *reasons.entry(reason).or_default() += sessions;
    }
    if known + known_after + unknown + unknown_after == 0 {
        return "Tested after the last edit: no sessions with edits.".into();
    }
    let count = |sessions: u32| format_count(u64::from(sessions));
    let mut line = match too_few(u64::from(known), u64::from(known_after), TESTED_MIN) {
        Some(why) => format!("Tested after the last edit: {why}"),
        None => {
            let start = comparison.started;
            let earlier = Window::sessions(start, start, verified, known);
            let later = Window::sessions(start, start, verified_after, known_after);
            // As in a scan, a share means little when most states are unknown.
            let verdict = if comparison.state == State::Ready
                && (unknown > known || unknown_after > known_after)
            {
                "too many unknown to compare, "
            } else {
                values(comparison, Measure::Matches, &earlier, &later)
            };
            format!(
                "Tested after the last edit: {verdict}{} of {} → {} of {} verified",
                count(verified),
                count(known),
                count(verified_after),
                count(known_after)
            )
        }
    };
    if let Some((reason, _)) = reasons.iter().max_by_key(|(_, sessions)| **sessions) {
        line.push_str(&format!(
            ". Unknown: {} and {}, mostly {}",
            count(unknown),
            count(unknown_after),
            reason.text()
        ));
    }
    line
}

fn lines(
    comparison: &Comparison,
    before: &Sample,
    after: &Sample,
    agents: &[Source],
) -> Vec<String> {
    let (Some(earlier), Some(later)) = (&before.rows, &after.rows) else {
        return vec!["Also in these sessions: unknown. There were too many to keep.".into()];
    };
    let ours = |row: &&Row| agents.is_empty() || agents.contains(&row.0);
    let started = comparison.started.timestamp_millis();
    let mut before = Side {
        prices: &before.prices,
        rows: earlier.iter().filter(ours).collect(),
    };
    let mut after = Side {
        prices: &after.prices,
        rows: later
            .iter()
            .filter(ours)
            .filter(|row| row.2 >= started)
            .collect(),
    };
    // With fewer, no line can show, and projects say nothing yet.
    if before.sessions().min(after.sessions()) >= TESTED_MIN
        && let Err(line) = same_work(&mut before, &mut after)
    {
        return vec![line.into()];
    }
    let mut lines = vec![format!(
        "Also in these sessions ({} before, {} after):",
        format_count(before.sessions()),
        format_count(after.sessions())
    )];
    if comparison.measure != Measure::SessionCosts {
        lines.push(cost_line(comparison, &before, &after));
    }
    lines.push(time_line(comparison, &before, &after));
    lines.push(tested_line(comparison, &before, &after));
    lines
}
