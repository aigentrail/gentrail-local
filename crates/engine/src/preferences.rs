//! Personal priorities are local to this home, not a project or an export.
use crate::history::History;
use crate::taxonomy::{Goal, Recommendation, State};
use rusqlite::OptionalExtension;
use std::path::Path;

// Persistent bit positions. Append new choices without reordering these.
pub const GOALS: [Goal; 6] = [
    Goal::Corrections,
    Goal::Automation,
    Goal::Reliability,
    Goal::Cost,
    Goal::Safety,
    Goal::Team,
];
const ERROR: &str = "Cannot read or save recommendation priorities.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    Development,
    Infrastructure,
    Data,
    Research,
    Writing,
    Design,
    Other,
}

// Stored as a bit mask. Append new categories without changing this order.
pub const WORK: [Work; 7] = [
    Work::Development,
    Work::Infrastructure,
    Work::Data,
    Work::Research,
    Work::Writing,
    Work::Design,
    Work::Other,
];
impl Work {
    pub fn label(self) -> &'static str {
        match self {
            Self::Development => "Software development",
            Self::Infrastructure => "Infrastructure and DevOps",
            Self::Data => "Data science and machine learning",
            Self::Research => "Research and analysis",
            Self::Writing => "Writing and documentation",
            Self::Design => "Design and product",
            Self::Other => "Other",
        }
    }
    pub(crate) fn goals(self) -> &'static [Goal] {
        use Goal::*;
        match self {
            Self::Development => &[Reliability, Automation, Corrections],
            Self::Infrastructure => &[Reliability, Automation, Safety],
            Self::Data => &[Reliability, Automation, Cost],
            Self::Research => &[Corrections, Cost],
            Self::Writing => &[Corrections, Automation],
            Self::Design => &[Corrections, Team],
            Self::Other => &[],
        }
    }
}

pub fn load_work(history: &History) -> Result<Vec<Work>, String> {
    let db = &history.connection;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS work_preferences (
            id INTEGER PRIMARY KEY CHECK(id=1), categories INTEGER NOT NULL)",
    )
    .map_err(|_| ERROR)?;
    let bits: u32 = db
        .query_row(
            "SELECT categories FROM work_preferences WHERE id=1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ERROR)?
        .unwrap_or_default();
    Ok(WORK
        .into_iter()
        .enumerate()
        .filter_map(|(i, work)| (bits & (1 << i) != 0).then_some(work))
        .collect())
}

pub fn save_work(db: &rusqlite::Connection, work: &[Work]) -> Result<(), String> {
    let bits = WORK.iter().enumerate().fold(0u32, |bits, (i, w)| {
        bits | (u32::from(work.contains(w)) << i)
    });
    db.execute(
        "INSERT OR REPLACE INTO work_preferences(id,categories) VALUES(1,?)",
        [bits],
    )
    .map_err(|_| ERROR)?;
    Ok(())
}

impl Goal {
    pub fn label(self) -> &'static str {
        match self {
            Goal::Corrections => "Repeat myself less",
            Goal::Automation => "Automate routine work",
            Goal::Reliability => "Fix recurring failures",
            Goal::Cost => "Reduce token use",
            Goal::Safety => "Control sensitive actions",
            Goal::Team => "Improve team handoffs",
        }
    }
}

/// No row means the user hasn't seen setup. An empty selection keeps the default ranking.
pub fn load(history: &History) -> Result<Option<Vec<Goal>>, String> {
    let db = &history.connection;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS recommendation_preferences (
        id INTEGER PRIMARY KEY CHECK(id=1), goals INTEGER NOT NULL)",
    )
    .map_err(|_| ERROR)?;
    let selection: Option<u32> = db
        .query_row(
            "SELECT goals FROM recommendation_preferences WHERE id=1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ERROR)?;
    Ok(selection.map(|bits| {
        GOALS
            .into_iter()
            .enumerate()
            .filter_map(|(index, goal)| (bits & (1 << index) != 0).then_some(goal))
            .collect()
    }))
}

/// Feedback is rebuilt per scan from local decisions. Undo and restore remove the signal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ranking {
    pub work: Vec<Work>,
    pub priorities: Option<Vec<Goal>>,
    affinity: [i16; GOALS.len()],
    pub applied: std::collections::BTreeSet<String>,
    /// What the person did about named problems, by the ID of the problem.
    pub changes: std::collections::BTreeMap<String, crate::problem_changes::Change>,
}

impl Ranking {
    pub(crate) fn learn(&mut self, items: &[Recommendation]) {
        self.affinity.fill(0);
        for item in items {
            let weight = if item.state == State::Dismissed {
                -1
            } else if self.applied.contains(&item.id) {
                1
            } else {
                continue;
            };
            self.affinity[item.goal() as usize] += weight;
        }
    }

    pub fn compare(&self, left: &Recommendation, right: &Recommendation) -> std::cmp::Ordering {
        let score = |item: &Recommendation| {
            let goal = item.goal();
            (
                self.priorities
                    .as_deref()
                    .unwrap_or_default()
                    .contains(&goal),
                !self.applied.contains(&item.id),
                self.affinity[goal as usize].signum(),
                self.work.iter().any(|work| work.goals().contains(&goal)),
                item.sessions,
                item.count,
            )
        };
        score(right).cmp(&score(left)).then(left.id.cmp(&right.id))
    }
}

pub fn save(home: &Path, goals: &[Goal]) -> Result<(), String> {
    let history = History::open(home)?;
    save_goals(&history.connection, goals)
}

pub fn save_goals(db: &rusqlite::Connection, goals: &[Goal]) -> Result<(), String> {
    let bits = GOALS.iter().enumerate().fold(0u32, |mask, (index, goal)| {
        mask | (u32::from(goals.contains(goal)) << index)
    });
    db.execute(
        "INSERT OR REPLACE INTO recommendation_preferences(id,goals) VALUES(1,?)",
        [bits],
    )
    .map_err(|_| ERROR)?;
    Ok(())
}

/// Load the raw `local_setup` row gated by explicit `local_review_consent`:
/// - `Ok(None)`: setup has not been saved yet.
/// - `Ok(Some(None))`: setup saved as local-only (or without consent).
/// - `Ok(Some(Some(agent)))`: consented AI reviewer agent.
pub fn load_reviewer_row(history: &History) -> Result<Option<Option<crate::agent::Agent>>, String> {
    let db = &history.connection;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS local_setup (
            id INTEGER PRIMARY KEY CHECK(id=1), context INTEGER, agent TEXT
        );
        CREATE TABLE IF NOT EXISTS local_review_consent (
            id INTEGER PRIMARY KEY CHECK(id=1)
        )",
    )
    .map_err(|_| ERROR)?;
    // Older setup choices could be auto-selected from recent sessions.
    // Only choices saved after the provider disclosure authorize review.
    let row: Option<Option<String>> = db
        .query_row(
            "SELECT CASE WHEN EXISTS(SELECT 1 FROM local_review_consent WHERE id=1) THEN agent END FROM local_setup WHERE id=1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| ERROR)?;
    Ok(row.map(|agent| {
        agent
            .as_deref()
            .and_then(|name| crate::agent::Agent::parse(name).ok())
    }))
}

/// Load the saved consented reviewer for `home` without creating a database
/// if the user has never configured local history yet.
pub fn load_saved_reviewer(home: &Path) -> Result<Option<crate::agent::Agent>, String> {
    if !home.join(".gentrail").join("history.db").is_file() {
        return Ok(None);
    }
    let history = History::open(home)?;
    Ok(load_reviewer_row(&history)?.flatten())
}

/// Persist the chosen reviewer and consent marker inside an active transaction.
pub fn save_reviewer(
    tx: &rusqlite::Transaction<'_>,
    agent: Option<crate::agent::Agent>,
) -> Result<(), String> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS local_setup (
            id INTEGER PRIMARY KEY CHECK(id=1), context INTEGER, agent TEXT
        );
        CREATE TABLE IF NOT EXISTS local_review_consent (
            id INTEGER PRIMARY KEY CHECK(id=1)
        )",
    )
    .map_err(|_| ERROR)?;
    tx.execute(
        "INSERT INTO local_setup(id,agent) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET agent=excluded.agent",
        [agent.map(crate::agent::Agent::name)],
    )
    .map_err(|_| ERROR)?;
    if agent.is_some() {
        tx.execute(
            "INSERT OR IGNORE INTO local_review_consent(id) VALUES(1)",
            [],
        )
        .map_err(|_| ERROR)?;
    } else {
        tx.execute("DELETE FROM local_review_consent", [])
            .map_err(|_| ERROR)?;
    }
    Ok(())
}
