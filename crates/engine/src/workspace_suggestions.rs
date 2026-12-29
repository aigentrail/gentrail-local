//! The state of the suggestions that a workspace asked this computer to review.
//!
//! The workspace names only a kind and an agent. This module keeps what the
//! person decided and reads the instruction file again to say what is true now.
//! The report holds numbers, times and words from fixed lists, never text.
use std::path::Path;

use chrono::{DateTime, Duration, SubsecRound, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::analysis::{Recommendation, SharedKind};
use crate::comparison::{COMPARE_DAYS, Reason, State, Window};
use crate::history::History;
use crate::report::Source;
use crate::scope::Scope;
use crate::{artifact, impact};

const ERROR: &str = "cannot read or update the suggestions from your workspace";
/// The version of the rule that the local scan counts with.
const RULE_VERSION: u32 = 1;
const SCOPE: &Scope = &Scope::User;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestState {
    Sent,
    Dismissed,
    /// The workspace no longer lists it for this login.
    Gone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub state: RequestState,
    pub at: DateTime<Utc>,
}

/// What a list from the workspace says about one suggestion. There is no place
/// for a title, a text or a command.
#[derive(Clone, Debug, PartialEq)]
pub struct Listed {
    pub id: String,
    pub agent: Option<Source>,
    pub kind: Option<SharedKind>,
    pub request: Request,
    /// What the workspace says about it.
    pub theirs: Option<Theirs>,
    /// The last report that the workspace keeps for this login.
    pub reported: Option<Report>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub rule_version: u32,
    pub from: Option<String>,
    pub to: Option<String>,
    pub count: Option<u64>,
    pub sessions: Option<u64>,
    pub covers: Option<String>,
    pub reason: Option<String>,
}

/// What the workspace counted itself, how sure it is and what it costs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Theirs {
    #[serde(flatten)]
    pub evidence: Evidence,
    #[serde(default)]
    pub confidence: Option<String>,
    #[serde(default)]
    pub usd_per_month: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct At {
    pub at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    #[default]
    None,
    Applied,
    RolledBack,
    Changed,
    Failed,
    Unsupported,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Implementation {
    pub state: Change,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub checked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Measured {
    #[default]
    None,
    Collecting,
    Ready,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    pub sessions: u64,
    pub matched: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub state: Measured,
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub before: Option<Sample>,
    #[serde(default)]
    pub after: Option<Sample>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// The whole state of one suggestion on this computer. It goes to the workspace
/// as it is, with the schema version and the sequence number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub evidence: Evidence,
    #[serde(default)]
    pub confidence: Option<String>,
    #[serde(default)]
    pub approval: Option<At>,
    #[serde(default)]
    pub dismissal: Option<At>,
    #[serde(default)]
    pub implementation: Option<Implementation>,
    #[serde(default)]
    pub rollback: Option<At>,
    #[serde(default)]
    pub outcome: Option<Outcome>,
}

impl Evidence {
    /// The count in words. An unknown count is never 0, and says why.
    pub fn text(&self) -> String {
        let dates = match (&self.from, &self.to) {
            (Some(from), Some(to)) => format!(", {from} to {to}"),
            _ => String::new(),
        };
        let Some(count) = self.count else {
            return match self.reason.as_deref() {
                Some("not_scanned") if dates.is_empty() => "Not known yet: run a new scan".into(),
                Some("not_scanned") => format!("Not known: the scan found no sessions{dates}"),
                Some("incomplete_data") => {
                    format!(
                        "Not known: no match found, but some records could not be checked{dates}"
                    )
                }
                Some("no_report") => "Not known: no report yet".into(),
                Some("old_report") => "Not known: the last report is too old to have it".into(),
                _ => "Not known".into(),
            };
        };
        let plural = |n: u64| if n == 1 { "" } else { "es" };
        let mut text = format!("{count} match{}", plural(count));
        match self.sessions {
            Some(1) => text.push_str(" in 1 session"),
            Some(sessions) => text.push_str(&format!(" in {sessions} sessions")),
            None => text.push_str(", sessions not counted"),
        }
        text.push_str(&dates);
        match self.covers.as_deref() {
            Some("all_agents") => text.push_str(", all agents together"),
            Some("agent") => text.push_str(", this agent only"),
            _ => {}
        }
        text
    }
}

impl Report {
    pub fn change(&self) -> Change {
        self.implementation
            .as_ref()
            .map_or(Change::None, |implementation| implementation.state)
    }

    /// Where a request of this time stands.
    fn status(&self, requested: DateTime<Utc>) -> Status {
        // A failure, a "no" or an undo from before the latest send does not
        // answer it.
        let answers = |at: Option<DateTime<Utc>>| at.is_some_and(|at| at >= requested);
        let checked_at = self
            .implementation
            .as_ref()
            .and_then(|implementation| implementation.checked_at);
        match self.change() {
            Change::Applied => Status::Applied,
            Change::Changed => Status::Changed,
            Change::Failed if checked_at.is_none() || answers(checked_at) => Status::Failed,
            Change::Unsupported => Status::Unsupported,
            _ if answers(self.dismissal.map(|dismissal| dismissal.at)) => Status::Dismissed,
            Change::RolledBack if answers(self.rollback.map(|rollback| rollback.at)) => {
                Status::RolledBack
            }
            _ => Status::Waiting,
        }
    }

    /// Up to 0.8.16 a review of a file that cannot be changed was kept as a
    /// failure, before the person decided. A real one follows an approval.
    fn undecided(&self) -> bool {
        self.change() == Change::Failed && self.approval.is_none()
    }
}

/// What the person did, or what went wrong, since the last look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Approved,
    Dismissed,
    Restored,
    /// The file could not be changed.
    WriteFailed,
}

/// The one word for what a suggestion waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Waiting,
    Applied,
    Changed,
    Failed,
    Unsupported,
    Dismissed,
    RolledBack,
}

/// One suggestion with its local state.
#[derive(Clone, Debug)]
pub struct Entry {
    pub id: String,
    pub agent: Option<Source>,
    pub kind: Option<SharedKind>,
    pub request: Request,
    /// What the workspace says about it.
    pub theirs: Option<Theirs>,
    /// What the last local scan counted, and how sure that is.
    pub here: (Evidence, Option<String>),
    pub report: Option<Report>,
    pub seq: i64,
    /// The workspace has the report.
    pub sent: bool,
    /// The login that the workspace listed it for.
    pub login: String,
}

impl Entry {
    pub fn status(&self) -> Status {
        if self.kind.is_none() || self.agent.is_none() {
            return Status::Unsupported;
        }
        self.report
            .as_ref()
            .map_or(Status::Waiting, |report| report.status(self.request.at))
    }

    /// Whether the workspace view has a row for it. A request that was
    /// dismissed on the web stays only while the change is in the file.
    pub fn listed(&self) -> bool {
        match self.request.state {
            RequestState::Sent => true,
            RequestState::Dismissed => self.status() == Status::Applied,
            RequestState::Gone => false,
        }
    }

    /// What the person reads about its state.
    pub fn state_text(&self) -> &'static str {
        let reason = self
            .report
            .as_ref()
            .and_then(|report| report.implementation.as_ref())
            .and_then(|implementation| implementation.reason.as_deref());
        match self.status() {
            Status::Waiting => "Waiting for your review",
            Status::Applied if self.request.state == RequestState::Dismissed => {
                "Applied. You dismissed it on the web. Undo it on the computer."
            }
            Status::Applied => "Applied, checked",
            Status::Changed if reason == Some("edited_by_hand") => "Edited by hand",
            Status::Changed if reason == Some("removed_by_hand") => "Removed by hand",
            Status::Failed if reason == Some("write_failed") => "Could not change the file",
            Status::Changed | Status::Failed => "Could not check the file",
            Status::Unsupported => "Update Gentrail to review this one",
            Status::Dismissed => "Dismissed",
            Status::RolledBack => "Rolled back",
        }
    }

    /// The result of a change, with the numbers that the workspace gets.
    pub fn outcome_text(&self) -> Option<String> {
        if self.status() == Status::Waiting {
            return None;
        }
        let outcome = self.report.as_ref()?.outcome.as_ref()?;
        let text = match (outcome.state, outcome.reason.as_deref()) {
            (Measured::None, _) => return None,
            (Measured::Ready, _) => {
                let (before, after) = (outcome.before?, outcome.after?);
                return Some(format!(
                    "{} of {} sessions before, {} of {} after the change",
                    before.matched, before.sessions, after.matched, after.sessions
                ));
            }
            (Measured::Collecting, _) => "Collecting, no number yet",
            (Measured::Unknown, Some("reapplied")) => "Unknown: applied again",
            (Measured::Unknown, Some("under_30_days")) => "Unknown: less than 30 days",
            (Measured::Unknown, Some("too_few_sessions")) => "Unknown: not enough sessions",
            (Measured::Unknown, _) => "Unknown: no numbers yet",
        };
        Some(text.into())
    }

    /// The count of this computer that the workspace has or would get.
    pub fn evidence(&self) -> &Evidence {
        self.report
            .as_ref()
            .map_or(&self.here.0, |report| &report.evidence)
    }

    /// How sure this computer is about its count. Only a full scan is.
    pub fn confidence(&self) -> Option<&str> {
        match &self.report {
            Some(report) => report.confidence.as_deref(),
            None => self.here.1.as_deref(),
        }
    }

    /// Both counts with what they cover. They are never compared.
    pub fn counts(&self) -> [(&'static str, String); 2] {
        let here = self.evidence();
        let theirs = self.theirs.as_ref().map(|theirs| &theirs.evidence);
        let mut text = theirs.map_or_else(|| "Not known".to_owned(), Evidence::text);
        if let Some(theirs) = theirs.filter(|theirs| theirs.rule_version != here.rule_version) {
            text.push_str(&format!(
                ". It counts with rule version {}, this computer with {}. Do not compare.",
                theirs.rule_version, here.rule_version
            ));
        }
        [("This computer", here.text()), ("Your workspace", text)]
    }

    /// The rule, the confidence and the money. What is not known says so.
    pub fn details(&self) -> [(&'static str, String); 3] {
        let here = self.evidence().rule_version;
        let theirs = self.theirs.as_ref();
        let rule = match theirs.map(|theirs| theirs.evidence.rule_version) {
            Some(theirs) if theirs != here => {
                format!("{here} on this computer, {theirs} in your workspace")
            }
            _ => here.to_string(),
        };
        let known = |confidence: Option<&str>| confidence.unwrap_or("not known").to_owned();
        let confidence = format!(
            "{} on this computer, {} in your workspace",
            known(self.confidence()),
            known(theirs.and_then(|theirs| theirs.confidence.as_deref()))
        );
        let impact = theirs.and_then(|theirs| theirs.usd_per_month).map_or_else(
            || "Not known: this has no price".to_owned(),
            |usd| format!("${usd:.2} a month"),
        );
        [
            ("Rule version", rule),
            ("Confidence", confidence),
            ("Impact", impact),
        ]
    }

    /// The suggestion with the program's own text.
    pub fn recommendation(&self) -> Option<Recommendation> {
        Some(Recommendation::for_kind(self.agent?, self.kind?))
    }
}

pub struct Store {
    history: History,
}

fn now() -> DateTime<Utc> {
    DateTime::<Utc>::from(std::time::SystemTime::now()).trunc_subsecs(0)
}

impl Store {
    pub fn open(home: &Path) -> Result<Self, String> {
        let history = History::open(home)?;
        history
            .connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS workspace_suggestions (
                    login TEXT NOT NULL, server TEXT NOT NULL, id TEXT NOT NULL,
                    agent TEXT NOT NULL, kind TEXT NOT NULL,
                    request TEXT NOT NULL, requested INTEGER NOT NULL,
                    report TEXT, seq INTEGER NOT NULL, sent INTEGER NOT NULL, theirs TEXT,
                    PRIMARY KEY(login,id)
                )",
            )
            .map_err(|_| ERROR)?;
        Ok(Self { history })
    }

    /// Keeps the request. A login with no state of its own takes over the answer
    /// that this computer has for the same server, or the one that the server
    /// kept, so a new login or a lost table does not forget a change.
    pub fn listed(
        &mut self,
        login: &str,
        server: &str,
        item: &Listed,
        reported_seq: i64,
    ) -> Result<(), String> {
        let agent = item.agent.map_or("", |source| source.identity().0);
        let kind = item.kind.map_or("", SharedKind::name);
        let state = state_name(item.request.state);
        let db = &self.history.connection;
        let known = self.entry(login, &item.id)?.is_some();
        if !known {
            let earlier: Option<(Option<String>, i64)> = db
                .query_row(
                    "SELECT report,seq FROM workspace_suggestions
                     WHERE server=? AND id=? ORDER BY seq DESC LIMIT 1",
                    params![server, item.id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|_| ERROR)?;
            // An old answer is not the answer to a newer request, which can be
            // from another workspace.
            let earlier = earlier.filter(|(report, _)| {
                report
                    .as_deref()
                    .and_then(|text| serde_json::from_str(text).ok())
                    .is_some_and(|report: Report| {
                        !report.undecided() && report.status(item.request.at) != Status::Waiting
                    })
            });
            let (report, seq, sent) = match earlier {
                Some((report, seq)) => (report, seq, false),
                _ => (
                    item.reported
                        .as_ref()
                        .map(serde_json::to_string)
                        .transpose()
                        .map_err(|_| ERROR)?,
                    reported_seq,
                    true,
                ),
            };
            db.execute(
                "INSERT INTO workspace_suggestions VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
                params![
                    login,
                    server,
                    item.id,
                    agent,
                    kind,
                    state,
                    item.request.at.timestamp_millis(),
                    report,
                    seq,
                    sent
                ],
            )
            .map_err(|_| ERROR)?;
        }
        db.execute(
            "UPDATE workspace_suggestions SET request=?, requested=?, seq=MAX(seq,?), theirs=?
             WHERE login=? AND id=?",
            params![
                state,
                item.request.at.timestamp_millis(),
                reported_seq,
                item.theirs
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()
                    .map_err(|_| ERROR)?,
                login,
                item.id
            ],
        )
        .map_err(|_| ERROR)?;
        Ok(())
    }

    /// A list from this login no longer has some of its rows.
    pub fn keep_only(&mut self, login: &str, ids: &[&str]) -> Result<(), String> {
        for entry in self.entries()? {
            if entry.login == login && !ids.contains(&entry.id.as_str()) {
                self.history
                    .connection
                    .execute(
                        "UPDATE workspace_suggestions SET request=? WHERE login=? AND id=?",
                        params![state_name(RequestState::Gone), login, entry.id],
                    )
                    .map_err(|_| ERROR)?;
            }
        }
        Ok(())
    }

    pub fn entry(&self, login: &str, id: &str) -> Result<Option<Entry>, String> {
        Ok(self
            .entries()?
            .into_iter()
            .find(|entry| entry.login == login && entry.id == id))
    }

    /// All rows, ordered by ID.
    pub fn entries(&self) -> Result<Vec<Entry>, String> {
        let mut query = self
            .history
            .connection
            .prepare(
                "SELECT login,id,agent,kind,request,requested,report,seq,sent,theirs
                 FROM workspace_suggestions ORDER BY id, seq DESC LIMIT 256",
            )
            .map_err(|_| ERROR)?;
        let mut rows = query.query([]).map_err(|_| ERROR)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(|_| ERROR)? {
            let agent: String = row.get(2).map_err(|_| ERROR)?;
            let kind: String = row.get(3).map_err(|_| ERROR)?;
            let state: String = row.get(4).map_err(|_| ERROR)?;
            let report: Option<String> = row.get(6).map_err(|_| ERROR)?;
            entries.push(Entry {
                login: row.get(0).map_err(|_| ERROR)?,
                id: row.get(1).map_err(|_| ERROR)?,
                agent: source(&agent),
                kind: SharedKind::from_name(&kind),
                request: Request {
                    state: match state.as_str() {
                        "sent" => RequestState::Sent,
                        "dismissed" => RequestState::Dismissed,
                        _ => RequestState::Gone,
                    },
                    at: DateTime::from_timestamp_millis(row.get(5).map_err(|_| ERROR)?)
                        .ok_or(ERROR)?,
                },
                theirs: row
                    .get::<_, Option<String>>(9)
                    .map_err(|_| ERROR)?
                    .and_then(|text| serde_json::from_str(&text).ok()),
                here: (unscanned(), None),
                report: report
                    .and_then(|text| serde_json::from_str(&text).ok())
                    .filter(|report: &Report| !report.undecided()),
                seq: row.get(7).map_err(|_| ERROR)?,
                sent: row.get(8).map_err(|_| ERROR)?,
            });
        }
        Ok(entries)
    }

    /// What the last scan counted for this ID, and how sure that is.
    pub fn counted(&self, id: &str) -> Result<(Evidence, Option<String>), String> {
        self.evidence(id)
    }

    /// Brings every row of this ID up to date: the event, the file as it is now
    /// and the last scan. A row whose report changes gets a higher sequence
    /// number and counts as not sent.
    pub fn refresh(&mut self, home: &Path, id: &str, event: Option<Event>) -> Result<(), String> {
        let entries: Vec<Entry> = self
            .entries()?
            .into_iter()
            .filter(|entry| entry.id == id)
            .collect();
        for entry in entries {
            let Some(report) = self.current(home, &entry, event, now())? else {
                continue;
            };
            if entry.report.as_ref() == Some(&report) {
                continue;
            }
            // Always higher, also when the clock went back.
            let seq = DateTime::<Utc>::from(std::time::SystemTime::now())
                .timestamp_millis()
                .max(entry.seq.saturating_add(1));
            self.history
                .connection
                .execute(
                    "UPDATE workspace_suggestions SET report=?, seq=?, sent=0
                     WHERE login=? AND id=?",
                    params![
                        serde_json::to_string(&report).map_err(|_| ERROR)?,
                        seq,
                        entry.login,
                        entry.id
                    ],
                )
                .map_err(|_| ERROR)?;
        }
        Ok(())
    }

    /// The workspace has this state. A newer change stays unsent.
    pub fn sent(&mut self, login: &str, id: &str, seq: i64) -> Result<(), String> {
        self.history
            .connection
            .execute(
                "UPDATE workspace_suggestions SET sent=1 WHERE login=? AND id=? AND seq=?",
                params![login, id, seq],
            )
            .map_err(|_| ERROR)?;
        Ok(())
    }

    /// The report to keep now, or none while there is nothing to tell.
    fn current(
        &self,
        home: &Path,
        entry: &Entry,
        event: Option<Event>,
        now: DateTime<Utc>,
    ) -> Result<Option<Report>, String> {
        let earlier = entry.report.as_ref();
        // An answer is never older than its request, also within one second or
        // when this computer's clock is behind.
        let answered = now.max(entry.request.at);
        let Some(item) = entry.recommendation() else {
            if let Some(report) = earlier.filter(|report| report.change() == Change::Unsupported) {
                return Ok(Some(report.clone()));
            }
            let reason = if entry.agent.is_none() {
                "unsupported_agent"
            } else {
                "unknown_kind"
            };
            return Ok(Some(Report {
                evidence: unscanned(),
                confidence: None,
                approval: None,
                dismissal: None,
                implementation: Some(Implementation {
                    state: Change::Unsupported,
                    checked_at: Some(now),
                    reason: Some(reason.into()),
                    ..Implementation::default()
                }),
                rollback: None,
                outcome: Some(Outcome::default()),
            }));
        };
        // Reads the file. An error is what a changed block looks like.
        let file = artifact::preview(home, SCOPE, &item);
        let ours = matches!(&file, Ok(preview) if preview.installed && preview.owned);
        if earlier.is_none() && event.is_none() && !ours {
            return Ok(None);
        }
        let mut report = earlier.cloned().unwrap_or_else(|| Report {
            evidence: unscanned(),
            confidence: None,
            approval: None,
            dismissal: None,
            implementation: None,
            rollback: None,
            outcome: None,
        });
        (report.evidence, report.confidence) = self.evidence(&item.id)?;
        let before = report.change();
        let mut next = report.implementation.clone().unwrap_or_default();
        let mut reapplied = report
            .outcome
            .as_ref()
            .is_some_and(|outcome| outcome.reason.as_deref() == Some("reapplied"));
        if ours {
            if before != Change::Applied || event == Some(Event::Approved) {
                let started = impact::started(&self.history, SCOPE, &item.id)?;
                let at = if event == Some(Event::Approved) || earlier.is_some() {
                    now
                } else {
                    // Applied before the workspace asked.
                    started.map_or(now, |started| started.trunc_subsecs(0))
                };
                // The change was away for a while, but the numbers count from before that.
                reapplied = started.is_some_and(|started| at - started > Duration::minutes(1));
                next = Implementation {
                    state: Change::Applied,
                    method: Some(method(&item)),
                    text: Some(
                        if file
                            .as_ref()
                            .is_ok_and(|preview| preview.revision.is_some())
                        {
                            "own_edit"
                        } else {
                            "standard"
                        }
                        .into(),
                    ),
                    at: Some(at),
                    checked_at: Some(now),
                    reason: None,
                };
                report.approval = Some(At { at });
                report.dismissal = None;
                report.rollback = None;
            }
        } else if matches!(before, Change::Applied | Change::Changed) {
            // Gentrail stops tracking on undo, so this tells an undo from an edit.
            let tracked = impact::applied(&self.history, SCOPE)?.contains(&item.id);
            let removed = matches!(&file, Ok(preview) if !preview.installed);
            if removed && !tracked && before == Change::Applied {
                next.state = Change::RolledBack;
                next.at = Some(answered);
                next.checked_at = Some(answered);
                report.rollback = Some(At { at: answered });
            } else {
                let reason = match &file {
                    Ok(preview) if !preview.installed => "removed_by_hand",
                    Ok(_) => "edited_by_hand",
                    Err(error) if error.contains("edited") => "edited_by_hand",
                    Err(_) => "check_failed",
                };
                if before != Change::Changed || next.reason.as_deref() != Some(reason) {
                    next.state = Change::Changed;
                    next.checked_at = Some(now);
                    next.reason = Some(reason.into());
                }
            }
        }
        match event {
            Some(Event::Dismissed) if !ours && next.state != Change::Changed => {
                report.dismissal = Some(At { at: answered });
                report.approval = None;
            }
            Some(Event::Restored) => report.dismissal = None,
            Some(Event::WriteFailed) if !ours && next.state != Change::Changed => {
                report.approval = Some(At { at: now });
                report.dismissal = None;
                report.rollback = None;
                next = Implementation {
                    state: Change::Failed,
                    method: Some(method(&item)),
                    checked_at: Some(answered),
                    reason: Some("write_failed".into()),
                    ..Implementation::default()
                };
            }
            _ => {}
        }
        report.outcome = Some(self.outcome(&item.id, &report, &next, reapplied, now)?);
        report.implementation = Some(next);
        Ok(Some(report))
    }

    /// Numbers of the last scan of this agent, with the dates of that scan. The
    /// reasons are the words that the workspace takes.
    fn evidence(&self, id: &str) -> Result<(Evidence, Option<String>), String> {
        let Some(observed) = impact::observed(&self.history, SCOPE, id)? else {
            return Ok((unscanned(), None));
        };
        // After an update, nothing found says nothing until the next scan.
        if observed.is_outdated && observed.count == 0 {
            return Ok((unscanned(), None));
        }
        // A scan that found nothing can say so only if it read everything, and
        // there was something to read.
        let is_proof = observed.complete && observed.has_sessions;
        let count = (is_proof || observed.count > 0).then_some(observed.count);
        let sessions = observed
            .sessions
            .map(u64::from)
            .filter(|sessions| is_proof || *sessions > 0);
        let reason = if count.is_some() && sessions.is_some() {
            None
        } else if observed.complete && !observed.has_sessions {
            Some("not_scanned".to_owned())
        } else if observed.complete {
            Some("sessions_not_counted".to_owned())
        } else {
            Some("incomplete_data".to_owned())
        };
        Ok((
            Evidence {
                rule_version: RULE_VERSION,
                from: Some(observed.start.date_naive().to_string()),
                to: Some(observed.end.date_naive().to_string()),
                count,
                sessions,
                covers: Some("agent".into()),
                reason,
            },
            is_proof.then(|| "high".to_owned()),
        ))
    }

    /// Only a finished comparison has numbers. An early result stays here.
    fn outcome(
        &self,
        id: &str,
        report: &Report,
        implementation: &Implementation,
        reapplied: bool,
        now: DateTime<Utc>,
    ) -> Result<Outcome, String> {
        let unknown = |since, reason: &str| Outcome {
            state: Measured::Unknown,
            since,
            reason: Some(reason.into()),
            ..Outcome::default()
        };
        let since = report.approval.map(|approval| approval.at);
        let window = Duration::days(COMPARE_DAYS);
        Ok(match (implementation.state, since) {
            (Change::Applied, Some(since)) if reapplied => unknown(Some(since), "reapplied"),
            (Change::Applied, Some(since)) => {
                let last = impact::observed(&self.history, SCOPE, id)?;
                let result = last
                    .map(|last| impact::comparison(&self.history, SCOPE, id, last.end))
                    .transpose()?
                    .flatten();
                let sample = |window: Option<Window>| {
                    window.map(|window| Sample {
                        sessions: window.of,
                        matched: window.amount,
                    })
                };
                match result {
                    Some(result) if result.state == State::Ready => Outcome {
                        state: Measured::Ready,
                        since: Some(since),
                        before: sample(result.before),
                        after: sample(result.after),
                        reason: None,
                    },
                    // A finished result stays true. Its numbers were counted alike.
                    Some(result)
                        if result.reason == Some(Reason::CountedDifferently)
                            && let Some(done) = &report.outcome
                            && done.state == Measured::Ready
                            && done.since == Some(since) =>
                    {
                        done.clone()
                    }
                    Some(result) if result.state == State::Unknown => unknown(
                        Some(since),
                        match result.reason {
                            Some(Reason::TooFewBefore | Reason::TooFewAfter) => "too_few_sessions",
                            Some(Reason::NotScanned) => "not_scanned",
                            _ => "incomplete_data",
                        },
                    ),
                    _ if now - since < window => Outcome {
                        state: Measured::Collecting,
                        since: Some(since),
                        reason: Some("under_30_days".into()),
                        ..Outcome::default()
                    },
                    _ => unknown(Some(since), "not_scanned"),
                }
            }
            (Change::Applied | Change::Changed | Change::RolledBack, since) => {
                let end = report.rollback.map_or(now, |rollback| rollback.at);
                let reason = if reapplied {
                    "reapplied"
                } else if since.is_some_and(|since| end - since < window) {
                    "under_30_days"
                } else {
                    "incomplete_data"
                };
                unknown(None, reason)
            }
            _ => Outcome::default(),
        })
    }
}

fn state_name(state: RequestState) -> &'static str {
    match state {
        RequestState::Sent => "sent",
        RequestState::Dismissed => "dismissed",
        RequestState::Gone => "gone",
    }
}

fn method(item: &Recommendation) -> String {
    if item.skill().is_some() {
        "skill"
    } else {
        "agent_instruction"
    }
    .into()
}

fn source(agent: &str) -> Option<Source> {
    Source::ALL
        .into_iter()
        .find(|source| source.identity().0 == agent)
}

fn unscanned() -> Evidence {
    Evidence {
        rule_version: RULE_VERSION,
        from: None,
        to: None,
        count: None,
        sessions: None,
        covers: Some("agent".into()),
        reason: Some("not_scanned".into()),
    }
}
