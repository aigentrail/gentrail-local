//! What an import did with every history file and model request it found.
use engine::agent::Agent;
use serde::{Serialize, Serializer};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

/// Each file counts once: `found` is the sum of the five outcomes after it.
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
pub struct HistoryCoverage {
    pub found: usize,
    /// Read and sent, or ready to send in a dry run.
    pub imported: usize,
    /// Unchanged since an earlier import that the server confirmed.
    pub already_imported: usize,
    /// No model usage or tool calls in the selected window and scope, or a
    /// duplicate of another file.
    pub excluded: usize,
    /// Compressed, or a format or file name that the importer doesn't know.
    pub unsupported: usize,
    /// Could not be opened, or held nothing readable.
    pub failed: usize,
    /// Damaged lines inside files that count above.
    pub lines_not_read: usize,
    /// Folders without permission, too deep, or linked. The root itself can be a
    /// link inside the home folder.
    /// The files inside them are unknown, so `found` can't include them.
    pub folders_not_read: usize,
}

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Imported,
    AlreadyImported,
    Excluded,
    Unsupported,
    Failed,
}

impl HistoryCoverage {
    pub(super) fn add(&mut self, outcome: Outcome) {
        self.found += 1;
        *match outcome {
            Outcome::Imported => &mut self.imported,
            Outcome::AlreadyImported => &mut self.already_imported,
            Outcome::Excluded => &mut self.excluded,
            Outcome::Unsupported => &mut self.unsupported,
            Outcome::Failed => &mut self.failed,
        } += 1;
    }

    /// Files with an outcome. Less than `found` only while an import runs.
    pub fn done(&self) -> usize {
        self.imported + self.already_imported + self.excluded + self.unsupported + self.failed
    }

    /// The outcomes so far, in the words of the summary.
    pub(super) fn outcomes(&self) -> String {
        [
            (self.imported, "imported"),
            (self.already_imported, "already imported"),
            (self.excluded, "excluded"),
            (self.unsupported, "unsupported"),
            (self.failed, "failed"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, label)| format!("{count} {label}"))
        .collect::<Vec<_>>()
        .join(", ")
    }

    /// One line for people. None when there is no history for this agent.
    pub fn summary(&self, agent: &str, dry_run: bool) -> Option<String> {
        if self.found + self.folders_not_read == 0 {
            return None;
        }
        let mut text = format!("History files ({agent}): {} found", self.found);
        let imported = if dry_run {
            "ready to import"
        } else {
            "imported"
        };
        for (count, label) in [
            (self.imported, imported),
            (self.already_imported, "already imported"),
            (
                self.excluded,
                "excluded (no model usage or tool calls in this window and scope, or a duplicate)",
            ),
            (
                self.unsupported,
                "unsupported (compressed or unknown format)",
            ),
            (self.failed, "failed"),
        ] {
            if count > 0 {
                text.push_str(&format!(", {count} {label}"));
            }
        }
        text.push('.');
        for (count, label) in [
            (self.lines_not_read, "line(s)"),
            (self.folders_not_read, "folder(s)"),
        ] {
            if count > 0 {
                text.push_str(&format!(" {count} {label} could not be read."));
            }
        }
        Some(text)
    }
}

/// Codex moves an archived session out of its dated folder, unchanged. Usage
/// records are identified by their file, so they keep the first location.
/// Otherwise archiving a session would count its spend again.
pub(super) fn first_location(agent: Agent, path: &Path) -> Option<PathBuf> {
    let folder = path.parent()?;
    if agent != Agent::Codex || folder.file_name()? != "archived_sessions" {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let date = name.strip_prefix("rollout-")?.get(..10)?;
    let mut parts = date.split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    let digits = |part: &str, len| part.len() == len && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(year, 4) || !digits(month, 2) || !digits(day, 2) {
        return None;
    }
    let sessions = folder.parent()?.join("sessions");
    Some(sessions.join(year).join(month).join(day).join(name))
}

/// One model request in an omp transcript. Its ID and time stay the same in
/// every copy of the session.
pub(super) struct Request {
    pub id: String,
    pub at_ns: u64,
    pub supporting: bool,
    pub tokens: i64,
    pub cost_usd: Option<f64>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RequestTotals {
    pub requests: usize,
    pub tokens: u64,
    /// The agent's own API price estimate. None when any request lacks one.
    #[serde(rename = "recorded_cost_usd", serialize_with = "usd")]
    pub recorded_cost_micros: Option<u64>,
}

fn usd<S: Serializer>(micros: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
    micros
        .map(|micros| micros as f64 / 1e6)
        .serialize(serializer)
}

impl Default for RequestTotals {
    fn default() -> Self {
        Self {
            requests: 0,
            tokens: 0,
            recorded_cost_micros: Some(0),
        }
    }
}

impl RequestTotals {
    fn add(&mut self, request: &Request) {
        self.requests += 1;
        self.tokens = self.tokens.saturating_add(request.tokens.max(0) as u64);
        self.recorded_cost_micros = self
            .recorded_cost_micros
            .zip(request.cost_usd)
            .map(|(sum, usd)| sum.saturating_add((usd * 1e6).round() as u64));
    }

    fn amount(&self, agent: &str) -> String {
        let cost = match self.recorded_cost_micros {
            None => "cost not recorded for all".to_owned(),
            Some(1..10_000) => format!("under $0.01 recorded by {agent}"),
            Some(micros) => format!("${:.2} recorded by {agent}", micros as f64 / 1e6),
        };
        format!("{} tokens, {cost}", self.tokens)
    }
}

/// Requests an agent made outside the conversation, compared with the usage
/// in the same import. Nothing here is added to that usage.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct SupportingRequests {
    /// Conversation requests in the import, each counted once.
    pub included: RequestTotals,
    /// Conversation requests that another session file repeats, as a fork
    /// does. Every file sends its own copy.
    pub included_copies: RequestTotals,
    /// Supporting requests already counted under the same ID.
    pub overlapping: RequestTotals,
    /// Supporting requests that no usage record stands for. Only their number and
    /// cost by purpose are sent, see `side_counts`.
    pub excluded: RequestTotals,
}

impl SupportingRequests {
    pub(super) fn reconcile(requests: &[Request]) -> Self {
        let mut totals = Self::default();
        let mut seen = HashSet::new();
        // Conversation usage claims an ID first, whatever the file order.
        for supporting in [false, true] {
            for request in requests.iter().filter(|r| r.supporting == supporting) {
                let first = seen.insert((request.id.as_str(), request.at_ns));
                match (supporting, first) {
                    (false, true) => &mut totals.included,
                    (false, false) => &mut totals.included_copies,
                    (true, false) => &mut totals.overlapping,
                    (true, true) => &mut totals.excluded,
                }
                .add(request);
            }
        }
        totals
    }

    /// Lines for people. Empty when there is nothing to reconcile.
    pub fn summary(&self, agent: &str) -> String {
        let mut text = String::new();
        if self.excluded.requests + self.overlapping.requests > 0 {
            text.push_str(&format!(
                "Supporting requests ({agent}): {} not included ({}), {} already counted ({}). These are calls such as titles, search and compaction. They aren't confirmed extra charges.\n",
                self.excluded.requests,
                self.excluded.amount(agent),
                self.overlapping.requests,
                self.overlapping.amount(agent),
            ));
        }
        if self.included_copies.requests > 0 {
            text.push_str(&format!(
                "Repeated requests ({agent}): {} model usage record(s) also appear in another session file, as after a fork ({}). They are sent once per file.\n",
                self.included_copies.requests,
                self.included_copies.amount(agent),
            ));
        }
        text
    }
}
