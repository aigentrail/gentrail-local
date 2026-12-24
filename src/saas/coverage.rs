//! What an import did with every history file it found.
use crate::fix::Agent;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Each file counts once: `found` is the sum of the five outcomes after it.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct HistoryCoverage {
    pub found: usize,
    /// Read and sent, or ready to send in a dry run.
    pub imported: usize,
    /// Unchanged since an earlier import that the server confirmed.
    pub already_imported: usize,
    /// No model usage or tool calls in the selected window and scope, or a
    /// duplicate of another file.
    pub excluded: usize,
    /// Compressed, or a format that the importer doesn't know.
    pub unsupported: usize,
    /// Could not be opened, or held nothing readable.
    pub failed: usize,
    /// Damaged lines inside files that count above.
    pub lines_not_read: usize,
    /// Folders without permission, too deep, or linked outside the home folder.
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
