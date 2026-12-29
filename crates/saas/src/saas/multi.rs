//! `--agent all`: run the single-agent importer once per connected harness and
//! keep every partial result when one of them fails.
use super::{
    Connection, HistoryImportReport, ImportOptions, ImportProgress, conversations,
    import_history_in_scope, refresh_policy,
};
use chrono::{DateTime, Utc};
use engine::{
    SESSION_FOLDERS_MAX,
    agent::Agent,
    compressed,
    harness::{HarnessRegistry, SessionFormat},
    scope::Scope,
};
use serde::Serialize;
use std::{
    fs,
    path::Path,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Target harness selector for `history-import` and `saas sync`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportAgent {
    One(Agent),
    All,
}

impl ImportAgent {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.trim().eq_ignore_ascii_case("all") {
            Ok(Self::All)
        } else {
            Agent::parse(value).map(Self::One)
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::One(agent) => agent.name(),
            Self::All => "all",
        }
    }

    pub fn step(self, delta: isize) -> Self {
        const ALL_TARGETS: [ImportAgent; 6] = [
            ImportAgent::One(Agent::Claude),
            ImportAgent::One(Agent::Codex),
            ImportAgent::One(Agent::Pi),
            ImportAgent::One(Agent::Omp),
            ImportAgent::One(Agent::Agy),
            ImportAgent::All,
        ];
        let pos = ALL_TARGETS
            .iter()
            .position(|&entry| entry == self)
            .unwrap_or(0) as isize;
        let len = ALL_TARGETS.len() as isize;
        let next = (pos + delta).rem_euclid(len) as usize;
        ALL_TARGETS[next]
    }
}

/// The confirmed part of an import that stopped early.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct InterruptedImport {
    pub status: &'static str,
    pub agent: String,
    pub spans_accepted: usize,
    pub sessions_completed: usize,
    pub batches_completed: usize,
    pub retries: usize,
    pub elapsed_ms: u64,
    /// Diagnostics belong on stderr, apart from numeric acknowledgements.
    #[serde(skip)]
    pub error: String,
}

impl InterruptedImport {
    pub fn new(agent: Agent, last: ImportProgress, error: String) -> Self {
        Self {
            status: "interrupted",
            agent: agent.name().to_owned(),
            spans_accepted: last.spans_accepted,
            sessions_completed: last.sessions_completed,
            batches_completed: last.batches_completed,
            retries: last.retries,
            elapsed_ms: last.elapsed_ms,
            error,
        }
    }
}

/// Aggregated report when importing or syncing across all agents (`--agent all`).
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct MultiHistoryImportReport {
    /// `interrupted` when any agent stopped early.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<&'static str>,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_days: Option<u32>,
    pub strip_args: bool,
    pub reports: Vec<HistoryImportReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interrupted: Vec<InterruptedImport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_unconnected: Vec<(String, usize)>,
    pub elapsed_ms: u64,
}

impl MultiHistoryImportReport {
    pub fn sessions_found(&self) -> usize {
        self.reports.iter().map(|r| r.sessions_found).sum()
    }

    pub fn sessions_skipped_resumed(&self) -> usize {
        self.reports
            .iter()
            .map(|r| r.sessions_skipped_resumed)
            .sum()
    }

    pub fn sessions_incomplete(&self) -> usize {
        self.reports.iter().map(|r| r.sessions_incomplete).sum()
    }

    pub fn tool_calls_found(&self) -> usize {
        self.reports.iter().map(|r| r.tool_calls_found).sum()
    }

    pub fn usage_records_found(&self) -> usize {
        self.reports.iter().map(|r| r.usage_records_found).sum()
    }

    pub fn spans_rejected(&self) -> usize {
        self.reports.iter().map(|r| r.spans_rejected).sum()
    }

    pub fn batches_sent(&self) -> usize {
        self.reports.iter().map(|r| r.batches_sent).sum()
    }

    pub fn compressed_bytes_sent(&self) -> usize {
        self.reports.iter().map(|r| r.compressed_bytes_sent).sum()
    }

    /// `name (count)` for each agent with local sessions but no connection.
    pub fn unconnected(&self) -> Option<String> {
        (!self.skipped_unconnected.is_empty()).then(|| list(&self.skipped_unconnected))
    }

    /// One diagnostic naming every agent that stopped early.
    pub fn error(&self) -> Option<String> {
        let errors: Vec<_> = self
            .interrupted
            .iter()
            .map(|item| format!("{}: {}", item.agent, item.error))
            .collect();
        (!errors.is_empty()).then(|| errors.join("\n"))
    }
}

fn list(agents: &[(String, usize)]) -> String {
    agents
        .iter()
        .map(|(name, count)| format!("{name} ({count})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Fast metadata-only count of local session files per built-in harness within
/// `window_days` (`None` = all history). Never reads transcript contents.
pub fn discover_local_session_counts(home: &Path, window_days: Option<u32>) -> Vec<(Agent, usize)> {
    let Ok(registry) = HarnessRegistry::load(home) else {
        return Vec::new();
    };
    let cutoff = window_days.map(|days| {
        SystemTime::now()
            .checked_sub(Duration::from_secs(u64::from(days) * 86_400))
            .unwrap_or(UNIX_EPOCH)
    });
    let mut out = Vec::new();
    for agent in Agent::ALL {
        let mut count = 0usize;
        for spec in registry.all() {
            if spec.id != agent.name() {
                continue;
            }
            for rel in &spec.sessions.roots {
                count +=
                    count_session_files(&home.join(rel), agent, &spec.sessions.format, cutoff, 0);
            }
        }
        if count > 0 {
            out.push((agent, count));
        }
    }
    out
}

/// Returns an actionable hint when `agent` has zero local sessions while other
/// harnesses on this machine do have session history.
pub fn zero_session_hint(home: &Path, agent: Agent, window_days: Option<u32>) -> Option<String> {
    let mut others = discover_local_session_counts(home, window_days);
    others.retain(|(other, _)| *other != agent);
    let first = others.first()?.0.name();
    let others: Vec<_> = others
        .into_iter()
        .map(|(other, count)| (other.name().to_owned(), count))
        .collect();
    Some(format!(
        "Other agents with local sessions: {}. Try --agent {first} or --agent all.",
        list(&others)
    ))
}

/// Explain an import that matched nothing, when there is something to suggest.
pub fn empty_import_hint(
    home: &Path,
    agent: Agent,
    scope: &Scope,
    report: &HistoryImportReport,
) -> Option<String> {
    if report.sessions_found + report.sessions_skipped_resumed + report.sessions_incomplete > 0 {
        return None;
    }
    match scope {
        Scope::User => zero_session_hint(home, agent, report.window_days),
        // File counts ignore the selected directory, so don't suggest agents
        // that may have nothing to import from it.
        _ if agent == Agent::Agy => Some(
            "Antigravity sessions don’t record a project directory. Use --scope user to import them."
                .into(),
        ),
        _ => None,
    }
}

fn count_session_files(
    dir: &Path,
    agent: Agent,
    format: &SessionFormat,
    cutoff: Option<SystemTime>,
    depth: u32,
) -> usize {
    if depth > SESSION_FOLDERS_MAX {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        // Count the same files that the importer reads.
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            if *format == SessionFormat::Jsonl {
                count += count_session_files(&path, agent, format, cutoff, depth + 1);
            }
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str());
        let matches = match format {
            SessionFormat::Jsonl => {
                ext == Some("jsonl")
                    || agent == Agent::Codex
                        && compressed::plain_path(&path).is_some_and(|plain| !plain.exists())
            }
            SessionFormat::Sqlite => matches!(ext, Some("db" | "jsonl")),
        };
        if !kind.is_file() || !matches {
            continue;
        }
        if let Some(cutoff) = cutoff
            && conversations::modified(&path).is_some_and(|mtime| mtime < cutoff)
        {
            continue;
        }
        count += 1;
    }
    count
}

/// Imports all user history across every harness (`--agent all`).
pub fn import_all_history_with_options(
    home: &Path,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(Agent, ImportProgress) + Sync)>,
) -> Result<MultiHistoryImportReport, String> {
    import_all_history_in_scope(home, options, on_progress, SystemTime::now(), &Scope::User)
}

/// In dry-run mode this previews every harness. In live mode it uploads every
/// connected harness and reports unconnected harnesses that have local session
/// files. An agent that fails doesn't discard or block the others: check
/// `interrupted` before treating the result as complete.
pub fn import_all_history_in_scope(
    home: &Path,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(Agent, ImportProgress) + Sync)>,
    end: SystemTime,
    scope: &Scope,
) -> Result<MultiHistoryImportReport, String> {
    let started = Instant::now();
    let mut multi = MultiHistoryImportReport {
        dry_run: options.dry_run,
        window_days: options.window_days,
        strip_args: options.strip_args,
        ..MultiHistoryImportReport::default()
    };

    if options.dry_run {
        for agent in Agent::ALL {
            let report = import_history_in_scope(home, agent, options, None, end, scope)?;
            if report.coverage.found + report.coverage.folders_not_read > 0 {
                multi.reports.push(report);
            }
        }
        multi.elapsed_ms = started.elapsed().as_millis() as u64;
        return Ok(multi);
    }

    let local_counts = discover_local_session_counts(home, options.window_days);
    let mut connected_agents = Vec::new();
    for agent in Agent::ALL {
        if Connection::load(home, agent)?.is_some() {
            connected_agents.push(agent);
        } else if let Some((_, count)) = local_counts.iter().find(|(a, _)| *a == agent) {
            multi
                .skipped_unconnected
                .push((agent.name().to_owned(), *count));
        }
    }
    if connected_agents.is_empty() {
        return Err(match multi.skipped_unconnected.first() {
            Some((first, _)) => format!(
                "no SaaS connections configured. Agents with local sessions: {}. Run gentrail saas login --agent {first}",
                list(&multi.skipped_unconnected)
            ),
            None => {
                "no SaaS connections configured. Run gentrail saas login --agent <agent>".into()
            }
        });
    }

    for agent in connected_agents {
        let last = Mutex::new(ImportProgress::default());
        let remember = |p: ImportProgress| {
            *last.lock().unwrap_or_else(|e| e.into_inner()) = p;
            if let Some(cb) = on_progress {
                cb(agent, p);
            }
        };
        match import_history_in_scope(home, agent, options, Some(&remember), end, scope) {
            Ok(report) => multi.reports.push(report),
            Err(error) => {
                let last = last.into_inner().unwrap_or_else(|e| e.into_inner());
                multi.status = Some("interrupted");
                multi
                    .interrupted
                    .push(InterruptedImport::new(agent, last, error));
            }
        }
    }
    multi.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(multi)
}

/// Syncs sessions and refreshes policy bundles across all connected harnesses.
pub fn sync_all_sessions_with_options(
    home: &Path,
    end: DateTime<Utc>,
    scope: &Scope,
    options: &ImportOptions,
    on_progress: Option<&(dyn Fn(Agent, ImportProgress) + Sync)>,
) -> Result<MultiHistoryImportReport, String> {
    let multi = import_all_history_in_scope(home, options, on_progress, end.into(), scope)?;
    if !options.dry_run {
        for report in &multi.reports {
            if let Ok(agent) = Agent::parse(&report.agent)
                && let Ok(Some(conn)) = Connection::load(home, agent)
            {
                refresh_policy(home, agent, &conn);
            }
        }
    }
    Ok(multi)
}
